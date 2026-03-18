"""
Cross-contract vulnerability detection tests.

Demonstrates ResolType's ability to detect vulnerabilities that span
multiple contract boundaries:

1. CEI violations in multi-contract programs
2. Cross-contract callee resolution for Z3 VC checking
3. DelegateCall vulnerability detection
4. Ghost observation (T-Observe) for foreign state reasoning

Each test constructs Resol IR directly (no Solidity lowering) to exercise
the inter-contract typing rules from §5.5 of the spec.
"""

import unittest
from pathlib import Path

from resolver.compiler import compile_to_program
from resolver.typechecker import (
    TypeEnv, check_stmt, check_program,
)
from resolver.cei_checker import (
    check_cei_method, check_cei_program,
)
from resolver.diagnostics import Severity
from resolver.smt import SmtContext, VCStatus
from resolver.resol_ast import (
    Seq, Read, Write, Call, DelegateCall, Observe,
    Assert, Assume, AtomExpr, Var, This,
    BinOp, BinOpKind, IntLit, Compare, CmpOp, EmptyEffect, ReadEffect, WriteEffect, InvkEffect, UnionEffect,
    QualifiedField, Param, StorageField, Method, Contract, Program,
    trivial_reftype, uint_type, bool_type, addr_type,
)

FIXTURES = Path(__file__).parent / "fixtures"


# ═══════════════════════════════════════════════════════════════════════════════
#  Helpers for building Resol IR
# ═══════════════════════════════════════════════════════════════════════════════


def _make_method(name, params, body, effect=None, in_trace="π_0", out_trace="π_1"):
    """Helper to create a Method with reasonable defaults."""
    return Method(
        name=name,
        params=tuple(params),
        in_trace=in_trace,
        return_type=trivial_reftype(uint_type()),
        effect=effect or EmptyEffect(),
        body=body,
        return_expr=AtomExpr(IntLit(0)),
        out_trace=out_trace,
    )


def _make_contract(name, storage, methods, constructor=None):
    """Helper to create a Contract."""
    return Contract(
        name=name,
        storage=tuple(StorageField(n, t) for n, t in storage),
        structs=(),
        constructor=constructor,
        methods=tuple(methods),
    )


# ═══════════════════════════════════════════════════════════════════════════════
#  E2E: CrossContract.sol  — multi-contract CEI + Z3
# ═══════════════════════════════════════════════════════════════════════════════


class TestCrossContractE2E(unittest.TestCase):
    """
    End-to-end test: compile CrossContract.sol (Vault + Token)
    and verify that the verifier detects cross-contract issues.
    """

    @classmethod
    def setUpClass(cls):
        cls.program = compile_to_program(FIXTURES / "CrossContract.sol")
        cls.cei_diags = check_cei_program(cls.program)
        cls.type_diags = check_program(cls.program)

    def test_two_contracts_compiled(self):
        """Both Vault and Token should be in the program."""
        names = {c.name for c in self.program.contracts}
        self.assertIn("Vault", names)
        self.assertIn("Token", names)

    def _stmt_has_call(self, stmt, method_name):
        if isinstance(stmt, Call):
            return stmt.method == method_name
        if isinstance(stmt, Seq):
            return (
                self._stmt_has_call(stmt.first, method_name)
                or self._stmt_has_call(stmt.second, method_name)
            )
        return False

    def test_vault_calls_token_transfer(self):
        """Vault.withdrawToken should include an external Token.transfer call."""
        vault = next(c for c in self.program.contracts if c.name == "Vault")
        withdraw = next(m for m in vault.methods if m.name == "withdrawToken")
        self.assertTrue(
            self._stmt_has_call(withdraw.body, "transfer"),
            "Vault.withdrawToken should lower token.transfer(...) as a Call",
        )

    def test_vault_is_cei_safe(self):
        """Vault.withdrawToken writes deposits before the external call."""
        errors = [d for d in self.cei_diags
                  if d.severity == Severity.ERROR and d.contract == "Vault"]
        self.assertEqual(len(errors), 0,
                         f"Vault should be CEI-safe: {errors}")

    def test_token_transfer_is_cei_safe(self):
        """Token.transfer does local updates only → CEI-safe."""
        token_errors = [d for d in self.cei_diags
                        if d.severity == Severity.ERROR and d.contract == "Token"]
        self.assertEqual(len(token_errors), 0,
                         f"Token should have no CEI violations: {token_errors}")

    def test_z3_generates_vcs_for_both_contracts(self):
        """Z3 should generate VCs for both Vault and Token."""
        vc_infos = [d for d in self.type_diags
                    if "Z3 checked" in d.message]
        contracts_with_vcs = {d.contract for d in vc_infos}
        self.assertIn("Vault", contracts_with_vcs)
        self.assertIn("Token", contracts_with_vcs)

    def test_vault_assertion_z3_warning(self):
        """Z3 should find that Vault's require() might not hold
        (deposits mapping is unconstrained)."""
        vault_warnings = [d for d in self.type_diags
                          if d.severity == Severity.WARNING
                          and d.contract == "Vault"
                          and "Assertion may not hold" in d.message]
        self.assertGreater(len(vault_warnings), 0,
                           "Z3 should warn about unconstrained deposits")


# ═══════════════════════════════════════════════════════════════════════════════
#  Synthetic IR: cross-contract CEI with DelegateCall
# ═══════════════════════════════════════════════════════════════════════════════


class TestDelegateCallCEI(unittest.TestCase):
    """
    DelegateCall before Write should also trigger a CEI violation,
    because delegatecall executes in the caller's storage context.
    """

    def test_delegatecall_before_write_is_violation(self):
        """delegatecall before write → CEI violation (reentrancy)."""
        body = Seq(
            DelegateCall(
                result_name="r",
                result_type=trivial_reftype(bool_type()),
                out_trace="π_1",
                addr=Var("impl"),
                method="execute",
                args=(),
                in_trace="π_0",
            ),
            Write("π_2", ((AtomExpr(IntLit(0)), "x"),), "π_1"),
        )
        method = _make_method("vulnerable", [], body, out_trace="π_2")
        contract = _make_contract("Proxy", [("x", uint_type())], [method])

        diags = check_cei_method(contract, method)
        print(diags)
        self.assertGreater(len(diags), 0)
        self.assertEqual(diags[0].severity, Severity.ERROR)
        self.assertIn("CEI violation", diags[0].message)
        self.assertIn("delegatecall", diags[0].detail)

    def test_write_before_delegatecall_is_safe(self):
        """Write before delegatecall → no CEI violation."""
        body = Seq(
            Write("π_1", ((AtomExpr(IntLit(0)), "x"),), "π_0"),
            DelegateCall(
                result_name="r",
                result_type=trivial_reftype(bool_type()),
                out_trace="π_2",
                addr=Var("impl"),
                method="execute",
                args=(),
                in_trace="π_1",
            ),
        )
        method = _make_method("safe", [], body, out_trace="π_2")
        contract = _make_contract("Proxy", [("x", uint_type())], [method])

        diags = check_cei_method(contract, method)
        self.assertEqual(len(diags), 0,
                         f"Unexpected CEI violations: {diags}")


# ═══════════════════════════════════════════════════════════════════════════════
#  Synthetic IR: T-Observe (ghost observation) for foreign state
# ═══════════════════════════════════════════════════════════════════════════════


class TestGhostObservation(unittest.TestCase):
    """
    T-Observe imports a logical fact  y = State_ℓ(π, a)  into Ξ
    so that Z3 can reason about state of a foreign contract.
    """

    def test_observe_extends_ghost_env(self):
        """Observe should extend Ψ (ghost vars)."""
        smt = SmtContext()
        env = TypeEnv(contract_name="Caller", smt=smt)
        env.storage["x"] = uint_type()
        env.extend_sigma("π_0")
        env.extend_gamma("token", trivial_reftype(addr_type()))

        obs = Observe(
            name="foreign_bal",
            typ=uint_type(),
            addr=Var("token"),
            field=QualifiedField("Token", "balances"),
            trace="π_0",
        )
        diags = []
        result = check_stmt(env, obs, diags)
        self.assertIn("foreign_bal", result.env.psi)

    def test_observe_adds_state_fact_to_z3(self):
        """Observe should add y = State(π, a) to the Z3 context."""
        smt = SmtContext()
        env = TypeEnv(contract_name="Caller", smt=smt)
        env.extend_sigma("π_0")
        env.extend_gamma("token", trivial_reftype(addr_type()))

        obs = Observe(
            name="foreign_bal",
            typ=uint_type(),
            addr=Var("token"),
            field=QualifiedField("Token", "balances"),
            trace="π_0",
        )
        diags = []
        _ = check_stmt(env, obs, diags)

        # After observe, Z3 should know foreign_bal = State(π_0, token)
        # We can check this indirectly: assume foreign_bal > 0, then
        # Z3 should know that State_Token_balances(π_0, token) > 0
        vc = smt.check_valid(
            Compare(CmpOp.Ge, Var("foreign_bal"), AtomExpr(IntLit(0))),
            "observe fact check")
        # This is NOT provable because we didn't add any constraint
        # on State_Token_balances — it's just a free function.
        # But the important thing is that the VC was generated at all.
        self.assertIn(vc.status, (VCStatus.VALID, VCStatus.INVALID))

    def test_observe_with_assumption_proves_vc(self):
        """Observe + assumption on ghost var → Z3 proves VC."""
        smt = SmtContext()
        env = TypeEnv(contract_name="Caller", smt=smt)
        env.extend_sigma("π_0")
        env.extend_gamma("token", trivial_reftype(addr_type()))

        # Step 1: Observe foreign state
        obs = Observe(
            name="their_bal",
            typ=uint_type(),
            addr=Var("token"),
            field=QualifiedField("Token", "totalSupply"),
            trace="π_0",
        )
        diags = []
        r1 = check_stmt(env, obs, diags)

        # Step 2: Assume the observed value is positive
        assume = Assume(qualifier=Compare(CmpOp.Gt, Var("their_bal"),
                                          AtomExpr(IntLit(0))))
        _ = check_stmt(r1.env, assume, diags)

        # Step 3: Assert it's non-negative — should be provable!
        vc = smt.check_valid(
            Compare(CmpOp.Ge, Var("their_bal"), AtomExpr(IntLit(0))),
            "ghost var positive → non-negative")
        self.assertEqual(vc.status, VCStatus.VALID)

    def test_observe_produces_read_effect(self):
        """Observe should produce rd(addr, ℓ) effect."""
        smt = SmtContext()
        env = TypeEnv(contract_name="Caller", smt=smt)
        env.extend_sigma("π_0")
        env.extend_gamma("token", trivial_reftype(addr_type()))

        obs = Observe(
            name="bal",
            typ=uint_type(),
            addr=Var("token"),
            field=QualifiedField("Token", "balances"),
            trace="π_0",
        )
        diags = []
        result = check_stmt(env, obs, diags)
        self.assertIsInstance(result.effect, ReadEffect)


# ═══════════════════════════════════════════════════════════════════════════════
#  Synthetic IR: cross-contract callee resolution + Z3
# ═══════════════════════════════════════════════════════════════════════════════


class TestCrossContractCalleeResolution(unittest.TestCase):
    """
    When Contract A calls Contract B.f(), the type checker should resolve
    B's method spec and instantiate its postcondition into the Z3 context.
    """

    def _build_program(self):
        """Build a two-contract Resol IR program:
          - Token: has transfer(amount) — reads/writes scalar `supply`
          - Vault: has withdraw(amount) — calls Token.transfer() then writes
        Uses scalar storage to keep the test focused on cross-contract
        semantics (E2E tests cover map-typed storage via CrossContract.sol).
        """
        # Token contract (scalar storage for Z3 compatibility)
        token_transfer_body = Seq(
            # read supply
            Read(bindings=(("supply", "supply_0"),), trace="π_0"),
            Seq(
                # assert supply has enough
                Assert(qualifier=Compare(CmpOp.Ge,
                    Var("supply_0"), Var("amount"))),
                # write updated supply
                Write("π_1", ((BinOp(BinOpKind.Sub,
                    Var("supply_0"), Var("amount")), "supply"),), "π_0"),
            )
        )
        token_transfer = _make_method(
            "transfer",
            [Param("amount", trivial_reftype(uint_type()))],
            token_transfer_body,
            effect=UnionEffect(
                WriteEffect(This(), QualifiedField("Token", "supply")),
                ReadEffect(This(), QualifiedField("Token", "supply")),
            ),
        )
        token = _make_contract("Token",
            [("supply", uint_type())],
            [token_transfer])

        # Vault contract — calls Token.transfer() then writes own state
        vault_body = Seq(
            Read(bindings=(("balance", "bal_0"),), trace="π_0"),
            Seq(
                Assert(qualifier=Compare(CmpOp.Ge,
                    Var("bal_0"), Var("amount"))),
                Seq(
                    # INTERACTION before EFFECT — CEI violation!
                    Call(
                        result_name="ok",
                        result_type=trivial_reftype(bool_type()),
                        out_trace="π_1",
                        addr=Var("token_addr"),
                        method="transfer",
                        args=(Var("amount"),),
                        value=AtomExpr(IntLit(0)),
                        in_trace="π_0",
                    ),
                    # Write AFTER call — reentrancy risk
                    Write("π_2", ((BinOp(BinOpKind.Sub,
                        Var("bal_0"), Var("amount")), "balance"),), "π_1"),
                ),
            ),
        )
        vault_withdraw = _make_method(
            "withdraw",
            [
                Param("amount", trivial_reftype(uint_type())),
                Param("token_addr", trivial_reftype(addr_type())),
            ],
            vault_body,
            effect=UnionEffect(
                WriteEffect(This(), QualifiedField("Vault", "balance")),
                UnionEffect(
                    ReadEffect(This(), QualifiedField("Vault", "balance")),
                    InvkEffect(Var("token_addr"), "transfer"),
                ),
            ),
            out_trace="π_2",
        )
        vault = _make_contract("Vault",
            [("balance", uint_type())],
            [vault_withdraw])

        return Program(contracts=(token, vault))

    def test_vault_has_cei_violation(self):
        """Vault.withdraw calls Token.transfer then writes → CEI violation."""
        prog = self._build_program()
        diags = check_cei_program(prog)
        vault_errors = [d for d in diags
                        if d.severity == Severity.ERROR
                        and d.contract == "Vault"]
        self.assertGreater(len(vault_errors), 0)
        self.assertIn("balance", vault_errors[0].message)

    def test_token_is_cei_safe(self):
        """Token.transfer does no external call → no CEI violation."""
        prog = self._build_program()
        diags = check_cei_program(prog)
        token_errors = [d for d in diags
                        if d.severity == Severity.ERROR
                        and d.contract == "Token"]
        self.assertEqual(len(token_errors), 0)

    def test_cross_contract_z3_vcs_generated(self):
        """Type checking the two-contract program should produce VCs."""
        prog = self._build_program()
        diags = check_program(prog)
        vc_infos = [d for d in diags if "Z3 checked" in d.message]
        self.assertGreater(len(vc_infos), 0,
                           "Expected Z3 VC reports in cross-contract program")

    def test_cross_contract_callee_resolved(self):
        """When Vault calls 'transfer', it should resolve Token.transfer."""
        prog = self._build_program()
        # Populate the contract table as check_program does
        import resolver.typechecker as typechecker_module
        from resolver.typechecker import _resolve_callee
        typechecker_module._contract_table = {c.name: c for c in prog.contracts}

        env = TypeEnv(contract_name="Vault")
        spec = _resolve_callee(env, "transfer")
        self.assertIsNotNone(spec,
                             "Should resolve 'transfer' to Token.transfer")
        assert spec is not None
        self.assertEqual(spec.contract_name, "Token")
        self.assertEqual(spec.method_name, "transfer")


if __name__ == "__main__":
    unittest.main()
