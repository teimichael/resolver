"""Tests for the ResolType type checker and CEI reentrancy checker."""

import unittest
from pathlib import Path

from resolver.compiler import compile_to_program
from resolver.typechecker import (
    TypeEnv,
    check_stmt,
    check_program,
    type_of_expr,
)
from resolver.cei_checker import (
    check_cei_method,
    check_cei_program,
)
from resolver.diagnostics import Severity, Diagnostic, format_diagnostics
from resolver.resol_ast import (
    Skip,
    Let,
    Seq,
    Read,
    Write,
    Call,
    Assert,
    AtomExpr,
    Var,
    MsgSender,
    This,
    BinOp,
    BinOpKind,
    IntLit,
    BoolLit,
    Compare,
    CmpOp,
    QTrue,
    BaseTypeKind,
    EmptyEffect,
    StorageField,
    Method,
    Contract,
    trivial_reftype,
    uint_type,
)


FIXTURES = Path(__file__).parent / "fixtures"


# ═══════════════════════════════════════════════════════════════════════════════
#  Unit tests for type checker
# ═══════════════════════════════════════════════════════════════════════════════


class TestExpressionTyping(unittest.TestCase):
    def setUp(self):
        self.env = TypeEnv(contract_name="Test")

    def test_this_has_addr_type(self):
        t = type_of_expr(self.env, This())
        self.assertEqual(t.base.kind, BaseTypeKind.Addr)

    def test_msg_sender_has_addr_type(self):
        t = type_of_expr(self.env, MsgSender())
        self.assertEqual(t.base.kind, BaseTypeKind.Addr)

    def test_int_literal(self):
        t = type_of_expr(self.env, AtomExpr(IntLit(42)))
        self.assertEqual(t.base.kind, BaseTypeKind.UInt)

    def test_bool_literal(self):
        t = type_of_expr(self.env, AtomExpr(BoolLit(True)))
        self.assertEqual(t.base.kind, BaseTypeKind.Bool)

    def test_var_from_gamma(self):
        self.env.extend_gamma("x_0", trivial_reftype(uint_type()))
        t = type_of_expr(self.env, Var("x_0"))
        self.assertEqual(t.base.kind, BaseTypeKind.UInt)

    def test_comparison_returns_bool(self):
        t = type_of_expr(self.env, BinOp(BinOpKind.Gt, Var("x"), AtomExpr(IntLit(0))))
        self.assertEqual(t.base.kind, BaseTypeKind.Bool)


class TestStatementTyping(unittest.TestCase):
    def setUp(self):
        self.env = TypeEnv(contract_name="Test")
        self.env.storage["count"] = uint_type()
        self.env.extend_sigma("π_0")

    def test_skip_has_empty_effect(self):
        r = check_stmt(self.env, Skip())
        self.assertIsInstance(r.effect, EmptyEffect)

    def test_let_extends_gamma(self):
        s = Let("x_0", trivial_reftype(uint_type()), AtomExpr(IntLit(0)))
        r = check_stmt(self.env, s)
        self.assertIn("x_0", r.env.gamma)

    def test_read_produces_rd_effect(self):
        s = Read(bindings=(("count", "count_0"),), trace="π_0")
        r = check_stmt(self.env, s)
        self.assertIn("count_0", r.env.gamma)
        self.assertIn("rd(Test,count)", _effect_atoms(r.effect))

    def test_write_produces_wr_effect(self):
        s = Write(
            out_trace="π_1",
            assignments=((AtomExpr(IntLit(0)), "count"),),
            in_trace="π_0",
        )
        r = check_stmt(self.env, s)
        self.assertIn("π_1", r.env.sigma)
        self.assertIn("wr(Test,count)", _effect_atoms(r.effect))

    def test_seq_unions_effects(self):
        s = Seq(
            Read(bindings=(("count", "count_0"),), trace="π_0"),
            Write("π_1", ((AtomExpr(IntLit(0)), "count"),), "π_0"),
        )
        r = check_stmt(self.env, s)
        atoms = _effect_atoms(r.effect)
        self.assertIn("rd(Test,count)", atoms)
        self.assertIn("wr(Test,count)", atoms)


# ═══════════════════════════════════════════════════════════════════════════════
#  Unit tests for CEI checker
# ═══════════════════════════════════════════════════════════════════════════════


class TestCEIChecker(unittest.TestCase):
    def _make_contract(self, body) -> tuple:
        m = Method(
            name="test",
            params=(),
            in_trace="π_0",
            return_type=trivial_reftype(uint_type()),
            effect=EmptyEffect(),
            body=body,
            return_expr=AtomExpr(IntLit(0)),
            out_trace="π_0",
        )
        c = Contract(
            name="TestContract",
            storage=(StorageField("x", uint_type()),),
            structs=(),
            constructor=None,
            methods=(m,),
        )
        return c, m

    def test_write_before_call_is_safe(self):
        """Write before call → no CEI violation."""
        body = Seq(
            Write("π_1", ((AtomExpr(IntLit(0)), "x"),), "π_0"),
            Call(
                result_name="r",
                result_type=trivial_reftype(uint_type()),
                out_trace="π_2",
                addr=MsgSender(),
                method="call",
                args=(),
                value=AtomExpr(IntLit(0)),
                in_trace="π_1",
            ),
        )
        c, m = self._make_contract(body)
        diags = check_cei_method(c, m)
        self.assertEqual(len(diags), 0)

    def test_call_before_write_is_violation(self):
        """Call before write → CEI violation (reentrancy)."""
        body = Seq(
            Call(
                result_name="r",
                result_type=trivial_reftype(uint_type()),
                out_trace="π_1",
                addr=MsgSender(),
                method="call",
                args=(),
                value=AtomExpr(IntLit(0)),
                in_trace="π_0",
            ),
            Write("π_2", ((AtomExpr(IntLit(0)), "x"),), "π_1"),
        )
        c, m = self._make_contract(body)
        diags = check_cei_method(c, m)
        self.assertGreater(len(diags), 0)
        self.assertEqual(diags[0].severity, Severity.ERROR)
        self.assertIn("CEI violation", diags[0].message)
        self.assertIn("x", diags[0].message)

    def test_no_call_no_violation(self):
        """No external calls → no violation."""
        body = Write("π_1", ((AtomExpr(IntLit(0)), "x"),), "π_0")
        c, m = self._make_contract(body)
        diags = check_cei_method(c, m)
        self.assertEqual(len(diags), 0)


# ═══════════════════════════════════════════════════════════════════════════════
#  End-to-end tests (require solc)
# ═══════════════════════════════════════════════════════════════════════════════


class TestVulnerableContract(unittest.TestCase):
    """Vulnerable.sol must trigger a CEI violation error."""

    @classmethod
    def setUpClass(cls):
        cls.program = compile_to_program(FIXTURES / "Vulnerable.sol")
        cls.cei_diags = check_cei_program(cls.program)

    def test_cei_violation_detected(self):
        """The reentrancy-vulnerable withdraw() must be flagged."""
        errors = [d for d in self.cei_diags if d.severity == Severity.ERROR]
        self.assertGreater(len(errors), 0, "Expected CEI violation in Vulnerable.sol")

    def test_violation_mentions_withdraw(self):
        errors = [d for d in self.cei_diags if d.severity == Severity.ERROR]
        methods = {d.method for d in errors}
        self.assertIn("withdraw", methods)

    def test_violation_mentions_balances(self):
        errors = [d for d in self.cei_diags if d.severity == Severity.ERROR]
        messages = " ".join(d.message for d in errors)
        self.assertIn("balances", messages)

    def test_violation_mentions_external_call(self):
        errors = [d for d in self.cei_diags if d.severity == Severity.ERROR]
        messages = " ".join(d.message for d in errors)
        self.assertIn("external call", messages)


class TestSafeContract(unittest.TestCase):
    """Safe.sol must pass CEI analysis cleanly."""

    @classmethod
    def setUpClass(cls):
        cls.program = compile_to_program(FIXTURES / "Safe.sol")
        cls.cei_diags = check_cei_program(cls.program)

    def test_no_cei_violations(self):
        errors = [d for d in self.cei_diags if d.severity == Severity.ERROR]
        self.assertEqual(
            len(errors), 0, f"Unexpected CEI violations in Safe.sol: {errors}"
        )


class TestLegacyReentrancyLowering(unittest.TestCase):
    """Legacy low-level call syntax should still be CEI-checkable."""

    @classmethod
    def setUpClass(cls):
        cls.program = compile_to_program(FIXTURES / "ReentranceLegacy.sol")
        cls.cei_diags = check_cei_program(cls.program)

    def test_legacy_call_value_triggers_cei_violation(self):
        errors = [d for d in self.cei_diags if d.severity == Severity.ERROR]
        self.assertGreater(
            len(errors),
            0,
            "Expected CEI violation for legacy msg.sender.call.value(amount)() pattern",
        )

    def test_legacy_violation_mentions_withdraw(self):
        methods = {d.method for d in self.cei_diags if d.severity == Severity.ERROR}
        self.assertIn("withdraw", methods)


class TestStorageAliasReentrancyLowering(unittest.TestCase):
    """Storage aliases from old Solidity syntax should preserve CEI signal."""

    @classmethod
    def setUpClass(cls):
        cls.program = compile_to_program(FIXTURES / "ReentranceStorageAlias.sol")
        cls.cei_diags = check_cei_program(cls.program)

    def test_storage_alias_member_write_triggers_cei_violation(self):
        errors = [d for d in self.cei_diags if d.severity == Severity.ERROR]
        self.assertGreater(
            len(errors),
            0,
            "Expected CEI violation when storage-alias write occurs after low-level call",
        )

    def test_storage_alias_violation_mentions_collect(self):
        methods = {d.method for d in self.cei_diags if d.severity == Severity.ERROR}
        self.assertIn("collect", methods)


class TestModifierReentrancyLowering(unittest.TestCase):
    """Modifier bodies should be inlined so CEI sees call-before-write order."""

    @classmethod
    def setUpClass(cls):
        cls.program = compile_to_program(FIXTURES / "ModifierReentrancy.sol")
        cls.cei_diags = check_cei_program(cls.program)

    def test_modifier_external_check_triggers_cei_violation(self):
        errors = [d for d in self.cei_diags if d.severity == Severity.ERROR]
        self.assertGreater(
            len(errors),
            0,
            "Expected CEI violation when modifier external call precedes state write",
        )

    def test_modifier_violation_mentions_withdraw(self):
        methods = {d.method for d in self.cei_diags if d.severity == Severity.ERROR}
        self.assertIn("withdraw", methods)


class TestDiagnosticFormatting(unittest.TestCase):
    def test_no_issues(self):
        self.assertIn("No issues", format_diagnostics([]))

    def test_error_format(self):
        d = Diagnostic(Severity.ERROR, "C", "f", "bad thing", "details")
        out = format_diagnostics([d])
        self.assertIn("[ERROR]", out)
        self.assertIn("C.f", out)
        self.assertIn("bad thing", out)
        self.assertIn("1 error", out)


# ═══════════════════════════════════════════════════════════════════════════════
#  Z3 SMT verification condition tests
# ═══════════════════════════════════════════════════════════════════════════════


class TestSmtContext(unittest.TestCase):
    """Test Z3 encoding and VC discharge directly."""

    def test_qualifier_true_is_valid(self):
        """QTrue should always be valid."""
        from resolver.smt import SmtContext, VCStatus
        ctx = SmtContext()
        vc = ctx.check_valid(QTrue(), "trivial")
        self.assertEqual(vc.status, VCStatus.VALID)

    def test_provable_vc_subtraction_nonneg(self):
        """x >= y ⊨ x - y >= 0  — Z3 should prove this."""
        from resolver.smt import SmtContext, VCStatus
        ctx = SmtContext()
        # Assume: x >= y
        ctx.add_assumption(Compare(CmpOp.Ge, Var("x"), Var("y")))
        # Check: x - y >= 0
        vc = ctx.check_valid(
            Compare(CmpOp.Ge,
                    BinOp(BinOpKind.Sub, Var("x"), Var("y")),
                    AtomExpr(IntLit(0))),
            "subtraction non-negative")
        self.assertEqual(vc.status, VCStatus.VALID)

    def test_unprovable_vc_without_guard(self):
        """Without x >= y, Z3 should NOT prove x - y >= 0."""
        from resolver.smt import SmtContext, VCStatus
        ctx = SmtContext()
        # No assumptions — just check x - y >= 0 for arbitrary x, y
        vc = ctx.check_valid(
            Compare(CmpOp.Ge,
                    BinOp(BinOpKind.Sub, Var("x"), Var("y")),
                    AtomExpr(IntLit(0))),
            "unguarded subtraction")
        self.assertEqual(vc.status, VCStatus.INVALID)

    def test_equality_vc(self):
        """x == 5 ⊨ x > 0  — should be provable."""
        from resolver.smt import SmtContext, VCStatus
        ctx = SmtContext()
        ctx.add_assumption(Compare(CmpOp.Eq, Var("x"), AtomExpr(IntLit(5))))
        vc = ctx.check_valid(
            Compare(CmpOp.Gt, Var("x"), AtomExpr(IntLit(0))),
            "positive from equality")
        self.assertEqual(vc.status, VCStatus.VALID)

    def test_z3_expr_encoding(self):
        """Test encoding of binary operations to Z3."""
        from resolver.smt import SmtContext
        ctx = SmtContext()
        z3_e = ctx.expr_to_z3(BinOp(BinOpKind.Add, Var("a"), AtomExpr(IntLit(1))))
        # Should produce  a + 1
        self.assertIsNotNone(z3_e)

    def test_bool_coercion(self):
        """Test that boolean/integer coercion works in comparisons."""
        from resolver.smt import SmtContext, VCStatus
        ctx = SmtContext()
        # success != false  where success is bool
        vc = ctx.check_valid(
            Compare(CmpOp.Neq, Var("success"), AtomExpr(BoolLit(False))),
            "bool coercion")
        # Not provable without assumptions — should be invalid
        self.assertEqual(vc.status, VCStatus.INVALID)


class TestZ3TypeCheckerIntegration(unittest.TestCase):
    """Test that Z3 VCs are generated during type checking."""

    def test_assert_generates_vc(self):
        """Assert should generate a VC checked by Z3."""
        from resolver.smt import SmtContext
        smt = SmtContext()
        env = TypeEnv(contract_name="Test", smt=smt)
        env.storage["x"] = uint_type()
        env.extend_sigma("π_0")

        # assert x > 0  without any assumptions
        diags = []
        body = Assert(qualifier=Compare(CmpOp.Gt, Var("x"), AtomExpr(IntLit(0))))
        check_stmt(env, body, diags)

        # Should have generated at least one VC
        self.assertGreater(len(smt.vc_log), 0)

    def test_guarded_assert_is_valid(self):
        """assert x > 0 after assume x > 5 should be provable."""
        from resolver.smt import SmtContext, VCStatus
        smt = SmtContext()
        env = TypeEnv(contract_name="Test", smt=smt)
        env.extend_sigma("π_0")

        diags = []
        # assume x > 5; assert x > 0
        from resolver.resol_ast import Assume
        body = Seq(
            Assume(qualifier=Compare(CmpOp.Gt, Var("x"), AtomExpr(IntLit(5)))),
            Assert(qualifier=Compare(CmpOp.Gt, Var("x"), AtomExpr(IntLit(0)))),
        )
        check_stmt(env, body, diags)

        # The VC should be VALID (x > 5 ⊨ x > 0)
        valid_count = sum(1 for _, vc in smt.vc_log if vc.status == VCStatus.VALID)
        self.assertGreater(valid_count, 0)


class TestZ3EndToEnd(unittest.TestCase):
    """E2E: Z3 generates VCs when type-checking compiled contracts."""

    @classmethod
    def setUpClass(cls):
        cls.vuln_program = compile_to_program(FIXTURES / "Vulnerable.sol")
        cls.safe_program = compile_to_program(FIXTURES / "Safe.sol")

    def test_vulnerable_type_check_generates_vcs(self):
        """Type-checking Vulnerable.sol should produce Z3 VC info diagnostics."""
        diags = check_program(self.vuln_program)
        info_diags = [d for d in diags if d.severity == Severity.INFO]
        # Should have at least some VC statistics
        vc_infos = [d for d in info_diags if "Z3 checked" in d.message]
        self.assertGreater(len(vc_infos), 0, "Expected Z3 VC reports")

    def test_safe_type_check_generates_vcs(self):
        """Type-checking Safe.sol should produce Z3 VC info diagnostics."""
        diags = check_program(self.safe_program)
        info_diags = [d for d in diags if d.severity == Severity.INFO]
        vc_infos = [d for d in info_diags if "Z3 checked" in d.message]
        self.assertGreater(len(vc_infos), 0, "Expected Z3 VC reports")


# ═══════════════════════════════════════════════════════════════════════════════
#  Helpers
# ═══════════════════════════════════════════════════════════════════════════════


def _effect_atoms(eff) -> set[str]:
    from resolver.typechecker import _collect_effect_atoms
    return _collect_effect_atoms(eff)


if __name__ == "__main__":
    unittest.main()

