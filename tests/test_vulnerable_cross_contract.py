"""Unauthorized delegatecall tests for cross-contract vulnerability detection."""

import unittest
from pathlib import Path

from resolver.compiler import compile_to_program
from resolver.diagnostics import Severity
from resolver.resol_ast import (
    Assert,
    Call,
    Compare,
    CmpOp,
    Contract,
    DelegateCall,
    EmptyEffect,
    IntLit,
    InvkEffect,
    Method,
    Param,
    Program,
    QualifiedField,
    Read,
    ReadEffect,
    Seq,
    StorageField,
    This,
    UnionEffect,
    Var,
    Write,
    WriteEffect,
    AtomExpr,
    addr_type,
    bool_type,
    trivial_reftype,
    uint_type,
)
from resolver.typechecker import check_program


FIXTURES = Path(__file__).parent / "fixtures"


def _make_method(name, params, body, effect=None, in_trace="π_0", out_trace="π_1"):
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
    return Contract(
        name=name,
        storage=tuple(StorageField(n, t) for n, t in storage),
        structs=(),
        constructor=constructor,
        methods=tuple(methods),
    )


class TestUnauthorizedDelegationFixture(unittest.TestCase):
    """Compile the proxy/plugin fixture and confirm delegatecall lowering."""

    @classmethod
    def setUpClass(cls):
        cls.program = compile_to_program(FIXTURES / "UnauthorizedDelegation.sol")

    def _stmt_has_delegatecall(self, stmt, method_name):
        if isinstance(stmt, DelegateCall):
            return stmt.method == method_name
        if isinstance(stmt, Seq):
            return (
                self._stmt_has_delegatecall(stmt.first, method_name)
                or self._stmt_has_delegatecall(stmt.second, method_name)
            )
        return False

    def test_proxy_and_plugin_compiled(self):
        names = {c.name for c in self.program.contracts}
        self.assertIn("VaultProxy", names)
        self.assertIn("Plugin", names)

    def test_run_plugin_lowers_delegatecall(self):
        proxy = next(c for c in self.program.contracts if c.name == "VaultProxy")
        run_plugin = next(m for m in proxy.methods if m.name == "runPlugin")
        self.assertTrue(
            self._stmt_has_delegatecall(run_plugin.body, "delegatecall"),
            "VaultProxy.runPlugin should lower impl.delegatecall(...) as a DelegateCall",
        )


class TestUnauthorizedDelegationSpec(unittest.TestCase):
    """Show that delegatecall violates the proxy's owner-preservation policy."""

    def _build_program(self):
        plugin_run_body = Write(
            "π_1",
            ((Var("attacker"), "owner"),),
            "π_0",
        )
        plugin_run = _make_method(
            "run",
            [Param("attacker", trivial_reftype(addr_type()))],
            plugin_run_body,
            effect=WriteEffect(This(), QualifiedField("Plugin", "owner")),
        )
        plugin = _make_contract(
            "Plugin",
            [("owner", addr_type())],
            [plugin_run],
        )

        proxy_run_body = Seq(
            Read(bindings=(("owner", "owner_0"),), trace="π_0"),
            Seq(
                DelegateCall(
                    result_name="ok",
                    result_type=trivial_reftype(bool_type()),
                    out_trace="π_1",
                    addr=Var("impl"),
                    method="run",
                    args=(Var("attacker"),),
                    in_trace="π_0",
                ),
                Seq(
                    Read(bindings=(("owner", "owner_1"),), trace="π_1"),
                    Assert(
                        qualifier=Compare(CmpOp.Eq, Var("owner_1"), Var("owner_0"))
                    ),
                ),
            ),
        )
        proxy_run = _make_method(
            "runPlugin",
            [
                Param("impl", trivial_reftype(addr_type())),
                Param("attacker", trivial_reftype(addr_type())),
            ],
            proxy_run_body,
            effect=UnionEffect(
                ReadEffect(This(), QualifiedField("VaultProxy", "owner")),
                InvkEffect(Var("impl"), "run"),
            ),
            out_trace="π_1",
        )
        proxy = _make_contract(
            "VaultProxy",
            [("owner", addr_type())],
            [proxy_run],
        )
        return Program(contracts=(plugin, proxy))

    def test_delegatecall_breaks_owner_preservation_assertion(self):
        prog = self._build_program()
        diags = check_program(prog)

        proxy_assert_warnings = [
            d for d in diags
            if d.contract == "VaultProxy"
            and d.severity == Severity.WARNING
            and "Assertion may not hold" in d.message
        ]
        self.assertGreater(
            len(proxy_assert_warnings),
            0,
            "Expected owner-preservation assertion to become unprovable after delegatecall",
        )

    def test_delegatecall_rebinds_plugin_write_to_proxy_owner(self):
        prog = self._build_program()
        diags = check_program(prog)

        proxy_effect_warnings = [
            d for d in diags
            if d.contract == "VaultProxy"
            and d.method == "runPlugin"
            and d.severity == Severity.WARNING
            and "Synthesized effect wr(VaultProxy,owner) not declared" in d.message
        ]
        self.assertGreater(
            len(proxy_effect_warnings),
            0,
            "Expected delegatecall effect rebinding to attribute Plugin.owner writes to VaultProxy.owner",
        )


if __name__ == "__main__":
    unittest.main()