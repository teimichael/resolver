"""Tests for arithmetic overflow/underflow checker behavior."""

import unittest

from resolver.arithmetic_checker import check_arithmetic_method
from resolver.diagnostics import Severity
from resolver.resol_ast import (
    AtomExpr,
    BinOp,
    BinOpKind,
    Contract,
    EmptyEffect,
    IntLit,
    Let,
    Method,
    Seq,
    StorageField,
    Var,
    Write,
    trivial_reftype,
    uint_type,
)


class TestArithmeticChecker(unittest.TestCase):
    def _make_method(self, body):
        return Method(
            name="run",
            params=(),
            in_trace="pi_0",
            return_type=trivial_reftype(uint_type()),
            effect=EmptyEffect(),
            body=body,
            return_expr=AtomExpr(IntLit(0)),
            out_trace="pi_1",
        )

    def _make_contract(self):
        return Contract(
            name="TestArithmetic",
            storage=(StorageField("count", uint_type()),),
            structs=(),
            constructor=None,
            methods=(),
        )

    def test_detects_risky_arithmetic_through_let_alias(self):
        body = Seq(
            Let(
                "tmp_1",
                trivial_reftype(uint_type()),
                BinOp(BinOpKind.Add, Var("count_0"), Var("input_0")),
            ),
            Write("pi_1", ((Var("tmp_1"), "count"),), "pi_0"),
        )
        contract = self._make_contract()
        method = self._make_method(body)

        diags = check_arithmetic_method(contract, method)

        self.assertGreater(len(diags), 0)
        self.assertEqual(diags[0].severity, Severity.WARNING)
        self.assertIn("Potential arithmetic overflow/underflow", diags[0].message)


if __name__ == "__main__":
    unittest.main()
