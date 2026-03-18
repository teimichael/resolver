"""Unit tests for the Resol AST data model and printer."""

import unittest

from resolver.resol_ast import (
    MapType,
    StructType,
    RefinementType,
    AtomExpr,
    Var,
    MsgSender,
    This,
    BinOp,
    BinOpKind,
    IntLit,
    BoolLit,
    Index,
    FieldAccess,
    QTrue,
    Compare,
    CmpOp,
    QAnd,
    EmptyEffect,
    ReadEffect,
    WriteEffect,
    UnionEffect,
    QualifiedField,
    PhiBinding,
    JoinPoint,
    Skip,
    Let,
    Seq,
    Read,
    Write,
    If,
    Method,
    trivial_reftype,
    uint_type,
    bool_type,
    addr_type,
    seq_stmts,
)
from resolver.printer import (
    pp_type,
    pp_reftype,
    pp_expr,
    pp_qualifier,
    pp_effect,
    pp_stmt,
    pp_method,
)


class TestResolTypes(unittest.TestCase):
    def test_base_type_printing(self):
        self.assertEqual(pp_type(uint_type()), "UInt")
        self.assertEqual(pp_type(bool_type()), "Bool")
        self.assertEqual(pp_type(addr_type()), "Addr")

    def test_map_type_printing(self):
        t = MapType(addr_type(), uint_type())
        self.assertEqual(pp_type(t), "Map(Addr, UInt)")

    def test_struct_type_printing(self):
        t = StructType("MyStruct")
        self.assertEqual(pp_type(t), "Struct MyStruct")

    def test_refinement_trivial(self):
        rt = trivial_reftype(uint_type())
        self.assertEqual(pp_reftype(rt), "UInt")

    def test_refinement_with_qualifier(self):
        rt = RefinementType(
            base=uint_type(),
            qualifier=Compare(CmpOp.Ge, Var("ν"), AtomExpr(IntLit(0))),
        )
        self.assertEqual(pp_reftype(rt), "{ν:UInt | ν >= 0}")


class TestResolExpressions(unittest.TestCase):
    def test_literal(self):
        self.assertEqual(pp_expr(AtomExpr(IntLit(42))), "42")
        self.assertEqual(pp_expr(AtomExpr(BoolLit(True))), "true")

    def test_var(self):
        self.assertEqual(pp_expr(Var("x_0")), "x_0")

    def test_msg_sender(self):
        self.assertEqual(pp_expr(MsgSender()), "msg.sender")

    def test_this(self):
        self.assertEqual(pp_expr(This()), "this")

    def test_binop(self):
        e = BinOp(BinOpKind.Add, Var("x"), AtomExpr(IntLit(1)))
        self.assertEqual(pp_expr(e), "(x + 1)")

    def test_index(self):
        e = Index(Var("balances"), Var("addr"))
        self.assertEqual(pp_expr(e), "balances[addr]")

    def test_field_access(self):
        e = FieldAccess(Var("s"), "x")
        self.assertEqual(pp_expr(e), "s.x")


class TestResolQualifiers(unittest.TestCase):
    def test_true(self):
        self.assertEqual(pp_qualifier(QTrue()), "true")

    def test_compare(self):
        q = Compare(CmpOp.Gt, Var("x"), AtomExpr(IntLit(0)))
        self.assertEqual(pp_qualifier(q), "x > 0")

    def test_and(self):
        q = QAnd(
            Compare(CmpOp.Ge, Var("x"), AtomExpr(IntLit(0))),
            Compare(CmpOp.Le, Var("x"), AtomExpr(IntLit(100))),
        )
        self.assertEqual(pp_qualifier(q), "(x >= 0 ∧ x <= 100)")


class TestResolEffects(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(pp_effect(EmptyEffect()), "∅")

    def test_read(self):
        e = ReadEffect(This(), QualifiedField("C", "x"))
        self.assertEqual(pp_effect(e), "rd(this, (C, x))")

    def test_union(self):
        e = UnionEffect(
            WriteEffect(This(), QualifiedField("C", "x")),
            ReadEffect(This(), QualifiedField("C", "x")),
        )
        self.assertEqual(pp_effect(e), "wr(this, (C, x)) ∪ rd(this, (C, x))")


class TestResolStatements(unittest.TestCase):
    def test_skip(self):
        self.assertEqual(pp_stmt(Skip()), "skip")

    def test_let(self):
        s = Let("x_0", trivial_reftype(uint_type()), AtomExpr(IntLit(42)))
        self.assertEqual(pp_stmt(s), "let x_0:UInt = 42")

    def test_read(self):
        s = Read(bindings=(("count", "count_0"),), trace="π_0")
        self.assertEqual(pp_stmt(s), "read count as count_0 at π_0")

    def test_write(self):
        s = Write(
            out_trace="π_1",
            assignments=((AtomExpr(IntLit(0)), "count"),),
            in_trace="π_0",
        )
        self.assertEqual(pp_stmt(s), "let π_1 = write 0 to count from π_0")

    def test_seq(self):
        s = Seq(
            Read(bindings=(("x", "x_0"),), trace="π_0"),
            Write("π_1", ((Var("x_0"), "x"),), "π_0"),
        )
        result = pp_stmt(s)
        self.assertIn("read x as x_0 at π_0", result)
        self.assertIn("let π_1 = write x_0 to x from π_0", result)

    def test_if_with_join(self):
        s = If(
            cond=Var("c"),
            then_branch=Let("x_1", trivial_reftype(uint_type()), AtomExpr(IntLit(1))),
            else_branch=Let("x_2", trivial_reftype(uint_type()), AtomExpr(IntLit(2))),
            join=JoinPoint(
                bindings=(
                    PhiBinding("x_3", trivial_reftype(uint_type()), "x_1", "x_2"),
                ),
                trace_name="π_2",
                trace_left="π_0",
                trace_right="π_1",
            ),
        )
        result = pp_stmt(s)
        self.assertIn("if c then", result)
        self.assertIn("join", result)
        self.assertIn("Φ(x_1, x_2)", result)


class TestResolMethodPrinting(unittest.TestCase):
    def test_simple_method(self):
        m = Method(
            name="get",
            params=(),
            in_trace="π_0",
            return_type=trivial_reftype(uint_type()),
            effect=ReadEffect(This(), QualifiedField("C", "x")),
            body=Seq(
                Read(bindings=(("x", "x_0"),), trace="π_0"),
                Let("__ret_0", trivial_reftype(uint_type()), Var("x_0")),
            ),
            return_expr=Var("__ret_0"),
            out_trace="π_0",
        )
        result = pp_method(m)
        self.assertIn("fun get(π_0:Trace)", result)
        self.assertIn("UInt × Trace eff rd(this, (C, x))", result)
        self.assertIn("read x as x_0 at π_0", result)


class TestSeqStmts(unittest.TestCase):
    def test_empty(self):
        result = seq_stmts([])
        self.assertIsInstance(result, Skip)

    def test_single(self):
        s = Let("x", trivial_reftype(uint_type()), AtomExpr(IntLit(0)))
        result = seq_stmts([s])
        self.assertIs(result, s)

    def test_multiple(self):
        s1 = Let("x", trivial_reftype(uint_type()), AtomExpr(IntLit(0)))
        s2 = Let("y", trivial_reftype(uint_type()), AtomExpr(IntLit(1)))
        result = seq_stmts([s1, s2])
        self.assertIsInstance(result, Seq)


if __name__ == "__main__":
    unittest.main()
