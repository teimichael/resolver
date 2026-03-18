"""
Arithmetic risk checker for Resol IR.

This pass reports potential integer overflow/underflow hotspots for arithmetic
that reaches storage writes. It also suppresses findings when common guard
patterns are present in method assertions (from lowered require/assert calls).
"""

from __future__ import annotations

from resolver.resol_ast import (
    AtomExpr,
    IntLit,
    Var,
    MsgSender,
    MsgValue,
    This,
    BinOp,
    BinOpKind,
    UnaryOp,
    MappingLit,
    StructLit,
    Compare,
    CmpOp,
    QAnd,
    QOr,
    QNot,
    Index,
    Update,
    FieldAccess,
    Skip,
    Let,
    Seq,
    Assert,
    Assume,
    If,
    While,
    Read,
    Write,
    Call,
    DelegateCall,
    Observe,
    Emit,
    Stmt,
    Method,
    Constructor,
    Contract,
    Program,
)
from resolver.diagnostics import Diagnostic, Severity


_RISKY_ARITH_BINOPS: set[BinOpKind] = {
    BinOpKind.Add,
    BinOpKind.Sub,
    BinOpKind.Mul,
    BinOpKind.Exp,
}


def _resolve_expr(expr, bindings: dict[str, object], seen: set[str] | None = None):
    """Inline SSA let-bound variables to expose arithmetic behind write aliases."""
    active = seen or set()

    match expr:
        case Var(name=name):
            bound = bindings.get(name)
            if bound is None or name in active:
                return expr
            next_seen = set(active)
            next_seen.add(name)
            return _resolve_expr(bound, bindings, next_seen)
        case BinOp(op=op, left=left, right=right):
            return BinOp(op, _resolve_expr(left, bindings, active), _resolve_expr(right, bindings, active))
        case UnaryOp(op=op, operand=operand):
            return UnaryOp(op, _resolve_expr(operand, bindings, active))
        case Index(base=base, index=index):
            return Index(_resolve_expr(base, bindings, active), _resolve_expr(index, bindings, active))
        case Update(base=base, index=index, value=value):
            return Update(
                _resolve_expr(base, bindings, active),
                _resolve_expr(index, bindings, active),
                _resolve_expr(value, bindings, active),
            )
        case FieldAccess(base=base, field_name=field_name):
            return FieldAccess(_resolve_expr(base, bindings, active), field_name)
        case MappingLit(entries=entries):
            return MappingLit(
                tuple((k, _resolve_expr(v, bindings, active)) for k, v in entries)
            )
        case StructLit(name=name, fields=fields):
            return StructLit(
                name,
                tuple((field, _resolve_expr(v, bindings, active)) for field, v in fields),
            )
        case _:
            return expr


def _contains_nonliteral_input(expr) -> bool:
    """Return True if an expression depends on variables/runtime inputs."""
    match expr:
        case AtomExpr():
            return False
        case Var() | MsgSender() | MsgValue() | This():
            return True
        case BinOp(left=left, right=right):
            return _contains_nonliteral_input(left) or _contains_nonliteral_input(right)
        case UnaryOp(operand=operand):
            return _contains_nonliteral_input(operand)
        case Index(base=base, index=index):
            return _contains_nonliteral_input(base) or _contains_nonliteral_input(index)
        case Update(base=base, index=index, value=value):
            return (
                _contains_nonliteral_input(base)
                or _contains_nonliteral_input(index)
                or _contains_nonliteral_input(value)
            )
        case FieldAccess(base=base, field_name=_):
            return _contains_nonliteral_input(base)
        case _:
            return True


def _collect_risky_arith(expr, out: list[BinOp]) -> None:
    """Collect risky arithmetic BinOp nodes in an expression."""
    match expr:
        case BinOp(op=op, left=left, right=right):
            if op in _RISKY_ARITH_BINOPS:
                if _contains_nonliteral_input(left) or _contains_nonliteral_input(right):
                    out.append(expr)
            _collect_risky_arith(left, out)
            _collect_risky_arith(right, out)
        case UnaryOp(operand=operand):
            _collect_risky_arith(operand, out)
        case Index(base=base, index=index):
            _collect_risky_arith(base, out)
            _collect_risky_arith(index, out)
        case Update(base=base, index=index, value=value):
            _collect_risky_arith(base, out)
            _collect_risky_arith(index, out)
            _collect_risky_arith(value, out)
        case FieldAccess(base=base, field_name=_):
            _collect_risky_arith(base, out)
        case _:
            return


def _collect_assert_quals(stmt: Stmt, out: list) -> None:
    """Collect assertion qualifiers reachable in the method body."""
    match stmt:
        case Assert(qualifier=qual):
            out.append(qual)
        case Seq(first=first, second=second):
            _collect_assert_quals(first, out)
            _collect_assert_quals(second, out)
        case If(cond=_, then_branch=then_branch, else_branch=else_branch, join=_):
            _collect_assert_quals(then_branch, out)
            _collect_assert_quals(else_branch, out)
        case While(join=_, cond=_, body=body):
            _collect_assert_quals(body, out)
        case _:
            return


def _contains_compare(qual, pred) -> bool:
    match qual:
        case Compare() as c:
            return pred(c)
        case QAnd(left=l, right=r) | QOr(left=l, right=r):
            return _contains_compare(l, pred) or _contains_compare(r, pred)
        case QNot(inner=i):
            return _contains_compare(i, pred)
        case _:
            return False


def _is_sub_guarded(left, right, asserts: list) -> bool:
    # Common pattern: require(b <= a) before computing a - b
    for qual in asserts:
        if _contains_compare(
            qual,
            lambda c: (
                (c.op == CmpOp.Le and c.left == right and c.right == left)
                or (c.op == CmpOp.Ge and c.left == left and c.right == right)
            ),
        ):
            return True
    return False


def _is_add_guarded(expr: BinOp, left, right, asserts: list) -> bool:
    # Common pattern: require(a + b >= a) or >= b
    for qual in asserts:
        if _contains_compare(
            qual,
            lambda c: (
                (c.op == CmpOp.Ge and c.left == expr and (c.right == left or c.right == right))
                or (c.op == CmpOp.Le and (c.left == left or c.left == right) and c.right == expr)
            ),
        ):
            return True
    return False


def _is_mul_guarded(expr: BinOp, left, right, asserts: list) -> bool:
    # Common SafeMath-like patterns:
    # 1) require(a == 0 || (a * b) / a == b)
    # 2) require(b == 0 || (a * b) / b == a)
    div_by_left = BinOp(BinOpKind.Div, expr, left)
    div_by_right = BinOp(BinOpKind.Div, expr, right)
    zero = AtomExpr(IntLit(0))

    def _pred(c: Compare) -> bool:
        return (
            # division-based guard
            (c.op == CmpOp.Eq and c.left == div_by_left and c.right == right)
            or (c.op == CmpOp.Eq and c.left == div_by_right and c.right == left)
            or (c.op == CmpOp.Eq and c.left == right and c.right == div_by_left)
            or (c.op == CmpOp.Eq and c.left == left and c.right == div_by_right)
            # zero short-circuit side of common pattern
            or (c.op == CmpOp.Eq and c.left == left and c.right == zero)
            or (c.op == CmpOp.Eq and c.left == right and c.right == zero)
            or (c.op == CmpOp.Eq and c.left == zero and c.right == left)
            or (c.op == CmpOp.Eq and c.left == zero and c.right == right)
        )

    for qual in asserts:
        if _contains_compare(qual, _pred):
            return True
    return False


def _is_guarded(expr: BinOp, asserts: list) -> bool:
    if expr.op == BinOpKind.Sub:
        return _is_sub_guarded(expr.left, expr.right, asserts)
    if expr.op == BinOpKind.Add:
        return _is_add_guarded(expr, expr.left, expr.right, asserts)
    if expr.op == BinOpKind.Mul:
        return _is_mul_guarded(expr, expr.left, expr.right, asserts)
    return False


def _diagnose_storage_expr(
    contract: str,
    method: str,
    expr,
    field_name: str,
    asserts: list,
    bindings: dict[str, object],
) -> list[Diagnostic]:
    expr = _resolve_expr(expr, bindings)
    risky_nodes: list[BinOp] = []
    _collect_risky_arith(expr, risky_nodes)
    if not risky_nodes:
        return []

    unguarded = [node for node in risky_nodes if not _is_guarded(node, asserts)]
    if not unguarded:
        return []

    ops_rendered = ", ".join(sorted({node.op.value for node in unguarded}))
    return [
        Diagnostic(
            severity=Severity.WARNING,
            contract=contract,
            method=method,
            message=(
                f"Potential arithmetic overflow/underflow in storage write `{field_name}` "
                f"(operators: {ops_rendered})"
            ),
            detail=(
                "No matching arithmetic safety guard was recognized for this write. "
                "Legacy Solidity arithmetic is unchecked by default. "
                "Add guards (require/assert), SafeMath-style checks, or a refinement spec."
            ),
        )
    ]


def _check_stmt(
    contract: str,
    method: str,
    stmt: Stmt,
    asserts: list,
    out: list[Diagnostic],
    bindings: dict[str, object],
) -> None:
    match stmt:
        case Skip() | Read() | Call() | DelegateCall() | Observe() | Emit() | Assert() | Assume():
            return
        case Let(name=name, typ=_, expr=expr):
            bindings[name] = expr
            return
        case Write(out_trace=_, assignments=assignments, in_trace=_):
            for expr, field_name in assignments:
                out.extend(_diagnose_storage_expr(contract, method, expr, field_name, asserts, bindings))
        case Seq(first=first, second=second):
            _check_stmt(contract, method, first, asserts, out, bindings)
            _check_stmt(contract, method, second, asserts, out, bindings)
        case If(cond=cond, then_branch=then_branch, else_branch=else_branch, join=_):
            _ = cond
            then_bindings = dict(bindings)
            else_bindings = dict(bindings)
            _check_stmt(contract, method, then_branch, asserts, out, then_bindings)
            _check_stmt(contract, method, else_branch, asserts, out, else_bindings)
        case While(join=_, cond=cond, body=body):
            _ = cond
            _check_stmt(contract, method, body, asserts, out, dict(bindings))
        case _:
            return


def check_arithmetic_method(contract: Contract, method: Method) -> list[Diagnostic]:
    diags: list[Diagnostic] = []
    asserts: list = []
    _collect_assert_quals(method.body, asserts)
    _check_stmt(contract.name, method.name, method.body, asserts, diags, {})
    return diags


def check_arithmetic_constructor(contract: Contract, ctor: Constructor) -> list[Diagnostic]:
    diags: list[Diagnostic] = []
    asserts: list = []
    _collect_assert_quals(ctor.body, asserts)
    _check_stmt(contract.name, "constructor", ctor.body, asserts, diags, {})
    return diags


def check_arithmetic_contract(contract: Contract) -> list[Diagnostic]:
    diags: list[Diagnostic] = []
    if contract.constructor:
        diags.extend(check_arithmetic_constructor(contract, contract.constructor))
    for method in contract.methods:
        diags.extend(check_arithmetic_method(contract, method))
    return diags


def check_arithmetic_program(program: Program) -> list[Diagnostic]:
    diags: list[Diagnostic] = []
    for contract in program.contracts:
        diags.extend(check_arithmetic_contract(contract))
    return diags
