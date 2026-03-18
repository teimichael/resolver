"""
Resol AST — Python data model for the Resol intermediate language.

Follows the grammar in Figure 1 of resoltype.tex.  Every syntactic category
is a frozen dataclass so that AST nodes are immutable and hashable.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, auto
from typing import Sequence


# ─── Base Types ───────────────────────────────────────────────────────────────


class BaseTypeKind(Enum):
    UInt = auto()
    Int = auto()
    Bool = auto()
    Addr = auto()
    Wei = auto()
    Trace = auto()
    Action = auto()


@dataclass(frozen=True, slots=True)
class BaseType:
    kind: BaseTypeKind


@dataclass(frozen=True, slots=True)
class MapType:
    key_type: "Type"
    val_type: "Type"


@dataclass(frozen=True, slots=True)
class StructType:
    name: str


# Union of all Resol types
Type = BaseType | MapType | StructType


# ─── Refinement Types ────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class RefinementType:
    """{ ν : T | φ }"""

    base: Type
    qualifier: "Qualifier"


# ─── Atoms ────────────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class IntLit:
    value: int


@dataclass(frozen=True, slots=True)
class BoolLit:
    value: bool


@dataclass(frozen=True, slots=True)
class AddrLit:
    value: str  # hex address


Atom = IntLit | BoolLit | AddrLit


# ─── Expressions ──────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class AtomExpr:
    atom: Atom


@dataclass(frozen=True, slots=True)
class Var:
    name: str


@dataclass(frozen=True, slots=True)
class MsgSender:
    pass


@dataclass(frozen=True, slots=True)
class MsgValue:
    pass


@dataclass(frozen=True, slots=True)
class This:
    pass


class BinOpKind(Enum):
    Add = "+"
    Sub = "-"
    Mul = "*"
    Div = "/"
    Mod = "%"
    Eq = "=="
    Neq = "!="
    Lt = "<"
    Gt = ">"
    Le = "<="
    Ge = ">="
    And = "&&"
    Or = "||"
    Exp = "**"
    BitAnd = "&"
    BitOr = "|"
    BitXor = "^"
    Shl = "<<"
    Shr = ">>"


@dataclass(frozen=True, slots=True)
class BinOp:
    op: BinOpKind
    left: "Expr"
    right: "Expr"


@dataclass(frozen=True, slots=True)
class UnaryOp:
    op: str  # "!" or "-" or "~"
    operand: "Expr"


@dataclass(frozen=True, slots=True)
class MappingLit:
    entries: tuple[tuple[Atom, "Expr"], ...]


@dataclass(frozen=True, slots=True)
class StructLit:
    name: str
    fields: tuple[tuple[str, "Expr"], ...]


@dataclass(frozen=True, slots=True)
class Index:
    """e1[e2]"""

    base: "Expr"
    index: "Expr"


@dataclass(frozen=True, slots=True)
class Update:
    """e1[e2 ◁ e3]  — functional map update"""

    base: "Expr"
    index: "Expr"
    value: "Expr"


@dataclass(frozen=True, slots=True)
class FieldAccess:
    """e.h"""

    base: "Expr"
    field_name: str


Expr = (
    AtomExpr
    | Var
    | MsgSender
    | MsgValue
    | This
    | BinOp
    | UnaryOp
    | MappingLit
    | StructLit
    | Index
    | Update
    | FieldAccess
)


# ─── Qualified Fields ────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class QualifiedField:
    """(C, g)"""

    contract: str
    field_name: str


# ─── Logical Terms ───────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class StateObs:
    """State_{ℓ}(π, a)"""

    field: QualifiedField
    trace: str
    addr: "Expr"


@dataclass(frozen=True, slots=True)
class FldProj:
    """Fld_h(t)"""

    field_name: str
    term: "LogicalTerm"


@dataclass(frozen=True, slots=True)
class Sel:
    """Sel(t1, t2)"""

    map_term: "LogicalTerm"
    key_term: "LogicalTerm"


@dataclass(frozen=True, slots=True)
class SumAgg:
    """Sum(t)"""

    term: "LogicalTerm"


@dataclass(frozen=True, slots=True)
class LogicalVar:
    name: str


LogicalTerm = Expr | LogicalVar | StateObs | FldProj | Sel | SumAgg


# ─── Qualifiers ──────────────────────────────────────────────────────────────


class CmpOp(Enum):
    Eq = "=="
    Neq = "!="
    Lt = "<"
    Gt = ">"
    Le = "<="
    Ge = ">="


@dataclass(frozen=True, slots=True)
class QTrue:
    """⊤"""

    pass


@dataclass(frozen=True, slots=True)
class Compare:
    op: CmpOp
    left: LogicalTerm
    right: LogicalTerm


@dataclass(frozen=True, slots=True)
class QAnd:
    left: "Qualifier"
    right: "Qualifier"


@dataclass(frozen=True, slots=True)
class QOr:
    left: "Qualifier"
    right: "Qualifier"


@dataclass(frozen=True, slots=True)
class QNot:
    inner: "Qualifier"


Qualifier = QTrue | Compare | QAnd | QOr | QNot


# ─── Actions ─────────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class CallAction:
    addr: Expr
    method: str


@dataclass(frozen=True, slots=True)
class DelegateAction:
    addr: Expr
    method: str


@dataclass(frozen=True, slots=True)
class TransferAction:
    addr: Expr


@dataclass(frozen=True, slots=True)
class CreateAction:
    contract: str


@dataclass(frozen=True, slots=True)
class SelfDestructAction:
    addr: Expr


Action = (
    CallAction | DelegateAction | TransferAction | CreateAction | SelfDestructAction
)


# ─── Effects ─────────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class EmptyEffect:
    pass


@dataclass(frozen=True, slots=True)
class ReadEffect:
    addr: Expr
    field: QualifiedField


@dataclass(frozen=True, slots=True)
class WriteEffect:
    addr: Expr
    field: QualifiedField


@dataclass(frozen=True, slots=True)
class SendEffect:
    addr: Expr


@dataclass(frozen=True, slots=True)
class InvkEffect:
    addr: Expr
    method: str


@dataclass(frozen=True, slots=True)
class UnionEffect:
    left: "Effect"
    right: "Effect"


Effect = EmptyEffect | ReadEffect | WriteEffect | SendEffect | InvkEffect | UnionEffect


# ─── Join Points ─────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class PhiBinding:
    """x : τ = Φ(x1, x2)"""

    name: str
    typ: RefinementType
    left: str
    right: str


@dataclass(frozen=True, slots=True)
class JoinPoint:
    """⟨ φ-bindings ; π : Trace = Φ(π1, π2) ⟩"""

    bindings: tuple[PhiBinding, ...]
    trace_name: str
    trace_left: str
    trace_right: str


# ─── Statements ──────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class Skip:
    pass


@dataclass(frozen=True, slots=True)
class Let:
    name: str
    typ: RefinementType
    expr: Expr


@dataclass(frozen=True, slots=True)
class Seq:
    first: "Stmt"
    second: "Stmt"


@dataclass(frozen=True, slots=True)
class Assert:
    qualifier: Qualifier


@dataclass(frozen=True, slots=True)
class Assume:
    qualifier: Qualifier


@dataclass(frozen=True, slots=True)
class If:
    cond: Expr
    then_branch: "Stmt"
    else_branch: "Stmt"
    join: JoinPoint


@dataclass(frozen=True, slots=True)
class While:
    join: JoinPoint
    cond: Expr
    body: "Stmt"


@dataclass(frozen=True, slots=True)
class Read:
    """read g_i as x_i at π"""

    bindings: tuple[tuple[str, str], ...]  # (field_name, var_name)
    trace: str


@dataclass(frozen=True, slots=True)
class Write:
    """let π_{k+1} = write e_i to g_i from π_k"""

    out_trace: str
    assignments: tuple[tuple[Expr, str], ...]  # (expr, field_name)
    in_trace: str


@dataclass(frozen=True, slots=True)
class Observe:
    """ghost y:T = observe(a, ℓ, π)"""

    name: str
    typ: Type
    addr: Expr
    field: QualifiedField
    trace: str


@dataclass(frozen=True, slots=True)
class Call:
    """let (x:τ, π_{k+1}) = call a.f(args) with e_v from π_k"""

    result_name: str
    result_type: RefinementType
    out_trace: str
    addr: Expr
    method: str
    args: tuple[Expr, ...]
    value: Expr
    in_trace: str


@dataclass(frozen=True, slots=True)
class DelegateCall:
    """let (x:τ, π_{k+1}) = delegatecall a.f(args) from π_k"""

    result_name: str
    result_type: RefinementType
    out_trace: str
    addr: Expr
    method: str
    args: tuple[Expr, ...]
    in_trace: str


@dataclass(frozen=True, slots=True)
class Emit:
    """let π_{k+1} = emit α from π_k"""

    out_trace: str
    action: Action
    in_trace: str


Stmt = (
    Skip
    | Let
    | Seq
    | Assert
    | Assume
    | If
    | While
    | Read
    | Write
    | Observe
    | Call
    | DelegateCall
    | Emit
)


# ─── Top-Level Declarations ─────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class Param:
    name: str
    typ: RefinementType


@dataclass(frozen=True, slots=True)
class StructFieldDecl:
    name: str
    typ: Type


@dataclass(frozen=True, slots=True)
class StructDef:
    name: str
    fields: tuple[StructFieldDecl, ...]


@dataclass(frozen=True, slots=True)
class StorageField:
    name: str
    typ: Type


@dataclass(frozen=True, slots=True)
class Constructor:
    params: tuple[Param, ...]
    in_trace: str
    effect: Effect
    body: Stmt
    out_trace: str


@dataclass(frozen=True, slots=True)
class Method:
    name: str
    params: tuple[Param, ...]
    in_trace: str
    return_type: RefinementType
    effect: Effect
    body: Stmt
    return_expr: Expr
    out_trace: str


@dataclass(frozen=True, slots=True)
class Contract:
    name: str
    storage: tuple[StorageField, ...]
    structs: tuple[StructDef, ...]
    constructor: Constructor | None
    methods: tuple[Method, ...]


@dataclass(frozen=True, slots=True)
class Program:
    contracts: tuple[Contract, ...]


# ─── Convenience constructors ────────────────────────────────────────────────


def trivial_reftype(base: Type) -> RefinementType:
    """{ ν : T | true }"""
    return RefinementType(base=base, qualifier=QTrue())


def uint_type() -> Type:
    return BaseType(BaseTypeKind.UInt)


def int_type() -> Type:
    return BaseType(BaseTypeKind.Int)


def bool_type() -> Type:
    return BaseType(BaseTypeKind.Bool)


def addr_type() -> Type:
    return BaseType(BaseTypeKind.Addr)


def wei_type() -> Type:
    return BaseType(BaseTypeKind.Wei)


def trace_type() -> Type:
    return BaseType(BaseTypeKind.Trace)


def seq_stmts(stmts: Sequence[Stmt]) -> Stmt:
    """Chain a list of statements into nested Seq nodes."""
    if not stmts:
        return Skip()
    result = stmts[0]
    for s in stmts[1:]:
        result = Seq(result, s)
    return result
