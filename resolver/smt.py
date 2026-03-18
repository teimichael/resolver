"""
SMT interface — translates Resol qualifiers and expressions to Z3 formulas.

Provides the verification-condition (VC) layer for ResolType:
  • SmtContext — manages Z3 solver state, variable declarations, and
    uninterpreted functions for trace-indexed state
  • qualifier_to_z3 / expr_to_z3 — encode AST nodes into Z3 terms
  • check_valid — discharge  Ξ ⊨ φ  via  Solver.check(¬φ)
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, auto

import z3

from resolver.resol_ast import (
    # expressions
    AtomExpr, Var, MsgSender, MsgValue, This,
    BinOp, BinOpKind, UnaryOp,
    IntLit, BoolLit, AddrLit,
    Index, Update, FieldAccess, QTrue, Compare, CmpOp, QAnd, QOr, QNot, Qualifier,
    # types
    BaseType, BaseTypeKind, MapType, Type,
)


# ═══════════════════════════════════════════════════════════════════════════════
#  VC result
# ═══════════════════════════════════════════════════════════════════════════════


class VCStatus(Enum):
    VALID = auto()
    INVALID = auto()
    UNKNOWN = auto()


@dataclass
class VCResult:
    """Outcome of a verification-condition check."""
    status: VCStatus
    counterexample: str = ""  # human-readable model if INVALID


# ═══════════════════════════════════════════════════════════════════════════════
#  SMT Context
# ═══════════════════════════════════════════════════════════════════════════════


class SmtContext:
    """
    Manages Z3 solver state for a single method check.

    Variables, trace-indexed state functions, and path-condition assumptions
    are declared incrementally as the type checker walks the statement tree.
    """

    def __init__(self, timeout_ms: int = 5000) -> None:
        self.solver = z3.Solver()
        self.solver.set("timeout", timeout_ms)

        # Cache of declared Z3 constants  (name → z3.ExprRef)
        self._consts: dict[str, z3.ExprRef] = {}

        # Uninterpreted functions for State_{(C,g)}(π, addr)
        # Key: (contract, field) → z3.FuncDecl
        self._state_funcs: dict[tuple[str, str], z3.FuncDecl] = {}

        # Distinguished constants
        self._consts["self"] = z3.Int("self")
        self._consts["msg.sender"] = z3.Int("msg.sender")
        self._consts["msg.value"] = z3.Int("msg.value")

        # VC log for diagnostics
        self.vc_log: list[tuple[str, VCResult]] = []

    # ── Variable / sort helpers ──────────────────────────────────────────

    def _sort_for(self, typ: Type) -> z3.SortRef:
        """Map a Resol type to a Z3 sort."""
        if isinstance(typ, BaseType):
            match typ.kind:
                case BaseTypeKind.Bool:
                    return z3.BoolSort()
                case BaseTypeKind.Addr:
                    return z3.IntSort()   # addresses as integers
                case _:
                    return z3.IntSort()   # UInt, Int, Wei, Trace → Int
        if isinstance(typ, MapType):
            ks = self._sort_for(typ.key_type)
            vs = self._sort_for(typ.val_type)
            return z3.ArraySort(ks, vs)
        return z3.IntSort()  # StructType → uninterpreted int

    def get_const(self, name: str, typ: Type | None = None) -> z3.ExprRef:
        """Get or create a Z3 constant for the given name."""
        if name in self._consts:
            return self._consts[name]
        sort = self._sort_for(typ) if typ else z3.IntSort()
        if sort == z3.BoolSort():
            c = z3.Bool(name)
        elif isinstance(sort, z3.ArraySortRef):
            c = z3.Array(name, sort.domain(), sort.range())
        else:
            c = z3.Int(name)
        self._consts[name] = c

        # Add bounds for unsigned integers
        if isinstance(typ, BaseType) and typ.kind in (BaseTypeKind.UInt, BaseTypeKind.Wei):
            self.add_z3_assertion(c >= 0)

        return c

    def get_state_func(self, contract: str, field: str) -> z3.FuncDecl:
        """Get or create an uninterpreted State_{(C,g)} function."""
        key = (contract, field)
        if key not in self._state_funcs:
            fname = f"State_{contract}_{field}"
            # State(trace, addr) → value (Int)
            self._state_funcs[key] = z3.Function(fname,
                                                   z3.IntSort(),  # trace
                                                   z3.IntSort(),  # addr
                                                   z3.IntSort())  # value
        return self._state_funcs[key]

    # ── Assumption management ────────────────────────────────────────────

    def push(self) -> None:
        """Push solver scope (for branching)."""
        self.solver.push()

    def pop(self) -> None:
        """Pop solver scope."""
        self.solver.pop()

    def add_assumption(self, phi: Qualifier) -> None:
        """Add a qualifier as a Z3 assertion (path condition)."""
        z3_phi = self.qualifier_to_z3(phi)
        self.solver.add(z3_phi)

    def add_z3_assertion(self, z3_expr: z3.ExprRef) -> None:
        """Add a raw Z3 formula as an assumption."""
        self.solver.add(z3_expr)

    # ── VC discharge ─────────────────────────────────────────────────────

    def check_valid(self, phi: Qualifier, desc: str = "") -> VCResult:
        """
        Check  Ξ ⊨ φ   by asking Z3 whether  Ξ ∧ ¬φ  is unsatisfiable.

        Returns VALID if no counterexample exists, INVALID with a model
        if one does, or UNKNOWN on timeout.
        """
        z3_phi = self.qualifier_to_z3(phi)
        self.solver.push()
        self.solver.add(z3.Not(z3_phi))
        result = self.solver.check()
        
        model_str = None
        if result == z3.sat:
            try:
                model_str = str(self.solver.model())
            except z3.Z3Exception:
                model_str = "<model unavailable>"
                
        self.solver.pop()

        if result == z3.unsat:
            vc = VCResult(VCStatus.VALID)
        elif result == z3.sat:
            vc = VCResult(VCStatus.INVALID, model_str)
        else:
            vc = VCResult(VCStatus.UNKNOWN)

        self.vc_log.append((desc, vc))
        return vc

    def check_valid_z3(self, z3_phi: z3.ExprRef, desc: str = "") -> VCResult:
        """Check validity of a raw Z3 boolean expression."""
        self.solver.push()
        self.solver.add(z3.Not(z3_phi))
        result = self.solver.check()
        
        model_str = None
        if result == z3.sat:
            try:
                model_str = str(self.solver.model())
            except z3.Z3Exception:
                model_str = "<model unavailable>"
                
        self.solver.pop()

        if result == z3.unsat:
            vc = VCResult(VCStatus.VALID)
        elif result == z3.sat:
            vc = VCResult(VCStatus.INVALID, model_str)
        else:
            vc = VCResult(VCStatus.UNKNOWN)

        self.vc_log.append((desc, vc))
        return vc

    # ── Encoding: Qualifier → Z3 ─────────────────────────────────────────

    def qualifier_to_z3(self, q: Qualifier) -> z3.BoolRef:
        """Translate a Resol qualifier into a Z3 boolean expression."""
        match q:
            case QTrue():
                return z3.BoolVal(True)

            case Compare(op=op, left=left, right=right):
                lz = self.expr_to_z3(left)
                rz = self.expr_to_z3(right)
                # Coerce booleans to ints if needed for comparison
                lz, rz = self._coerce_pair(lz, rz)
                match op:
                    case CmpOp.Eq:
                        return lz == rz
                    case CmpOp.Neq:
                        return lz != rz
                    case CmpOp.Lt:
                        return lz < rz
                    case CmpOp.Gt:
                        return lz > rz
                    case CmpOp.Le:
                        return lz <= rz
                    case CmpOp.Ge:
                        return lz >= rz

            case QAnd(left=l, right=r):
                return z3.And(self.qualifier_to_z3(l), self.qualifier_to_z3(r))

            case QOr(left=l, right=r):
                return z3.Or(self.qualifier_to_z3(l), self.qualifier_to_z3(r))

            case QNot(inner=i):
                return z3.Not(self.qualifier_to_z3(i))

        return z3.BoolVal(True)  # fallback

    # ── Encoding: Expr → Z3 ──────────────────────────────────────────────

    def expr_to_z3(self, expr) -> z3.ExprRef:
        """Translate a Resol expression into a Z3 expression."""
        match expr:
            case AtomExpr(atom=IntLit(value=n)):
                return z3.IntVal(n)

            case AtomExpr(atom=BoolLit(value=b)):
                return z3.BoolVal(b)

            case AtomExpr(atom=AddrLit(value=v)):
                return z3.IntVal(int(v, 16) if v.startswith("0x") else 0)

            case Var(name=name):
                return self.get_const(name)

            case This():
                return self.get_const("self")

            case MsgSender():
                return self.get_const("msg.sender")

            case MsgValue():
                return self.get_const("msg.value")

            case BinOp(op=op, left=left, right=right):
                lz = self.expr_to_z3(left)
                rz = self.expr_to_z3(right)
                match op:
                    case BinOpKind.Add:
                        return lz + rz
                    case BinOpKind.Sub:
                        return lz - rz
                    case BinOpKind.Mul:
                        return lz * rz
                    case BinOpKind.Div:
                        return lz / rz
                    case BinOpKind.Mod:
                        return lz % rz
                    case BinOpKind.Eq:
                        lz, rz = self._coerce_pair(lz, rz)
                        return lz == rz
                    case BinOpKind.Neq:
                        lz, rz = self._coerce_pair(lz, rz)
                        return lz != rz
                    case BinOpKind.Lt:
                        return lz < rz
                    case BinOpKind.Gt:
                        return lz > rz
                    case BinOpKind.Le:
                        return lz <= rz
                    case BinOpKind.Ge:
                        return lz >= rz
                    case BinOpKind.And:
                        return z3.And(self._to_bool(lz), self._to_bool(rz))
                    case BinOpKind.Or:
                        return z3.Or(self._to_bool(lz), self._to_bool(rz))
                    case _:
                        return lz + rz  # fallback for bitwise ops

            case UnaryOp(op="!", operand=sub):
                return z3.Not(self._to_bool(self.expr_to_z3(sub)))

            case UnaryOp(op="-", operand=sub):
                return -self.expr_to_z3(sub)

            case Index(base=base, index=idx):
                bz = self.expr_to_z3(base)
                iz = self.expr_to_z3(idx)
                if z3.is_array(bz):
                    return z3.Select(bz, iz)
                # Fallback: uninterpreted function application
                return self.get_const(f"__idx_{id(expr)}")

            case Update(base=base, index=idx, value=val):
                bz = self.expr_to_z3(base)
                iz = self.expr_to_z3(idx)
                vz = self.expr_to_z3(val)
                if z3.is_array(bz):
                    return z3.Store(bz, iz, vz)
                return bz

            case FieldAccess(base=base, field_name=f):
                return self.get_const(f"__field_{f}_{id(expr)}")

            case _:
                return self.get_const(f"__unknown_{id(expr)}")

    # ── Coercion helpers ─────────────────────────────────────────────────

    def _to_bool(self, e: z3.ExprRef) -> z3.BoolRef:
        """Coerce an integer expression to boolean (non-zero → true)."""
        if z3.is_bool(e):
            return e
        return e != z3.IntVal(0)

    def _coerce_pair(self, a: z3.ExprRef, b: z3.ExprRef) -> tuple:
        """Coerce a pair to compatible sorts for comparison."""
        if z3.is_bool(a) and not z3.is_bool(b):
            return z3.If(a, z3.IntVal(1), z3.IntVal(0)), b
        if z3.is_bool(b) and not z3.is_bool(a):
            return a, z3.If(b, z3.IntVal(1), z3.IntVal(0))
        return a, b
