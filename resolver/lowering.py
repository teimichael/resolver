"""
Lowering — translates the Solidity AST (via solc JSON) into Resol IR.

The lowering pass walks the Solidity AST and produces Resol AST nodes.
It handles:
  • SSA variable naming (fresh names per assignment)
  • Trace threading (fresh π per effectful operation)
  • Storage read/write lowering
  • Type mapping (Solidity → Resol)
  • Control-flow lowering with explicit join points and Φ-functions
  • require() → assert
  • External call → Resol call with trace
  • Events → Resol emit
"""

from __future__ import annotations

from dataclasses import dataclass, field
from copy import deepcopy
from fractions import Fraction

from resolver.resol_ast import (
    # types
    MapType,
    StructType,
    Type,
    AtomExpr,
    Var,
    MsgSender,
    MsgValue,
    This,
    BinOp,
    BinOpKind,
    UnaryOp,
    IntLit,
    BoolLit,
    Index,
    Update,
    FieldAccess,
    Expr,
    # qualifiers
    Compare,
    CmpOp,
    QAnd,
    QOr,
    QNot,
    Qualifier,
    # actions / effects
    CallAction,
    TransferAction,
    SelfDestructAction,
    EmptyEffect,
    ReadEffect,
    WriteEffect,
    SendEffect,
    InvkEffect,
    UnionEffect,
    Effect,
    # join / stmts
    PhiBinding,
    JoinPoint,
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
    Emit,
    Observe,
    Stmt,
    # qualified fields
    QualifiedField,
    # top-level
    Param,
    StructFieldDecl,
    StructDef,
    StorageField,
    Constructor,
    Method,
    Contract,
    Program,
    # helpers
    trivial_reftype,
    seq_stmts,
    uint_type,
    int_type,
    bool_type,
    addr_type,
)
from resolver.solidity_ast import (
    SolNode,
    function_params,
    function_returns,
    function_body,
)


# ═══════════════════════════════════════════════════════════════════════════════
#  Solidity → Resol type mapping
# ═══════════════════════════════════════════════════════════════════════════════

_ELEMENTARY_MAP: dict[str, Type] = {
    "uint256": uint_type(),
    "uint": uint_type(),
    "uint8": uint_type(),
    "uint16": uint_type(),
    "uint32": uint_type(),
    "uint64": uint_type(),
    "uint128": uint_type(),
    "int256": int_type(),
    "int": int_type(),
    "int8": int_type(),
    "int16": int_type(),
    "int32": int_type(),
    "int64": int_type(),
    "int128": int_type(),
    "bool": bool_type(),
    "address": addr_type(),
    "address payable": addr_type(),
    "bytes32": uint_type(),
    "bytes": uint_type(),
    "string": uint_type(),  # simplified
}


def map_type_name(tn: SolNode) -> Type:
    """Map a Solidity TypeName AST node to a Resol Type."""
    match tn.node_type:
        case "ElementaryTypeName":
            return _ELEMENTARY_MAP.get(tn["name"], uint_type())
        case "Mapping":
            kt = map_type_name(tn.child("keyType"))
            vt = map_type_name(tn.child("valueType"))
            return MapType(kt, vt)
        case "UserDefinedTypeName":
            path = tn.get("pathNode")
            name = path["name"] if path else tn.get("name", tn.get("namePath", "?"))
            return StructType(name)
        case "ArrayTypeName":
            return MapType(uint_type(), map_type_name(tn.child("baseType")))
        case _:
            return uint_type()


def map_type_str(ts: str) -> Type:
    """Map a type string (from solc typeDescriptions) to a Resol Type."""
    ts = ts.strip()
    if ts.startswith("mapping("):
        return uint_type()  # fallback
    return _ELEMENTARY_MAP.get(ts, uint_type())


# ═══════════════════════════════════════════════════════════════════════════════
#  SSA / Trace mutable state
# ═══════════════════════════════════════════════════════════════════════════════


@dataclass(slots=True)
class LoweringState:
    """Mutable state threaded through the lowering pass."""

    contract_name: str = ""
    # SSA naming: base → counter, base → current SSA name
    ssa_counters: dict[str, int] = field(default_factory=dict)
    current_names: dict[str, str] = field(default_factory=dict)
    # Trace threading
    trace_counter: int = 0
    current_trace: str = "π_0"
    # Variable types (original Solidity name → Resol type)
    var_types: dict[str, Type] = field(default_factory=dict)
    # Storage fields declared in the current contract
    storage_fields: dict[str, Type] = field(default_factory=dict)
    # Local aliases that reference storage roots (e.g., var acc = Acc[msg.sender])
    storage_aliases: dict[str, str] = field(default_factory=dict)
    # Modifier definitions available in the current contract
    modifier_defs: dict[str, SolNode] = field(default_factory=dict)
    # Return bookkeeping
    return_var: str | None = None
    return_type: Type = field(default_factory=uint_type)

    def fresh_ssa(self, base: str) -> str:
        """Produce a fresh SSA name: x_0, x_1, …"""
        n = self.ssa_counters.get(base, 0)
        self.ssa_counters[base] = n + 1
        name = f"{base}_{n}"
        self.current_names[base] = name
        return name

    def fresh_trace(self) -> str:
        """Produce a fresh trace name: π_1, π_2, …  Updates current_trace."""
        self.trace_counter += 1
        name = f"π_{self.trace_counter}"
        self.current_trace = name
        return name

    def lookup(self, name: str) -> str:
        """Get the current SSA name for a Solidity variable."""
        return self.current_names.get(name, name)

    def snapshot(self) -> dict[str, str]:
        """Snapshot current SSA name mapping (for branch merge)."""
        return dict(self.current_names)

    def restore(self, snap: dict[str, str]) -> None:
        """Restore SSA name mapping from a snapshot."""
        self.current_names = dict(snap)

    def reset_for_method(self) -> None:
        """Reset per-method state."""
        self.ssa_counters.clear()
        self.current_names.clear()
        self.storage_aliases.clear()
        self.trace_counter = 0
        self.current_trace = "π_0"
        self.return_var = None


# ═══════════════════════════════════════════════════════════════════════════════
#  Expression lowering
# ═══════════════════════════════════════════════════════════════════════════════

_BINOP_MAP: dict[str, BinOpKind] = {
    "+": BinOpKind.Add,
    "-": BinOpKind.Sub,
    "*": BinOpKind.Mul,
    "/": BinOpKind.Div,
    "%": BinOpKind.Mod,
    "==": BinOpKind.Eq,
    "!=": BinOpKind.Neq,
    "<": BinOpKind.Lt,
    ">": BinOpKind.Gt,
    "<=": BinOpKind.Le,
    ">=": BinOpKind.Ge,
    "&&": BinOpKind.And,
    "||": BinOpKind.Or,
    "**": BinOpKind.Exp,
    "&": BinOpKind.BitAnd,
    "|": BinOpKind.BitOr,
    "^": BinOpKind.BitXor,
    "<<": BinOpKind.Shl,
    ">>": BinOpKind.Shr,
}


def _parse_number_literal(node: SolNode) -> int:
    val = node.get("value")
    if isinstance(val, int):
        return val

    type_str = node.get("typeDescriptions", {}).get("typeString", "")
    if type_str.startswith("int_const "):
        int_text = type_str[len("int_const "):].strip()
        if "..." not in int_text:
            return int(int_text)
    if type_str.startswith("rational_const "):
        frac = Fraction(type_str[len("rational_const "):].strip())
        if frac.denominator == 1:
            return frac.numerator

    if isinstance(val, str):
        return int(val, 0)

    return int(val)


def lower_expr(node: SolNode, st: LoweringState) -> Expr:
    """Lower a Solidity expression AST node to a Resol Expr."""
    match node.node_type:
        # ── literals ──────────────────────────────────────────────────────
        case "Literal":
            kind = node.get("kind", "number")
            val = node["value"]
            if kind == "number":
                return AtomExpr(IntLit(_parse_number_literal(node)))
            elif kind == "bool":
                return AtomExpr(BoolLit(val == "true"))
            elif kind == "string":
                return AtomExpr(IntLit(0))  # simplified
            else:
                return AtomExpr(IntLit(int(val, 0) if isinstance(val, str) else val))

        # ── identifiers ───────────────────────────────────────────────────
        case "Identifier":
            name = node["name"]
            if name == "this":
                return This()
            return Var(st.lookup(name))

        # ── binary operations ─────────────────────────────────────────────
        case "BinaryOperation":
            op_str = node["operator"]
            kind = _BINOP_MAP.get(op_str, BinOpKind.Add)
            left = lower_expr(node.child("leftExpression"), st)
            right = lower_expr(node.child("rightExpression"), st)
            return BinOp(kind, left, right)

        # ── unary operations ──────────────────────────────────────────────
        case "UnaryOperation":
            op_str = node["operator"]
            sub = lower_expr(node.child("subExpression"), st)
            if op_str in ("!", "-", "~"):
                return UnaryOp(op_str, sub)
            if op_str in ("++", "--"):
                one = AtomExpr(IntLit(1))
                bk = BinOpKind.Add if op_str == "++" else BinOpKind.Sub
                return BinOp(bk, sub, one)
            return sub

        # ── member access (msg.sender, msg.value, struct fields) ──────────
        case "MemberAccess":
            member = node["memberName"]
            expr_node = node.child("expression")
            if expr_node and expr_node.node_type == "Identifier":
                n = expr_node["name"]
                if n == "msg" and member == "sender":
                    return MsgSender()
                if n == "msg" and member == "value":
                    return MsgValue()
            base = lower_expr(expr_node, st)
            return FieldAccess(base, member)

        # ── index access (mapping / array) ────────────────────────────────
        case "IndexAccess":
            base = lower_expr(node.child("baseExpression"), st)
            idx = lower_expr(node.child("indexExpression"), st)
            return Index(base, idx)

        # ── tuple expression ──────────────────────────────────────────────
        case "TupleExpression":
            components = node.get("components", [])
            for c in components:
                if c is not None:
                    return lower_expr(SolNode(c), st)
            return AtomExpr(IntLit(0))

        # ── function call in expression position ──────────────────────────
        case "FunctionCall":
            return _lower_func_call_expr(node, st)

        # ── ternary ───────────────────────────────────────────────────────
        case "Conditional":
            true_expr = lower_expr(node.child("trueExpression"), st)
            return true_expr  # simplified: full lowering needs let-if

        # ── assignment in expression position ─────────────────────────────
        case "Assignment":
            return lower_expr(node.child("rightHandSide"), st)

        # ── fallback ──────────────────────────────────────────────────────
        case _:
            return AtomExpr(IntLit(0))


def _lower_func_call_expr(node: SolNode, st: LoweringState) -> Expr:
    """Lower function call in expression position (type casts, pure helpers)."""
    expr_node = node.child("expression")
    if expr_node is None:
        return AtomExpr(IntLit(0))

    # Type conversions like address(...), uint256(...)
    if expr_node.node_type == "ElementaryTypeNameExpression":
        args = node.get("arguments", [])
        if args:
            return lower_expr(SolNode(args[0]), st)
        return AtomExpr(IntLit(0))

    # Type conversions via Identifier
    if expr_node.node_type == "Identifier":
        type_desc = node.get("typeDescriptions", {}).get("typeString", "")
        if "type(" in type_desc:
            args = node.get("arguments", [])
            if args:
                return lower_expr(SolNode(args[0]), st)

    return Var(f"__call_{expr_node.get('name', 'unknown')}")


def _function_kind(fn: SolNode, contract_name: str) -> str:
    """Normalize function classification across old and new Solidity ASTs."""
    kind = fn.get("kind")
    if kind:
        return kind

    if fn.get("isConstructor"):
        return "constructor"

    name = fn.get("name", "")
    if not name:
        return "fallback"
    if name == contract_name:
        return "constructor"
    return "function"


def _lower_effectful_bool_call(node: SolNode, st: LoweringState) -> tuple[Stmt, Expr] | None:
    """Lower effectful boolean calls used inside require/assert conditions."""
    expr_node = node.child("expression")
    if expr_node is None:
        return None

    value_expr: Expr = AtomExpr(IntLit(0))

    if expr_node.node_type == "FunctionCallOptions":
        # Solidity 0.6+ {value: ...}
        opt_names = expr_node.get("names", [])
        opt_values = expr_node.get("options", [])
        for i, opt_name in enumerate(opt_names):
            if opt_name == "value" and i < len(opt_values):
                value_expr = lower_expr(SolNode(opt_values[i]), st)
        expr_node = expr_node.child("expression")
    elif expr_node.node_type == "FunctionCall":
        # Solidity 0.4.x / 0.5.x chains like addr.call.value(v)(data).
        # Walk nested FunctionCall wrappers until we reach the underlying
        # MemberAccess for call/staticcall/delegatecall.
        while expr_node and expr_node.node_type == "FunctionCall":
            inner_expr = expr_node.child("expression")
            if inner_expr is None:
                expr_node = None
                break

            # Nested call wrapper: keep descending.
            if inner_expr.node_type == "FunctionCall":
                expr_node = inner_expr
                continue

            if inner_expr.node_type == "MemberAccess":
                mem = inner_expr.get("memberName")
                if mem == "value":
                    args = expr_node.get("arguments", [])
                    if args:
                        value_expr = lower_expr(SolNode(args[0]), st)
                    expr_node = inner_expr.child("expression")
                    continue
                if mem == "gas":
                    expr_node = inner_expr.child("expression")
                    continue

                # This is the terminal low-level call member access.
                expr_node = inner_expr
                break

            break

    if expr_node is None or expr_node.node_type != "MemberAccess":
        return None

    member = expr_node["memberName"]
    if member not in ("call", "staticcall", "delegatecall"):
        return None

    base_node = expr_node.child("expression")
    addr_expr = lower_expr(base_node, st) if base_node else This()
    in_pi = st.current_trace
    out_pi = st.fresh_trace()
    result_name = st.fresh_ssa("__low_call")

    if member == "delegatecall":
        call_stmt = DelegateCall(
            result_name=result_name,
            result_type=trivial_reftype(bool_type()),
            out_trace=out_pi,
            addr=addr_expr,
            method="delegatecall",
            args=tuple(lower_expr(SolNode(a), st) for a in node.get("arguments", [])),
            in_trace=in_pi,
        )
    else:
        call_stmt = Call(
            result_name=result_name,
            result_type=trivial_reftype(bool_type()),
            out_trace=out_pi,
            addr=addr_expr,
            method=member,
            args=tuple(lower_expr(SolNode(a), st) for a in node.get("arguments", [])),
            value=value_expr,
            in_trace=in_pi,
        )

    return call_stmt, Var(result_name)


def _lower_general_effectful_call_expr(node: SolNode, st: LoweringState) -> tuple[Stmt, Expr] | None:
    """Lower a regular external member call in expression position to a Call stmt."""
    expr_node = node.child("expression")
    if expr_node is None:
        return None

    value_expr: Expr = AtomExpr(IntLit(0))
    if expr_node.node_type == "FunctionCallOptions":
        opt_names = expr_node.get("names", [])
        opt_values = expr_node.get("options", [])
        for i, opt_name in enumerate(opt_names):
            if opt_name == "value" and i < len(opt_values):
                value_expr = lower_expr(SolNode(opt_values[i]), st)
        expr_node = expr_node.child("expression")

    if expr_node is None or expr_node.node_type != "MemberAccess":
        return None

    member = expr_node.get("memberName")
    # Low-level call forms are handled by _lower_effectful_bool_call.
    if member in ("call", "staticcall", "delegatecall"):
        return None

    base_node = expr_node.child("expression")
    if base_node is None:
        return None

    addr_expr = lower_expr(base_node, st)
    args = tuple(lower_expr(SolNode(a), st) for a in node.get("arguments", []))
    in_pi = st.current_trace
    out_pi = st.fresh_trace()
    result_name = st.fresh_ssa(f"__call_{member}")

    call_stmt = Call(
        result_name=result_name,
        result_type=trivial_reftype(uint_type()),
        out_trace=out_pi,
        addr=addr_expr,
        method=member,
        args=args,
        value=value_expr,
        in_trace=in_pi,
    )
    return call_stmt, Var(result_name)


def _try_lower_view_call_as_observe(
    call_node: SolNode, st: LoweringState
) -> tuple[Stmt, Expr] | None:
    """
    Per resol.tex §2 "Lowering intuition": an external view/pure call used as a
    require() predicate is lowered to

        ghost y:T = observe(addr, (ContractName, funcName), π_k)

    with NO trace advancement.  The call is a logical observation of foreign
    state, not an effectful cross-contract interaction.  Only applies when:
      - the callee's type string contains "view" or "pure", and
      - the base expression has a contract/interface type.
    Returns (Observe stmt, Var(y)) or None if not applicable.
    """
    expr_node = call_node.child("expression")
    if expr_node is None or expr_node.node_type != "MemberAccess":
        return None

    member = expr_node.get("memberName", "")
    if member in ("call", "staticcall", "delegatecall", "send", "transfer"):
        return None

    # Check the function's type descriptor for view/pure mutability.
    type_str = str(expr_node.get("typeDescriptions", {}).get("typeString", "")).lower()
    if "view" not in type_str and "pure" not in type_str:
        return None

    # Only apply to contract/interface receivers, not plain address.
    base_node = expr_node.child("expression")
    if base_node is None:
        return None
    base_type_str = str(base_node.get("typeDescriptions", {}).get("typeString", ""))
    if "contract" not in base_type_str.lower():
        return None

    addr_expr = lower_expr(base_node, st)
    # "contract IPolicy" → "IPolicy"
    contract_name = base_type_str.split()[-1] if base_type_str else "Unknown"

    # Determine ghost variable return type from the call's typeDescriptions.
    call_type_str = str(call_node.get("typeDescriptions", {}).get("typeString", "")).lower()
    ret_type = bool_type() if "bool" in call_type_str else uint_type()

    ghost_name = st.fresh_ssa(f"__ghost_{member}")
    obs = Observe(
        name=ghost_name,
        typ=ret_type,
        addr=addr_expr,
        field=QualifiedField(contract_name, member),
        trace=st.current_trace,  # no trace advancement for view/pure calls
    )
    return obs, Var(ghost_name)


def _lower_effectful_predicate(node: SolNode, st: LoweringState) -> tuple[Stmt, Qualifier] | None:
    """Lower simple predicates that contain a single effectful external call."""
    if node.node_type == "FunctionCall":
        lowered = _lower_general_effectful_call_expr(node, st)
        if lowered is not None:
            call_stmt, result_expr = lowered
            return call_stmt, Compare(CmpOp.Neq, result_expr, AtomExpr(IntLit(0)))
        return None

    if node.node_type == "BinaryOperation":
        op = node.get("operator")
        if op in _CMP_MAP:
            left_node = node.child("leftExpression")
            right_node = node.child("rightExpression")

            if left_node is not None and left_node.node_type == "FunctionCall":
                lowered = _lower_general_effectful_call_expr(left_node, st)
                if lowered is not None:
                    call_stmt, result_expr = lowered
                    right_expr = lower_expr(right_node, st)
                    return call_stmt, Compare(_CMP_MAP[op], result_expr, right_expr)

            if right_node is not None and right_node.node_type == "FunctionCall":
                lowered = _lower_general_effectful_call_expr(right_node, st)
                if lowered is not None:
                    call_stmt, result_expr = lowered
                    left_expr = lower_expr(left_node, st)
                    return call_stmt, Compare(_CMP_MAP[op], left_expr, result_expr)

    return None


# ═══════════════════════════════════════════════════════════════════════════════
#  Qualifier extraction from boolean expressions
# ═══════════════════════════════════════════════════════════════════════════════

_CMP_MAP: dict[str, CmpOp] = {
    "==": CmpOp.Eq,
    "!=": CmpOp.Neq,
    "<": CmpOp.Lt,
    ">": CmpOp.Gt,
    "<=": CmpOp.Le,
    ">=": CmpOp.Ge,
}


def expr_to_qualifier(node: SolNode, st: LoweringState) -> Qualifier:
    """
    Extract a Resol qualifier from a Solidity boolean expression.
    Used for require() → assert and if-condition reflection.
    """
    match node.node_type:
        case "BinaryOperation":
            op = node["operator"]
            if op in _CMP_MAP:
                left = lower_expr(node.child("leftExpression"), st)
                right = lower_expr(node.child("rightExpression"), st)
                return Compare(_CMP_MAP[op], left, right)
            elif op == "&&":
                l_val = expr_to_qualifier(node.child("leftExpression"), st)
                r_val = expr_to_qualifier(node.child("rightExpression"), st)
                return QAnd(l_val, r_val)
            elif op == "||":
                l_val = expr_to_qualifier(node.child("leftExpression"), st)
                r_val = expr_to_qualifier(node.child("rightExpression"), st)
                return QOr(l_val, r_val)
            # Non-comparison binary op: treat as != 0
            expr = lower_expr(node, st)
            return Compare(CmpOp.Neq, expr, AtomExpr(IntLit(0)))

        case "UnaryOperation":
            if node["operator"] == "!":
                return QNot(expr_to_qualifier(node.child("subExpression"), st))
            expr = lower_expr(node, st)
            return Compare(CmpOp.Neq, expr, AtomExpr(IntLit(0)))

        case "Identifier":
            expr = lower_expr(node, st)
            return Compare(CmpOp.Neq, expr, AtomExpr(BoolLit(False)))

        case _:
            expr = lower_expr(node, st)
            return Compare(CmpOp.Neq, expr, AtomExpr(IntLit(0)))


# ═══════════════════════════════════════════════════════════════════════════════
#  Statement lowering
# ═══════════════════════════════════════════════════════════════════════════════


def lower_stmt(node: SolNode, st: LoweringState) -> Stmt:
    """Lower a Solidity statement AST node to a Resol Stmt."""
    match node.node_type:
        case "Block":
            stmts = [lower_stmt(s, st) for s in node.children("statements")]
            return seq_stmts(stmts)

        case "ExpressionStatement":
            return _lower_expression_stmt(node, st)

        case "VariableDeclarationStatement":
            return _lower_var_decl_stmt(node, st)

        case "Return":
            return _lower_return(node, st)

        case "IfStatement":
            return _lower_if(node, st)

        case "WhileStatement":
            return _lower_while(node, st)

        case "ForStatement":
            return _lower_for(node, st)

        case "EmitStatement":
            return _lower_emit(node, st)

        case "UncheckedBlock":
            stmts = [lower_stmt(s, st) for s in node.children("statements")]
            return seq_stmts(stmts)

        case "RevertStatement":
            return Assert(
                Compare(CmpOp.Eq, AtomExpr(BoolLit(True)), AtomExpr(BoolLit(False)))
            )

        case "PlaceholderStatement" | "Break" | "Continue":
            return Skip()

        case _:
            return Skip()


# ── expression statement ─────────────────────────────────────────────────────


def _lower_expression_stmt(node: SolNode, st: LoweringState) -> Stmt:
    """Lower an ExpressionStatement."""
    expr_node = node.child("expression")
    if expr_node is None:
        return Skip()

    match expr_node.node_type:
        case "Assignment":
            return _lower_assignment(expr_node, st)
        case "FunctionCall":
            return _lower_func_call_stmt(expr_node, st)
        case "UnaryOperation":
            if expr_node["operator"] in ("++", "--"):
                return _lower_inc_dec(expr_node, st)
            return Skip()
        case _:
            return Skip()


# ── assignment lowering ──────────────────────────────────────────────────────


def _lower_assignment(node: SolNode, st: LoweringState) -> Stmt:
    """Lower an assignment expression to Resol."""
    lhs = node.child("leftHandSide")
    rhs = node.child("rightHandSide")
    op = node.get("operator", "=")

    rhs_expr = lower_expr(rhs, st)

    # Compound assignment: a += b → a = a + b
    if op != "=":
        base_op = op[:-1]  # "+=" → "+"
        kind = _BINOP_MAP.get(base_op, BinOpKind.Add)
        lhs_expr = lower_expr(lhs, st)
        rhs_expr = BinOp(kind, lhs_expr, rhs_expr)

    # ── simple identifier on LHS ──────────────────────────────────────────
    if lhs.node_type == "Identifier":
        name = lhs["name"]
        if name in st.storage_fields:
            # Storage write: thread the updated field value through SSA so
            # subsequent writes in the same method see the latest state.
            new_field_ssa = st.fresh_ssa(name)
            field_typ = st.storage_fields.get(name, uint_type())
            in_pi = st.current_trace
            out_pi = st.fresh_trace()
            return Seq(
                Let(new_field_ssa, trivial_reftype(field_typ), rhs_expr),
                Write(
                    out_trace=out_pi,
                    assignments=((Var(new_field_ssa), name),),
                    in_trace=in_pi,
                ),
            )
        else:
            st.storage_aliases.pop(name, None)
            # Local variable — fresh SSA name
            ssa_name = st.fresh_ssa(name)
            typ = st.var_types.get(name, uint_type())
            return Let(ssa_name, trivial_reftype(typ), rhs_expr)

    # ── mapping index on LHS: m[key] = val ────────────────────────────────
    elif lhs.node_type == "IndexAccess":
        base = lhs.child("baseExpression")
        if (
            base
            and base.node_type == "Identifier"
            and base["name"] in st.storage_fields
        ):
            field_name = base["name"]
            key_expr = lower_expr(lhs.child("indexExpression"), st)
            current_map = Var(st.lookup(field_name))
            updated = Update(current_map, key_expr, rhs_expr)
            new_field_ssa = st.fresh_ssa(field_name)
            field_typ = st.storage_fields.get(field_name, uint_type())
            in_pi = st.current_trace
            out_pi = st.fresh_trace()
            return Seq(
                Let(new_field_ssa, trivial_reftype(field_typ), updated),
                Write(
                    out_trace=out_pi,
                    assignments=((Var(new_field_ssa), field_name),),
                    in_trace=in_pi,
                ),
            )
        return Skip()

    # ── struct member access on LHS: s.field = val ────────────────────────
    elif lhs.node_type == "MemberAccess":
        base = lhs.child("expression")
        if (
            base
            and base.node_type == "Identifier"
            and base["name"] in st.storage_fields
        ):
            field_name = base["name"]
            member = lhs["memberName"]
            in_pi = st.current_trace
            out_pi = st.fresh_trace()
            return Write(
                out_trace=out_pi,
                assignments=((rhs_expr, f"{field_name}.{member}"),),
                in_trace=in_pi,
            )

        # Conservative fallback for storage aliases like:
        #   var acc = Acc[msg.sender];
        #   acc.balance -= amount;
        # We may not recover the precise map-key update here, but we still emit
        # a write to the aliased storage root so CEI ordering remains visible.
        if base and base.node_type == "Identifier":
            aliased_field = st.storage_aliases.get(base["name"])
            if aliased_field and aliased_field in st.storage_fields:
                in_pi = st.current_trace
                out_pi = st.fresh_trace()
                return Write(
                    out_trace=out_pi,
                    assignments=((Var(st.lookup(aliased_field)), aliased_field),),
                    in_trace=in_pi,
                )
        return Skip()

    return Skip()


# ── increment / decrement ────────────────────────────────────────────────────


def _lower_inc_dec(node: SolNode, st: LoweringState) -> Stmt:
    """Lower ++/-- to assignment."""
    op = node["operator"]
    sub = node.child("subExpression")
    if sub is None:
        return Skip()
    one = AtomExpr(IntLit(1))
    kind = BinOpKind.Add if op == "++" else BinOpKind.Sub
    rhs = BinOp(kind, lower_expr(sub, st), one)

    if sub.node_type == "Identifier":
        name = sub["name"]
        if name in st.storage_fields:
            new_field_ssa = st.fresh_ssa(name)
            field_typ = st.storage_fields.get(name, uint_type())
            in_pi = st.current_trace
            out_pi = st.fresh_trace()
            return Seq(
                Let(new_field_ssa, trivial_reftype(field_typ), rhs),
                Write(
                    out_trace=out_pi,
                    assignments=((Var(new_field_ssa), name),),
                    in_trace=in_pi,
                ),
            )
        else:
            ssa_name = st.fresh_ssa(name)
            typ = st.var_types.get(name, uint_type())
            return Let(ssa_name, trivial_reftype(typ), rhs)
    return Skip()


# ── variable declaration ─────────────────────────────────────────────────────


def _lower_var_decl_stmt(node: SolNode, st: LoweringState) -> Stmt:
    """Lower a VariableDeclarationStatement."""
    decls = node.get("declarations", [])
    init = node.child("initialValue")

    # ── Special case: low-level call ──────────────────────────────────────
    if init and init.node_type == "FunctionCall":
        eff = _lower_effectful_bool_call(init, st)
        if eff:
            call_stmt, result_expr = eff
            stmts: list[Stmt] = [call_stmt]
            for d in decls:
                if d is None:
                    continue
                decl = SolNode(d)
                name = decl["name"]
                tn = decl.child("typeName")
                typ = map_type_name(tn) if tn else bool_type()
                st.var_types[name] = typ
                ssa_name = st.fresh_ssa(name)
                stmts.append(Let(ssa_name, trivial_reftype(typ), result_expr))
            return seq_stmts(stmts)

    # ── Special case: external call in initializer ───────────────────────
    # Pattern: bool ok = token.transfer(to, amount);
    if init and init.node_type == "FunctionCall":
        inner = init.child("expression")
        call_expr = None
        value_expr: Expr = AtomExpr(IntLit(0))

        if inner and inner.node_type == "FunctionCallOptions":
            call_expr = inner.child("expression")
            opt_names = inner.get("names", [])
            opt_values = inner.get("options", [])
            for i, opt_name in enumerate(opt_names):
                if opt_name == "value" and i < len(opt_values):
                    value_expr = lower_expr(SolNode(opt_values[i]), st)
        elif inner and inner.node_type == "MemberAccess":
            call_expr = inner

        if call_expr and call_expr.node_type == "MemberAccess":
            member = call_expr["memberName"]
            if member not in ("call", "staticcall", "delegatecall"):
                base_node = call_expr.child("expression")
                if base_node is not None:
                    addr_expr = lower_expr(base_node, st)
                    args = tuple(lower_expr(SolNode(a), st)
                                 for a in init.get("arguments", []))
                    in_pi = st.current_trace
                    out_pi = st.fresh_trace()
                    ret_name = st.fresh_ssa(f"__call_{member}")
                    call_stmt = Call(
                        result_name=ret_name,
                        result_type=trivial_reftype(uint_type()),
                        out_trace=out_pi,
                        addr=addr_expr,
                        method=member,
                        args=args,
                        value=value_expr,
                        in_trace=in_pi,
                    )

                    bind_stmts: list[Stmt] = [call_stmt]
                    for d in decls:
                        if d is None:
                            continue
                        decl = SolNode(d)
                        name = decl["name"]
                        tn = decl.child("typeName")
                        typ = map_type_name(tn) if tn else uint_type()
                        st.var_types[name] = typ
                        ssa_name = st.fresh_ssa(name)
                        bind_stmts.append(
                            Let(ssa_name, trivial_reftype(typ), Var(ret_name))
                        )
                    return seq_stmts(bind_stmts)

    # ── Special case: ghost observation ───────────────────────────────────
    # Pattern: uint256 y = observe(addr, "Contract", "field");
    if init and init.node_type == "FunctionCall":
        inner = init.child("expression")
        if inner and inner.node_type == "Identifier" and inner.get("name") == "observe":
            if len(decls) == 1 and decls[0] is not None:
                args = init.get("arguments", [])
                if len(args) == 3:
                    target_addr = lower_expr(SolNode(args[0]), st)
                    target_contract = SolNode(args[1]).get("value", "Unknown")
                    target_field = SolNode(args[2]).get("value", "unknown")
                    
                    decl = SolNode(decls[0])
                    name = decl["name"]
                    tn = decl.child("typeName")
                    typ = map_type_name(tn) if tn else uint_type()
                    st.var_types[name] = typ
                    ssa_name = st.fresh_ssa(name)
                    
                    return Observe(
                        name=ssa_name,
                        typ=typ,
                        addr=target_addr,
                        field=QualifiedField(target_contract, target_field),
                        trace=st.current_trace
                    )

    # ── Normal variable declarations ──────────────────────────────────────
    stmts: list[Stmt] = []
    for d in decls:
        if d is None:
            continue
        decl = SolNode(d)
        name = decl["name"]
        tn = decl.child("typeName")
        typ = map_type_name(tn) if tn else uint_type()
        st.var_types[name] = typ

        ssa_name = st.fresh_ssa(name)
        expr = lower_expr(init, st) if init else AtomExpr(IntLit(0))
        stmts.append(Let(ssa_name, trivial_reftype(typ), expr))

        if init and init.node_type == "IndexAccess":
            base = init.child("baseExpression")
            if base and base.node_type == "Identifier" and base["name"] in st.storage_fields:
                st.storage_aliases[name] = base["name"]

    return seq_stmts(stmts)


def _lower_low_level_call(
    node: SolNode,
    init: SolNode,
    options_node: SolNode,
    call_expr: SolNode,
    decls: list,
    st: LoweringState,
    call_kind: str = "call",
) -> Stmt:
    """Lower addr.call{value: v}(data) or addr.delegatecall{...}(...) to Resol."""
    from resolver.resol_ast import DelegateCall

    base_node = call_expr.child("expression")
    addr_expr = lower_expr(base_node, st) if base_node else This()

    # Extract {value: ...}
    value_expr: Expr = AtomExpr(IntLit(0))
    opt_names = options_node.get("names", [])
    opt_values = options_node.get("options", [])
    for i, name in enumerate(opt_names):
        if name == "value" and i < len(opt_values):
            value_expr = lower_expr(SolNode(opt_values[i]), st)

    in_pi = st.current_trace
    out_pi = st.fresh_trace()
    stmts: list[Stmt] = []

    if call_kind == "delegatecall":
        call_stmt = DelegateCall(
            result_name="__low_call",
            result_type=trivial_reftype(bool_type()),
            out_trace=out_pi,
            addr=addr_expr,
            method="delegatecall",
            args=(),
            in_trace=in_pi,
        )
    else:
        call_stmt = Call(
            result_name="__low_call",
            result_type=trivial_reftype(bool_type()),
            out_trace=out_pi,
            addr=addr_expr,
            method=call_kind,
            args=(),
            value=value_expr,
            in_trace=in_pi,
        )
    stmts.append(call_stmt)

    # Bind declared variables from the tuple result
    for d in decls:
        if d is None:
            continue
        decl = SolNode(d)
        name = decl["name"]
        tn = decl.child("typeName")
        typ = map_type_name(tn) if tn else bool_type()
        st.var_types[name] = typ
        ssa_name = st.fresh_ssa(name)
        stmts.append(Let(ssa_name, trivial_reftype(typ), Var("__low_call")))

    return seq_stmts(stmts)


def _lower_low_level_call_no_opts(
    node: SolNode,
    init: SolNode,
    call_expr: SolNode,
    decls: list,
    st: LoweringState,
    call_kind: str = "call",
) -> Stmt:
    """Lower addr.call(data) or addr.delegatecall(data) without options."""
    from resolver.resol_ast import DelegateCall

    base_node = call_expr.child("expression")
    addr_expr = lower_expr(base_node, st) if base_node else This()

    in_pi = st.current_trace
    out_pi = st.fresh_trace()

    stmts: list[Stmt] = []
    if call_kind == "delegatecall":
        call_stmt = DelegateCall(
            result_name="__low_call",
            result_type=trivial_reftype(bool_type()),
            out_trace=out_pi,
            addr=addr_expr,
            method="delegatecall",
            args=(),
            in_trace=in_pi,
        )
    else:
        call_stmt = Call(
            result_name="__low_call",
            result_type=trivial_reftype(bool_type()),
            out_trace=out_pi,
            addr=addr_expr,
            method=call_kind,
            args=(),
            value=AtomExpr(IntLit(0)),
            in_trace=in_pi,
        )
    stmts.append(call_stmt)

    for d in decls:
        if d is None:
            continue
        decl = SolNode(d)
        name = decl["name"]
        tn = decl.child("typeName")
        typ = map_type_name(tn) if tn else bool_type()
        st.var_types[name] = typ
        ssa_name = st.fresh_ssa(name)
        stmts.append(Let(ssa_name, trivial_reftype(typ), Var("__low_call")))

    return seq_stmts(stmts)


# ── return ────────────────────────────────────────────────────────────────────


def _lower_return(node: SolNode, st: LoweringState) -> Stmt:
    """Lower a return statement."""
    expr_node = node.child("expression")
    if expr_node is None:
        return Skip()
    expr = lower_expr(expr_node, st)
    ret_name = st.fresh_ssa("__ret")
    st.return_var = ret_name
    return Let(ret_name, trivial_reftype(st.return_type), expr)


def _unwrap_tuples(node: SolNode | None) -> SolNode | None:
    """Unwrap parenthesized expressions (single-element TupleExpression)."""
    while node and node.node_type == "TupleExpression":
        comps = node.get("components", [])
        if len(comps) == 1 and comps[0] is not None:
            node = SolNode(comps[0])
        else:
            break
    return node

# ── if / else ─────────────────────────────────────────────────────────────────


def _lower_if(node: SolNode, st: LoweringState) -> Stmt:
    """Lower an if statement with explicit SSA join point."""
    cond_node = node.child("condition")
    then_node = node.child("trueBody")
    else_node = node.child("falseBody")

    pre_call_stmt = None
    
    # Check if condition is an effectful call: if(x.call())
    unwrapped_cond = _unwrap_tuples(cond_node)
    
    if unwrapped_cond and unwrapped_cond.node_type == "FunctionCall":
        eff = _lower_effectful_bool_call(unwrapped_cond, st)
        if eff:
            pre_call_stmt, cond = eff
        else:
            cond = lower_expr(cond_node, st)
    # Check if condition is a unary negation of a call: if(!x.call())
    elif unwrapped_cond and unwrapped_cond.node_type == "UnaryOperation" and unwrapped_cond["operator"] == "!":
        sub = _unwrap_tuples(unwrapped_cond.child("subExpression"))
        if sub and sub.node_type == "FunctionCall":
            eff = _lower_effectful_bool_call(sub, st)
            if eff:
                pre_call_stmt, call_res = eff
                cond = UnaryOp("!", call_res)
            else:
                cond = lower_expr(cond_node, st)
        else:
            cond = lower_expr(cond_node, st)
    else:
        cond = lower_expr(cond_node, st)

    # Snapshot state before branches
    pre_snap = st.snapshot()
    pre_trace = st.current_trace

    # ── then branch ───────────────────────────────────────────────────────
    st.restore(pre_snap)
    then_stmt = lower_stmt(then_node, st) if then_node else Skip()
    then_snap = st.snapshot()
    then_trace = st.current_trace

    # ── else branch ───────────────────────────────────────────────────────
    st.restore(pre_snap)
    st.current_trace = pre_trace
    else_stmt = lower_stmt(else_node, st) if else_node else Skip()
    else_snap = st.snapshot()
    else_trace = st.current_trace

    # ── build join point ──────────────────────────────────────────────────
    phi_bindings: list[PhiBinding] = []
    all_vars = set(then_snap.keys()) | set(else_snap.keys())
    for var in sorted(all_vars):
        then_name = then_snap.get(var, pre_snap.get(var, var))
        else_name = else_snap.get(var, pre_snap.get(var, var))
        if then_name != else_name or then_name != pre_snap.get(var, var):
            join_name = st.fresh_ssa(var)
            typ = st.var_types.get(var, uint_type())
            phi_bindings.append(
                PhiBinding(join_name, trivial_reftype(typ), then_name, else_name)
            )

    join_trace = st.fresh_trace()
    join = JoinPoint(
        bindings=tuple(phi_bindings),
        trace_name=join_trace,
        trace_left=then_trace,
        trace_right=else_trace,
    )

    if_stmt = If(cond, then_stmt, else_stmt, join)
    if pre_call_stmt:
        return Seq(pre_call_stmt, if_stmt)
    return if_stmt


# ── while loop ────────────────────────────────────────────────────────────────


def _lower_while(node: SolNode, st: LoweringState) -> Stmt:
    """Lower a while loop with explicit header join point."""
    cond_node = node.child("condition")
    body_node = node.child("body")

    pre_snap = st.snapshot()
    pre_trace = st.current_trace

    # Create header phi names for all currently live variables
    header_bindings: list[PhiBinding] = []
    header_names: dict[str, str] = {}
    for var, current in sorted(pre_snap.items()):
        header_name = st.fresh_ssa(var)
        header_names[var] = header_name
        typ = st.var_types.get(var, uint_type())
        header_bindings.append(
            PhiBinding(header_name, trivial_reftype(typ), current, "")
        )  # back-edge TBD

    header_trace = st.fresh_trace()
    cond = lower_expr(cond_node, st)

    # Lower body
    body_stmt = lower_stmt(body_node, st) if body_node else Skip()
    body_snap = st.snapshot()
    body_trace = st.current_trace

    # Patch back-edge names
    patched: list[PhiBinding] = []
    for pb in header_bindings:
        base_var = next((v for v, h in header_names.items() if h == pb.name), None)
        back_name = body_snap.get(base_var, pb.left) if base_var else pb.left
        patched.append(PhiBinding(pb.name, pb.typ, pb.left, back_name))

    join = JoinPoint(
        bindings=tuple(patched),
        trace_name=header_trace,
        trace_left=pre_trace,
        trace_right=body_trace,
    )

    post_snap = dict(pre_snap)
    post_snap.update(header_names)
    st.restore(post_snap)
    st.current_trace = header_trace

    return While(join, cond, body_stmt)


# ── for loop (desugared to init; while) ───────────────────────────────────────


def _lower_for(node: SolNode, st: LoweringState) -> Stmt:
    """Lower a for loop by desugaring to init; while(cond) { body; update }."""
    init_node = node.child("initializationExpression")
    cond_node = node.child("condition")
    update_node = node.child("loopExpression")
    body_node = node.child("body")

    stmts: list[Stmt] = []

    # Init
    if init_node:
        stmts.append(lower_stmt(init_node, st))

    # Build while from cond, body+update
    pre_snap = st.snapshot()
    pre_trace = st.current_trace

    header_bindings: list[PhiBinding] = []
    header_names: dict[str, str] = {}
    for var, current in sorted(pre_snap.items()):
        header_name = st.fresh_ssa(var)
        header_names[var] = header_name
        typ = st.var_types.get(var, uint_type())
        header_bindings.append(
            PhiBinding(header_name, trivial_reftype(typ), current, "")
        )

    header_trace = st.fresh_trace()
    cond = lower_expr(cond_node, st) if cond_node else AtomExpr(BoolLit(True))

    # Body + update
    body_stmts: list[Stmt] = []
    if body_node:
        body_stmts.append(lower_stmt(body_node, st))
    if update_node:
        body_stmts.append(lower_stmt(update_node, st))
    body_stmt = seq_stmts(body_stmts)

    body_snap = st.snapshot()
    body_trace = st.current_trace

    patched: list[PhiBinding] = []
    for pb in header_bindings:
        base_var = next((v for v, h in header_names.items() if h == pb.name), None)
        back_name = body_snap.get(base_var, pb.left) if base_var else pb.left
        patched.append(PhiBinding(pb.name, pb.typ, pb.left, back_name))

    join = JoinPoint(
        bindings=tuple(patched),
        trace_name=header_trace,
        trace_left=pre_trace,
        trace_right=body_trace,
    )

    post_snap = dict(pre_snap)
    post_snap.update(header_names)
    st.restore(post_snap)
    st.current_trace = header_trace

    stmts.append(While(join, cond, body_stmt))
    return seq_stmts(stmts)


# ── emit ──────────────────────────────────────────────────────────────────────


def _lower_emit(node: SolNode, st: LoweringState) -> Stmt:
    """Lower an emit statement."""
    event_call = node.child("eventCall")
    if event_call is None:
        return Skip()
    expr_node = event_call.child("expression")
    event_name = expr_node.get("name", "Event") if expr_node else "Event"

    in_pi = st.current_trace
    out_pi = st.fresh_trace()
    action = CallAction(This(), event_name)
    return Emit(out_pi, action, in_pi)


# ── function call in statement position ───────────────────────────────────────


def _lower_func_call_stmt(node: SolNode, st: LoweringState) -> Stmt:
    """Lower a function call in statement position."""
    expr_node = node.child("expression")
    if expr_node is None:
        return Skip()

    # Check if it's an isolated low-level call: addr.call.value(amount)("")
    eff = _lower_effectful_bool_call(node, st)
    if eff:
        call_stmt, _ = eff
        return call_stmt

    # require(cond) → assert
    if expr_node.node_type == "Identifier" and expr_node["name"] == "require":
        args = node.get("arguments", [])
        if args:
            arg0 = SolNode(args[0])
            # Low-level call: addr.call.value(v)(data), addr.delegatecall(...)
            lowered = _lower_effectful_bool_call(arg0, st)
            if lowered is not None:
                call_stmt, result_expr = lowered
                return Seq(
                    call_stmt,
                    Assert(Compare(CmpOp.Neq, result_expr, AtomExpr(IntLit(0)))),
                )
            # External view/pure call: ghost y = observe(addr, (C,f), π); assert y
            # Per resol.tex §2, pure predicate checks become ghost observations
            # with no trace advancement.
            if arg0.node_type == "FunctionCall":
                view_obs = _try_lower_view_call_as_observe(arg0, st)
                if view_obs is not None:
                    obs_stmt, ghost_expr = view_obs
                    return Seq(
                        obs_stmt,
                        Assert(Compare(CmpOp.Neq, ghost_expr, AtomExpr(BoolLit(False)))),
                    )
            # General effectful (non-view) external call
            pred_lowered = _lower_effectful_predicate(arg0, st)
            if pred_lowered is not None:
                call_stmt, qualifier = pred_lowered
                return Seq(call_stmt, Assert(qualifier))
            return Assert(expr_to_qualifier(arg0, st))
        return Skip()

    # assert(cond) → assert
    if expr_node.node_type == "Identifier" and expr_node["name"] == "assert":
        args = node.get("arguments", [])
        if args:
            lowered = _lower_effectful_bool_call(SolNode(args[0]), st)
            if lowered is not None:
                call_stmt, result_expr = lowered
                return Seq(
                    call_stmt,
                    Assert(Compare(CmpOp.Neq, result_expr, AtomExpr(IntLit(0)))),
                )
            pred_lowered = _lower_effectful_predicate(SolNode(args[0]), st)
            if pred_lowered is not None:
                call_stmt, qualifier = pred_lowered
                return Seq(call_stmt, Assert(qualifier))
            return Assert(expr_to_qualifier(SolNode(args[0]), st))
        return Skip()

    # revert() → assert false
    if expr_node.node_type == "Identifier" and expr_node["name"] == "revert":
        return Assert(
            Compare(CmpOp.Eq, AtomExpr(BoolLit(True)), AtomExpr(BoolLit(False)))
        )

    # selfdestruct(addr) / suicide(addr) → explicit terminal transfer action
    if expr_node.node_type == "Identifier" and expr_node["name"] in ("selfdestruct", "suicide"):
        args = node.get("arguments", [])
        target = lower_expr(SolNode(args[0]), st) if args else MsgSender()
        in_pi = st.current_trace
        out_pi = st.fresh_trace()
        return Emit(out_pi, SelfDestructAction(target), in_pi)

    # External call: addr.func(args)  OR  address.transfer(amount)
    if expr_node.node_type == "MemberAccess":
        member = expr_node["memberName"]
        base_node = expr_node.child("expression")
        if base_node is None:
            return Skip()

        addr_expr = lower_expr(base_node, st)
        args = [lower_expr(SolNode(a), st) for a in node.get("arguments", [])]

        # address.transfer(amount) → emit Transfer(address)
        # Do not rewrite contract/interface transfer(...) calls.
        base_tdesc = base_node.get("typeDescriptions", {})
        base_tstr = str(base_tdesc.get("typeString", "")).lower()
        is_address_transfer = (
            member == "transfer"
            and "address" in base_tstr
            and "contract" not in base_tstr
        )
        if is_address_transfer:
            value_expr = args[0] if args else AtomExpr(IntLit(0))
            in_pi = st.current_trace
            out_pi = st.fresh_trace()
            return Emit(out_pi, TransferAction(addr_expr), in_pi)

        # General external call: addr.func(args)
        # Check for {value: ...} option
        value_expr: Expr = AtomExpr(IntLit(0))
        options = node.get("options", [])
        option_names = node.get("names", [])
        for i, opt_name in enumerate(option_names):
            if opt_name == "value" and i < len(options):
                value_expr = lower_expr(SolNode(options[i]), st)

        in_pi = st.current_trace
        out_pi = st.fresh_trace()
        ret_name = st.fresh_ssa(f"__call_{member}")
        return Call(
            result_name=ret_name,
            result_type=trivial_reftype(uint_type()),
            out_trace=out_pi,
            addr=addr_expr,
            method=member,
            args=tuple(args),
            value=value_expr,
            in_trace=in_pi,
        )

    # Internal/other function calls — simplified
    return Skip()


# ═══════════════════════════════════════════════════════════════════════════════
#  Method / Constructor lowering
# ═══════════════════════════════════════════════════════════════════════════════


def _emit_storage_reads(st: LoweringState) -> Stmt:
    """
    Emit storage reads for all storage fields at the current trace.
    Must be called BEFORE lowering the body so SSA names are available.
    """
    reads: list[tuple[str, str]] = []
    for field_name, ftype in st.storage_fields.items():
        ssa_name = st.fresh_ssa(field_name)
        st.var_types[field_name] = ftype
        reads.append((field_name, ssa_name))

    if not reads:
        return Skip()
    return Read(bindings=tuple(reads), trace=st.current_trace)


def lower_function(fn: SolNode, st: LoweringState) -> Method | None:
    """Lower a Solidity function to a Resol Method."""
    name = fn.get("name", "")
    kind = _function_kind(fn, st.contract_name)
    if kind == "fallback":
        name = "fallback"
    elif not name:
        return None

    if kind not in ("function", "fallback"):
        return None

    body_node = function_body(fn)
    if body_node is None:
        return None  # interface / abstract

    body_node = _apply_function_modifiers(fn, body_node, st)

    # Reset per-method state
    st.reset_for_method()

    # Parameters
    params: list[Param] = []
    for p in function_params(fn):
        pname = p["name"]
        tn = p.child("typeName")
        typ = map_type_name(tn) if tn else uint_type()
        st.var_types[pname] = typ
        ssa_name = st.fresh_ssa(pname)
        params.append(Param(ssa_name, trivial_reftype(typ)))

    # Return type
    rets = function_returns(fn)
    if rets:
        tn = rets[0].child("typeName")
        ret_type = map_type_name(tn) if tn else uint_type()
    else:
        ret_type = bool_type()  # void → Bool dummy
    st.return_type = ret_type

    # State mutability
    mutability = fn.get("stateMutability", "nonpayable")
    is_view = mutability in ("view", "pure")

    # Emit storage reads BEFORE body so SSA names are available
    read_stmt = _emit_storage_reads(st)

    # Lower body
    body = lower_stmt(body_node, st)
    if not isinstance(read_stmt, Skip):
        body = Seq(read_stmt, body)

    # Return expression
    return_expr: Expr = Var(st.return_var) if st.return_var else AtomExpr(IntLit(0))

    # Build effect
    base_effect = _build_effect(st, is_view)
    body_effect = _compute_stmt_effect(body)
    effect = _union_effects(base_effect, body_effect)

    return Method(
        name=name,
        params=tuple(params),
        in_trace="π_0",
        return_type=trivial_reftype(ret_type),
        effect=effect,
        body=body,
        return_expr=return_expr,
        out_trace=st.current_trace,
    )


def lower_constructor(fn: SolNode, st: LoweringState) -> Constructor | None:
    """Lower a Solidity constructor to a Resol Constructor."""
    body_node = function_body(fn)
    if body_node is None:
        return None

    st.reset_for_method()

    # Parameters
    params: list[Param] = []
    for p in function_params(fn):
        pname = p["name"]
        tn = p.child("typeName")
        typ = map_type_name(tn) if tn else uint_type()
        st.var_types[pname] = typ
        ssa_name = st.fresh_ssa(pname)
        params.append(Param(ssa_name, trivial_reftype(typ)))

    # Emit storage reads BEFORE body
    read_stmt = _emit_storage_reads(st)

    # Lower body
    body = lower_stmt(body_node, st)
    if not isinstance(read_stmt, Skip):
        body = Seq(read_stmt, body)

    # Constructor always has write effects
    effect: Effect = EmptyEffect()
    for fname in st.storage_fields:
        wr_eff = WriteEffect(This(), QualifiedField(st.contract_name, fname))
        effect = _union_effects(effect, wr_eff)
    
    body_effect = _compute_stmt_effect(body)
    effect = _union_effects(effect, body_effect)

    return Constructor(
        params=tuple(params),
        in_trace="π_0",
        effect=effect,
        body=body,
        out_trace=st.current_trace,
    )


def _build_effect(st: LoweringState, is_view: bool) -> Effect:
    """Build effect summary from storage fields."""
    effect: Effect = EmptyEffect()
    if not is_view:
        for fname in st.storage_fields:
            wr_eff = WriteEffect(This(), QualifiedField(st.contract_name, fname))
            effect = _union_effects(effect, wr_eff)
    for fname in st.storage_fields:
        rd_eff = ReadEffect(This(), QualifiedField(st.contract_name, fname))
        effect = _union_effects(effect, rd_eff)
    return effect


# ═══════════════════════════════════════════════════════════════════════════════
#  Contract / Program lowering
# ═══════════════════════════════════════════════════════════════════════════════


def lower_contract(contract_node: SolNode) -> Contract:
    """Lower a Solidity ContractDefinition to a Resol Contract."""
    name = contract_node["name"]
    st = LoweringState(contract_name=name)

    storage: list[StorageField] = []
    structs: list[StructDef] = []
    methods: list[Method] = []
    ctor: Constructor | None = None

    # Pass 1: collect contract state declarations.
    for node in contract_node.children():
        match node.node_type:
            case "VariableDeclaration":
                fname = node["name"]
                tn = node.child("typeName")
                typ = map_type_name(tn) if tn else uint_type()
                storage.append(StorageField(fname, typ))
                st.storage_fields[fname] = typ

            case "StructDefinition":
                struct_name = node["name"]
                members = node.children("members")
                fields = []
                for m in members:
                    mname = m["name"]
                    mtn = m.child("typeName")
                    mtyp = map_type_name(mtn) if mtn else uint_type()
                    fields.append(StructFieldDecl(mname, mtyp))
                structs.append(StructDef(struct_name, tuple(fields)))

            case "ModifierDefinition":
                st.modifier_defs[node["name"]] = node

    # Pass 2: lower executable items with complete state metadata available.
    for node in contract_node.children():
        match node.node_type:
            case "FunctionDefinition":
                fkind = _function_kind(node, name)
                if fkind == "constructor":
                    ctor = lower_constructor(node, st)
                elif fkind in ("function", "fallback"):
                    m = lower_function(node, st)
                    if m:
                        methods.append(m)

            case "EventDefinition" | "ModifierDefinition" | "ErrorDefinition":
                pass  # handled elsewhere or not supported in v1

    return Contract(
        name=name,
        storage=tuple(storage),
        structs=tuple(structs),
        constructor=ctor,
        methods=tuple(methods),
    )


def lower_program(source_units: list[SolNode]) -> Program:
    """Lower all contracts from Solidity source units to a Resol Program."""
    contracts: list[Contract] = []
    for su in source_units:
        for node in su.children():
            if node.node_type == "ContractDefinition":
                ckind = node.get("contractKind", "contract")
                if ckind in ("contract", "abstract", "library"):
                    contracts.append(lower_contract(node))
    return Program(tuple(contracts))


def _modifier_invocation_name(invocation: SolNode) -> str | None:
    mod_name = invocation.child("modifierName")
    if mod_name is None:
        return None
    if mod_name.node_type in ("Identifier", "IdentifierPath"):
        return mod_name.get("name")
    if mod_name.node_type == "MemberAccess":
        return mod_name.get("memberName")
    return None


def _apply_function_modifiers(fn: SolNode, body_node: SolNode, st: LoweringState) -> SolNode:
    """Inline simple modifier bodies by replacing `_` placeholders with the function body."""
    invocations = fn.get("modifiers", [])
    if not invocations:
        return body_node

    wrapped = body_node
    for inv_raw in reversed(invocations):
        name = _modifier_invocation_name(SolNode(inv_raw)) if isinstance(inv_raw, dict) else None
        if not name:
            continue
        mod_def = st.modifier_defs.get(name)
        if mod_def is None:
            continue
        mod_body = mod_def.child("body")
        if mod_body is None:
            continue

        stmts: list[dict] = []
        inserted_body = False
        for stmt_raw in mod_body.get("statements", []):
            if isinstance(stmt_raw, dict) and stmt_raw.get("nodeType") == "PlaceholderStatement":
                inserted_body = True
                if wrapped.node_type == "Block":
                    stmts.extend(deepcopy(wrapped.get("statements", [])))
                else:
                    stmts.append(deepcopy(wrapped._raw))
            else:
                stmts.append(deepcopy(stmt_raw))

        if not inserted_body:
            if wrapped.node_type == "Block":
                stmts.extend(deepcopy(wrapped.get("statements", [])))
            else:
                stmts.append(deepcopy(wrapped._raw))

        wrapped = SolNode({"nodeType": "Block", "statements": stmts})

    return wrapped


# ═══════════════════════════════════════════════════════════════════════════════
#  Helpers
# ═══════════════════════════════════════════════════════════════════════════════


def _union_effects(a: Effect, b: Effect) -> Effect:
    if isinstance(a, EmptyEffect):
        return b
    if isinstance(b, EmptyEffect):
        return a
    return UnionEffect(a, b)


def _compute_stmt_effect(stmt: Stmt) -> Effect:
    """Helper to collect explicitly generated effects from statements in the body."""
    match stmt:
        case Skip():
            return EmptyEffect()
        case Let(name=_, typ=_, expr=_):
            return EmptyEffect()  # Exprs don't have effects
        case Seq(first=s1, second=s2):
            return _union_effects(_compute_stmt_effect(s1), _compute_stmt_effect(s2))
        case Assert() | Assume():
            return EmptyEffect()
        case Read(bindings=_, trace=_):
            return EmptyEffect() # read effects already captured by _build_effect
        case Write(bindings=_, trace=_):
            return EmptyEffect() # write effects already captured by _build_effect
        case Observe(addr=addr, field=field):
            return ReadEffect(addr, field)
        case Call(addr=addr, method=method):
            return _union_effects(InvkEffect(addr, method), SendEffect(addr))
        case DelegateCall(addr=addr, method=method):
            return InvkEffect(addr, method)
        case Emit(out_trace=_, action=action, in_trace=_):
            # Model value-transfer-like actions as send effects.
            match action:
                case TransferAction(addr=addr):
                    return SendEffect(addr)
                case SelfDestructAction(addr=addr):
                    return SendEffect(addr)
                case _:
                    return EmptyEffect()
        case If(then_branch=s1, else_branch=s2):
            return _union_effects(_compute_stmt_effect(s1), _compute_stmt_effect(s2))
        case While(body=b):
            return _compute_stmt_effect(b)
        case _:
            return EmptyEffect()
