"""
Resol pretty-printer — renders a Resol AST as human-readable text
matching the surface syntax from the resoltype.tex spec.
"""

from __future__ import annotations

from resolver.resol_ast import (
    # Types
    BaseType,
    MapType,
    StructType,
    Type,
    RefinementType,
    # Expressions
    AtomExpr,
    Var,
    MsgSender,
    MsgValue,
    This,
    BinOp,
    UnaryOp,
    MappingLit,
    StructLit,
    Index,
    Update,
    FieldAccess,
    IntLit,
    BoolLit,
    AddrLit,
    Expr,
    # Logical
    StateObs,
    FldProj,
    Sel,
    SumAgg,
    LogicalVar,
    LogicalTerm,
    # Qualifiers
    QTrue,
    Compare,
    QAnd,
    QOr,
    QNot,
    Qualifier,
    CallAction,
    DelegateAction,
    TransferAction,
    CreateAction,
    SelfDestructAction,
    Action,
    # Effects
    EmptyEffect,
    ReadEffect,
    WriteEffect,
    SendEffect,
    InvkEffect,
    UnionEffect,
    Effect,
    # Join / Statements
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
    Observe,
    Call,
    DelegateCall,
    Emit,
    Stmt,
    # Top-level
    Param,
    StructDef,
    StorageField,
    Constructor,
    Method,
    Contract,
    Program,
    QualifiedField,
)


# ── helpers ──────────────────────────────────────────────────────────────────


def _indent(text: str, n: int = 2) -> str:
    pad = " " * n
    return "\n".join(pad + line if line else line for line in text.splitlines())


# ── types ────────────────────────────────────────────────────────────────────


def pp_type(t: Type) -> str:
    match t:
        case BaseType(kind=k):
            return k.name
        case MapType(key_type=k, val_type=v):
            return f"Map({pp_type(k)}, {pp_type(v)})"
        case StructType(name=n):
            return f"Struct {n}"
    raise ValueError(f"Unknown type: {t}")


def pp_reftype(rt: RefinementType) -> str:
    q = pp_qualifier(rt.qualifier)
    if isinstance(rt.qualifier, QTrue):
        return pp_type(rt.base)
    return f"{{ν:{pp_type(rt.base)} | {q}}}"


# ── atoms / expressions ─────────────────────────────────────────────────────


def pp_atom(a) -> str:
    match a:
        case IntLit(value=v):
            return str(v)
        case BoolLit(value=v):
            return "true" if v else "false"
        case AddrLit(value=v):
            return v


def pp_expr(e: Expr) -> str:
    match e:
        case AtomExpr(atom=a):
            return pp_atom(a)
        case Var(name=n):
            return n
        case MsgSender():
            return "msg.sender"
        case MsgValue():
            return "msg.value"
        case This():
            return "this"
        case BinOp(op=op, left=l, right=r):
            return f"({pp_expr(l)} {op.value} {pp_expr(r)})"
        case UnaryOp(op=op, operand=x):
            return f"({op}{pp_expr(x)})"
        case MappingLit(entries=entries):
            inners = ", ".join(f"{pp_atom(k)} ↦ {pp_expr(v)}" for k, v in entries)
            return f"mapping({inners})"
        case StructLit(name=n, fields=fs):
            inners = ", ".join(f"{h} ↦ {pp_expr(v)}" for h, v in fs)
            return f"struct {n}({inners})"
        case Index(base=b, index=i):
            return f"{pp_expr(b)}[{pp_expr(i)}]"
        case Update(base=b, index=i, value=v):
            return f"{pp_expr(b)}[{pp_expr(i)} ◁ {pp_expr(v)}]"
        case FieldAccess(base=b, field_name=h):
            return f"{pp_expr(b)}.{h}"
    raise ValueError(f"Unknown expr: {e}")


# ── logical terms ────────────────────────────────────────────────────────────


def pp_logical_term(t: LogicalTerm) -> str:
    match t:
        case LogicalVar(name=n):
            return n
        case StateObs(field=f, trace=pi, addr=a):
            return f"State_({f.contract},{f.field_name})({pi}, {pp_expr(a)})"
        case FldProj(field_name=h, term=inner):
            return f"Fld_{h}({pp_logical_term(inner)})"
        case Sel(map_term=m, key_term=k):
            return f"Sel({pp_logical_term(m)}, {pp_logical_term(k)})"
        case SumAgg(term=inner):
            return f"Sum({pp_logical_term(inner)})"
        case _:
            # It is an Expr
            return pp_expr(t)


# ── qualifiers ───────────────────────────────────────────────────────────────


def pp_qualifier(q: Qualifier) -> str:
    match q:
        case QTrue():
            return "true"
        case Compare(op=op, left=l, right=r):
            return f"{pp_logical_term(l)} {op.value} {pp_logical_term(r)}"
        case QAnd(left=l, right=r):
            return f"({pp_qualifier(l)} ∧ {pp_qualifier(r)})"
        case QOr(left=l, right=r):
            return f"({pp_qualifier(l)} ∨ {pp_qualifier(r)})"
        case QNot(inner=i):
            return f"¬{pp_qualifier(i)}"
    raise ValueError(f"Unknown qualifier: {q}")


# ── actions ──────────────────────────────────────────────────────────────────


def pp_action(a: Action) -> str:
    match a:
        case CallAction(addr=addr, method=m):
            return f"Call({pp_expr(addr)}, {m})"
        case DelegateAction(addr=addr, method=m):
            return f"Delegate({pp_expr(addr)}, {m})"
        case TransferAction(addr=addr):
            return f"Transfer({pp_expr(addr)})"
        case CreateAction(contract=c):
            return f"Create({c})"
        case SelfDestructAction(addr=addr):
            return f"SelfDestruct({pp_expr(addr)})"
    raise ValueError(f"Unknown action: {a}")


# ── effects ──────────────────────────────────────────────────────────────────


def pp_qfield(qf: QualifiedField) -> str:
    return f"({qf.contract}, {qf.field_name})"


def pp_effect(eff: Effect) -> str:
    match eff:
        case EmptyEffect():
            return "∅"
        case ReadEffect(addr=a, field=f):
            return f"rd({pp_expr(a)}, {pp_qfield(f)})"
        case WriteEffect(addr=a, field=f):
            return f"wr({pp_expr(a)}, {pp_qfield(f)})"
        case SendEffect(addr=a):
            return f"send({pp_expr(a)})"
        case InvkEffect(addr=a, method=m):
            return f"invk({pp_expr(a)}, {m})"
        case UnionEffect(left=l, right=r):
            return f"{pp_effect(l)} ∪ {pp_effect(r)}"
    raise ValueError(f"Unknown effect: {eff}")


# ── join points ──────────────────────────────────────────────────────────────


def pp_phi(p: PhiBinding) -> str:
    return f"{p.name}:{pp_reftype(p.typ)} = Φ({p.left}, {p.right})"


def pp_join(j: JoinPoint) -> str:
    parts = [pp_phi(b) for b in j.bindings]
    parts.append(f"{j.trace_name}:Trace = Φ({j.trace_left}, {j.trace_right})")
    return "⟨" + "; ".join(parts) + "⟩"


# ── statements ───────────────────────────────────────────────────────────────


def pp_stmt(s: Stmt, indent: int = 0) -> str:
    pad = "  " * indent

    match s:
        case Skip():
            return f"{pad}skip"

        case Let(name=x, typ=t, expr=e):
            return f"{pad}let {x}:{pp_reftype(t)} = {pp_expr(e)}"

        case Seq(first=s1, second=s2):
            return pp_stmt(s1, indent) + ";\n" + pp_stmt(s2, indent)

        case Assert(qualifier=q):
            return f"{pad}assert {pp_qualifier(q)}"

        case Assume(qualifier=q):
            return f"{pad}assume {pp_qualifier(q)}"

        case If(cond=c, then_branch=t, else_branch=e, join=j):
            lines = [f"{pad}if {pp_expr(c)} then"]
            lines.append(pp_stmt(t, indent + 1))
            lines.append(f"{pad}else")
            lines.append(pp_stmt(e, indent + 1))
            lines.append(f"{pad}join {pp_join(j)}")
            return "\n".join(lines)

        case While(join=j, cond=c, body=b):
            lines = [f"{pad}while {pp_join(j)}; {pp_expr(c)} do"]
            lines.append(pp_stmt(b, indent + 1))
            return "\n".join(lines)

        case Read(bindings=bs, trace=pi):
            reads = " ".join(f"{g} as {x}" for g, x in bs)
            return f"{pad}read {reads} at {pi}"

        case Write(out_trace=pi_out, assignments=asgns, in_trace=pi_in):
            writes = " ".join(f"{pp_expr(e)} to {g}" for e, g in asgns)
            return f"{pad}let {pi_out} = write {writes} from {pi_in}"

        case Observe(name=y, typ=t, addr=a, field=f, trace=pi):
            return (
                f"{pad}ghost {y}:{pp_type(t)} = "
                f"observe({pp_expr(a)}, {pp_qfield(f)}, {pi})"
            )

        case Call(
            result_name=x,
            result_type=rt,
            out_trace=pi_out,
            addr=a,
            method=m,
            args=args,
            value=v,
            in_trace=pi_in,
        ):
            arg_str = ", ".join(pp_expr(a) for a in args)
            return (
                f"{pad}let ({x}:{pp_reftype(rt)}, {pi_out}) = "
                f"call {pp_expr(a)}.{m}({arg_str}) "
                f"with {pp_expr(v)} from {pi_in}"
            )

        case DelegateCall(
            result_name=x,
            result_type=rt,
            out_trace=pi_out,
            addr=a,
            method=m,
            args=args,
            in_trace=pi_in,
        ):
            arg_str = ", ".join(pp_expr(a) for a in args)
            return (
                f"{pad}let ({x}:{pp_reftype(rt)}, {pi_out}) = "
                f"delegatecall {pp_expr(a)}.{m}({arg_str}) "
                f"from {pi_in}"
            )

        case Emit(out_trace=pi_out, action=act, in_trace=pi_in):
            return f"{pad}let {pi_out} = emit {pp_action(act)} from {pi_in}"

    raise ValueError(f"Unknown stmt: {s}")


# ── top-level ────────────────────────────────────────────────────────────────


def pp_param(p: Param) -> str:
    return f"{p.name}:{pp_reftype(p.typ)}"


def pp_storage_field(sf: StorageField) -> str:
    return f"{sf.name}:{pp_type(sf.typ)}"


def pp_struct_def(sd: StructDef) -> str:
    fields = "; ".join(f"{f.name}:{pp_type(f.typ)}" for f in sd.fields)
    return f"struct {sd.name} {{ {fields} }}"


def pp_constructor(c: Constructor) -> str:
    params = ", ".join(pp_param(p) for p in c.params)
    params_with_trace = (
        f"{params}, {c.in_trace}:Trace" if params else f"{c.in_trace}:Trace"
    )
    lines = [
        f"constructor({params_with_trace}):Trace eff {pp_effect(c.effect)} =",
    ]
    lines.append(pp_stmt(c.body, indent=1))
    lines.append(f"  ; {c.out_trace}")
    return "\n".join(lines)


def pp_method(m: Method) -> str:
    params = ", ".join(pp_param(p) for p in m.params)
    params_with_trace = (
        f"{params}, {m.in_trace}:Trace" if params else f"{m.in_trace}:Trace"
    )
    lines = [
        f"fun {m.name}({params_with_trace})"
        f":{pp_reftype(m.return_type)} × Trace eff {pp_effect(m.effect)} =",
    ]
    lines.append(pp_stmt(m.body, indent=1))
    lines.append(f"  ; ({pp_expr(m.return_expr)}, {m.out_trace})")
    return "\n".join(lines)


def pp_contract(c: Contract) -> str:
    lines = [f"contract {c.name} {{"]

    if c.storage:
        for sf in c.storage:
            lines.append(f"  {pp_storage_field(sf)};")

    if c.structs:
        lines.append("")
        for sd in c.structs:
            lines.append(f"  {pp_struct_def(sd)};")

    if c.constructor:
        lines.append("")
        lines.append(_indent(pp_constructor(c.constructor)))

    for m in c.methods:
        lines.append("")
        lines.append(_indent(pp_method(m)))

    lines.append("}")
    return "\n".join(lines)


def pp_program(p: Program) -> str:
    return "\n\n".join(pp_contract(c) for c in p.contracts)
