"""
ResolType — refinement type checker for Resol IR.

Implements the typing rules from §5 of resoltype.tex:
  • Typing environments: Γ (executable vars), Ψ (ghost vars),
    Σ (trace vars), Ξ (path conditions)
  • Expression typing (T-This, T-Op, …)
  • Statement typing (T-Let, T-Seq, T-Read, T-Write, T-Call, T-Emit,
    T-Assert, T-If, T-While)
  • Method typing (T-Method) with effect checking
  • Z3-backed verification condition discharge (§5.1, §5.3)
"""

from __future__ import annotations

from dataclasses import dataclass, field

from resolver.resol_ast import (
    # types
    BaseType, BaseTypeKind, MapType, Type, RefinementType,
    # expressions
    AtomExpr, Var, MsgSender, MsgValue, This,
    BinOp, BinOpKind, UnaryOp, IntLit, BoolLit, Index, Update, FieldAccess, Expr,
    # qualifiers
    QTrue, Compare, CmpOp, QAnd, QOr, QNot, Qualifier,
    # effects
    EmptyEffect, ReadEffect, WriteEffect, SendEffect,
    InvkEffect, UnionEffect, Effect,
    TransferAction, SelfDestructAction,
    QualifiedField, JoinPoint,
    Skip, Let, Seq, Assert, Assume,
    If, While, Read, Write, Call, DelegateCall, Observe, Emit, Stmt,
    # top-level
    Constructor, Method, Contract, Program,
    # helpers
    trivial_reftype,
    uint_type, bool_type, addr_type, wei_type,
)
from resolver.diagnostics import Diagnostic, Severity
from resolver.smt import SmtContext, VCStatus


# ═══════════════════════════════════════════════════════════════════════════════
#  Typing environments
# ═══════════════════════════════════════════════════════════════════════════════


@dataclass(slots=True)
class TypeEnv:
    """
    Typing context  Δ; Γ; Ψ; Σ; Ξ

    Δ  — contract table (storage fields, struct defs)
    Γ  — refinement types for executable SSA variables
    Ψ  — base types for ghost / observe variables
    Σ  — trace variables currently in scope
    Ξ  — path condition (accumulated logical assumptions)
    smt — Z3 solver context for VC discharge
    """
    contract_name: str = ""
    # Δ — storage declarations
    storage: dict[str, Type] = field(default_factory=dict)
    # Γ — executable variable → refinement type
    gamma: dict[str, RefinementType] = field(default_factory=dict)
    # Ψ — ghost variable → base type
    psi: dict[str, Type] = field(default_factory=dict)
    # Σ — set of trace names in scope
    sigma: set[str] = field(default_factory=set)
    # Ξ — path conditions (list of qualifier formulas)
    xi: list[Qualifier] = field(default_factory=list)
    # Z3 solver context (shared, not copied — uses push/pop for branches)
    smt: SmtContext | None = None

    def copy(self) -> TypeEnv:
        return TypeEnv(
            contract_name=self.contract_name,
            storage=dict(self.storage),
            gamma=dict(self.gamma),
            psi=dict(self.psi),
            sigma=set(self.sigma),
            xi=list(self.xi),
            smt=self.smt,  # shared reference
        )

    def extend_gamma(self, name: str, typ: RefinementType) -> None:
        """Extend Γ with x : τ."""
        self.gamma[name] = typ

    def extend_sigma(self, trace: str) -> None:
        """Extend Σ with π : Trace."""
        self.sigma.add(trace)

    def extend_xi(self, phi: Qualifier) -> None:
        """Extend Ξ with assumption φ and add to Z3 context."""
        self.xi.append(phi)
        if self.smt is not None:
            self.smt.add_assumption(phi)

    def extend_xi_z3(self, phi: Qualifier, z3_fact) -> None:
        """Extend Ξ with assumption φ and an explicit Z3 formula."""
        self.xi.append(phi)
        if self.smt is not None:
            self.smt.add_z3_assertion(z3_fact)


@dataclass(slots=True)
class TypeResult:
    """Result of typing a statement: updated env + synthesized effect."""
    env: TypeEnv
    effect: Effect


# ═══════════════════════════════════════════════════════════════════════════════
#  Expression typing
# ═══════════════════════════════════════════════════════════════════════════════


def _base_of(typ: Type) -> BaseTypeKind | None:
    """Extract the base type kind, if it is a base type."""
    if isinstance(typ, BaseType):
        return typ.kind
    return None


def type_of_expr(env: TypeEnv, expr: Expr) -> RefinementType:
    """
    Type an expression under the given environment.
    Returns a refinement type  {ν : T | φ}.
    """
    match expr:
        case This():
            return RefinementType(addr_type(),
                                  Compare(CmpOp.Eq, Var("ν"), Var("self")))
        case MsgSender():
            return trivial_reftype(addr_type())
        case MsgValue():
            return RefinementType(wei_type(),
                                  Compare(CmpOp.Ge, Var("ν"), AtomExpr(IntLit(0))))
        case AtomExpr(atom=IntLit(value=n)):
            return RefinementType(uint_type(),
                                  Compare(CmpOp.Eq, Var("ν"), AtomExpr(IntLit(n))))
        case AtomExpr(atom=BoolLit(value=b)):
            return RefinementType(bool_type(),
                                  Compare(CmpOp.Eq, Var("ν"), AtomExpr(BoolLit(b))))
        case Var(name=name):
            if name in env.gamma:
                return env.gamma[name]
            return trivial_reftype(uint_type())
        case BinOp(op=op, left=left, right=right):
            lt = type_of_expr(env, left)
            _ = type_of_expr(env, right)
            if op in (BinOpKind.Eq, BinOpKind.Neq,
                      BinOpKind.Lt, BinOpKind.Gt,
                      BinOpKind.Le, BinOpKind.Ge,
                      BinOpKind.And, BinOpKind.Or):
                return trivial_reftype(bool_type())
            return trivial_reftype(lt.base)
        case UnaryOp(op="!", operand=_):
            return trivial_reftype(bool_type())
        case UnaryOp(op=_, operand=sub):
            return type_of_expr(env, sub)
        case Index(base=base, index=_):
            bt = type_of_expr(env, base)
            if isinstance(bt.base, MapType):
                return trivial_reftype(bt.base.val_type)
            return trivial_reftype(uint_type())
        case Update(base=base, index=_, value=_):
            return type_of_expr(env, base)
        case FieldAccess(base=_, field_name=_):
            return trivial_reftype(uint_type())
        case _:
            return trivial_reftype(uint_type())


# ═══════════════════════════════════════════════════════════════════════════════
#  Statement typing (with Z3 VC generation)
# ═══════════════════════════════════════════════════════════════════════════════


def check_stmt(env: TypeEnv, stmt: Stmt,
               diags: list[Diagnostic] | None = None) -> TypeResult:
    """
    Check a statement under the given typing environment.
    Returns updated environment + synthesized effect.
    Generates Z3 verification conditions when an SmtContext is present.
    """
    if diags is None:
        diags = []

    match stmt:
        # ── T-Skip ──────────────────────────────────────────────────────
        case Skip():
            return TypeResult(env, EmptyEffect())

        # ── T-Let  (§5.4 Bindings) ──────────────────────────────────────
        case Let(name=name, typ=ann_type, expr=expr):
            _ = type_of_expr(env, expr)
            out = env.copy()
            out.extend_gamma(name, ann_type)

            # Register the variable in Z3 with its declared type
            if out.smt is not None:
                z3_var = out.smt.get_const(name, ann_type.base)
                z3_rhs = out.smt.expr_to_z3(expr)
                # Assert the binding: x = e
                import z3 as z3mod
                if z3mod.is_bool(z3_var) and not z3mod.is_bool(z3_rhs):
                    out.smt.add_z3_assertion(z3_var == (z3_rhs != z3mod.IntVal(0)))
                elif not z3mod.is_bool(z3_var) and z3mod.is_bool(z3_rhs):
                    out.smt.add_z3_assertion(z3_var == z3mod.If(z3_rhs, z3mod.IntVal(1), z3mod.IntVal(0)))
                else:
                    try:
                        out.smt.add_z3_assertion(z3_var == z3_rhs)
                    except Exception:
                        pass  # incompatible sorts, skip binding

            return TypeResult(out, EmptyEffect())

        # ── T-Seq  (§5.4 Sequencing) ───────────────────────────────────
        case Seq(first=s1, second=s2):
            r1 = check_stmt(env, s1, diags)
            r2 = check_stmt(r1.env, s2, diags)
            return TypeResult(r2.env, _union(r1.effect, r2.effect))

        # ── T-Assert  (§5.4 Assertions) ────────────────────────────────
        #    Ξ ⊨ φ  — VC discharged by Z3
        case Assert(qualifier=qual):
            out = env.copy()

            # VC: can we prove this assertion from path conditions?
            if out.smt is not None:
                vc = out.smt.check_valid(
                    qual,
                    desc=f"assert in {env.contract_name}")
                if vc.status == VCStatus.INVALID:
                    from resolver.printer import pp_qualifier
                    diags.append(Diagnostic(
                        Severity.WARNING,
                        env.contract_name, "",
                        f"Assertion may not hold: {pp_qualifier(qual)}",
                        f"Z3 found counterexample: {vc.counterexample}",
                    ))

            # After assert, add to path condition (it's now assumed true)
            out.extend_xi(qual)
            return TypeResult(out, EmptyEffect())

        # ── T-Assume ───────────────────────────────────────────────────
        case Assume(qualifier=qual):
            out = env.copy()
            out.extend_xi(qual)
            return TypeResult(out, EmptyEffect())

        # ── T-Read  (§5.4 Local storage) ──────────────────────────────
        #    read g as x at π  ▷  Γ,x:{ν:T_g|ν=State(π,self)}; rd(self,(C,g))
        case Read(bindings=bindings, trace=trace):
            out = env.copy()
            eff: Effect = EmptyEffect()
            for field_name, ssa_name in bindings:
                ftype = env.storage.get(field_name, uint_type())
                # Qualifier: ν = State_{(C,g)}(π, self)
                qual = Compare(CmpOp.Eq, Var("ν"),
                              Var(f"State_{env.contract_name}_{field_name}_{trace}"))
                rtype = RefinementType(ftype, qual)
                out.extend_gamma(ssa_name, rtype)

                # Z3: declare variable and assert x = State(π, self)
                if out.smt is not None:
                    import z3 as z3mod
                    z3_var = out.smt.get_const(ssa_name, ftype)
                    state_fn = out.smt.get_state_func(env.contract_name, field_name)
                    z3_trace = out.smt.get_const(trace)
                    z3_self = out.smt.get_const("self")
                    if isinstance(ftype, MapType):
                        # For mappings, variable is an array — assert equality
                        # through an uninterpreted function
                        pass
                    else:
                        out.smt.add_z3_assertion(z3_var == state_fn(z3_trace, z3_self))

                rd = ReadEffect(This(), QualifiedField(env.contract_name, field_name))
                eff = _union(eff, rd)
            return TypeResult(out, eff)

        # ── T-Write  (§5.4 Local storage) ─────────────────────────────
        #    let π' = write e to g from π
        #    ▷  Σ,π'; Ξ, State(π',self)=e, Frame(π,π',self); wr(self,(C,g))
        case Write(out_trace=out_trace, assignments=assignments, in_trace=in_trace):
            out = env.copy()
            eff: Effect = EmptyEffect()
            out.extend_sigma(out_trace)

            for val_expr, field_name in assignments:
                _ = type_of_expr(env, val_expr)
                wr = WriteEffect(This(), QualifiedField(env.contract_name, field_name))
                eff = _union(eff, wr)

                # Z3: State_{(C,g)}(π', self) = e
                if out.smt is not None:
                    import z3 as z3mod
                    ftype = env.storage.get(field_name, uint_type())
                    # Only assert scalar state facts (maps use Array sort,
                    # which is incompatible with the Int-sorted State function)
                    if not isinstance(ftype, MapType):
                        state_fn = out.smt.get_state_func(env.contract_name, field_name)
                        z3_new_trace = out.smt.get_const(out_trace)
                        z3_self = out.smt.get_const("self")
                        z3_val = out.smt.expr_to_z3(val_expr)
                        try:
                            out.smt.add_z3_assertion(
                                state_fn(z3_new_trace, z3_self) == z3_val)
                        except Exception:
                            pass  # sort mismatch — skip

                    # Frame fact: for all other fields g' ≠ g,
                    # State_{(C,g')}(π', self) = State_{(C,g')}(π, self)
                    z3_new_trace = out.smt.get_const(out_trace)
                    z3_old_trace = out.smt.get_const(in_trace)
                    z3_self = out.smt.get_const("self")
                    for other_field, other_type in env.storage.items():
                        if other_field != field_name and not isinstance(other_type, MapType):
                            other_fn = out.smt.get_state_func(
                                env.contract_name, other_field)
                            out.smt.add_z3_assertion(
                                other_fn(z3_new_trace, z3_self) ==
                                other_fn(z3_old_trace, z3_self))

            return TypeResult(out, eff)

        # ── T-Call  (§5.5 External calls) ─────────────────────────────
        #    let (x, π_{k+1}) = call a.f(args) with e_v from π_k
        #    ▷  Γ,x:{ν:T_r|φ_ret[args/formals]};  Σ,π_{k+1};
        #       Ξ, φ_post[args/formals, x/z_r, π_k/π_in, π_{k+1}/π_out];
        #       ε_f ∪ invk(a,f) ∪ send(a)
        case Call(result_name=result_name, result_type=result_type,
                  out_trace=out_trace, addr=addr, method=method,
                  args=args, value=_, in_trace=in_trace):
            out = env.copy()
            out.extend_gamma(result_name, result_type)
            out.extend_sigma(out_trace)

            eff: Effect = InvkEffect(addr, method)
            eff = _union(eff, SendEffect(addr))

            # Instantiate callee postcondition into Z3 context.
            # Resolve the callee spec from the contract table (Δ).
            callee_spec = _resolve_callee(env, method)
            if callee_spec is not None:
                if out.smt is not None:
                    _instantiate_call_postcondition(
                        out, callee_spec, result_name, args,
                        in_trace, out_trace)
                eff = _union(eff, callee_spec.effect)
            elif out.smt is not None:
                # Unknown callee — conservative: no postcondition assumed,
                # state may have arbitrarily changed across the call.
                out.smt.get_const(result_name, result_type.base)
                out.smt.get_const(out_trace)

            return TypeResult(out, eff)

        # ── T-Delegate  (§5.5 Delegated calls) ────────────────────────
        #    let (x, π_{k+1}) = delegatecall a.f(args) from π_k
        #    ▷  Γ,x:{ν:T_r|φ_ret};  Σ,π_{k+1};
        #       Ξ, rebindPost(φ_post, self, π_k, π_{k+1});
        #       rebindEff(ε_f, self) ∪ invk(a,f)
        case DelegateCall(result_name=result_name, result_type=result_type,
                          out_trace=out_trace, addr=addr, method=method,
                          args=args, in_trace=in_trace):
            out = env.copy()
            out.extend_gamma(result_name, result_type)
            out.extend_sigma(out_trace)

            eff: Effect = InvkEffect(addr, method)

            # Resolve callee spec and rebind postcondition/effects
            # to caller's self and traces.
            callee_spec = _resolve_callee(env, method)
            if callee_spec is not None:
                if out.smt is not None:
                    _instantiate_delegate_postcondition(
                        out, callee_spec, result_name, args,
                        in_trace, out_trace)
                rebound_eff = _rebind_effect(callee_spec.effect, This(), callee_spec.contract_name, env.contract_name)
                eff = _union(eff, rebound_eff)
            elif out.smt is not None:
                out.smt.get_const(result_name, result_type.base)
                out.smt.get_const(out_trace)

            return TypeResult(out, eff)

        # ── T-Observe  (§5.4 Ghost observation) ───────────────────────
        #    ghost y:T = observe(a, ℓ, π_k)
        #    ▷  Γ;  Ψ,y:T;  Σ;  Ξ, y = State_ℓ(π_k, a);  rd(a, ℓ)
        case Observe(name=name, typ=typ, addr=addr,
                     field=field, trace=trace):
            out = env.copy()
            # Extend Ψ (ghost variables) with y : T
            out.psi[name] = typ
            # Add y = State_ℓ(π_k, a) to Ξ
            state_var_name = f"State_{field.contract}_{field.field_name}_{trace}"
            qual = Compare(CmpOp.Eq, Var(name), Var(state_var_name))
            out.extend_xi(qual)

            # Z3: ghost y = State_{(C',g')}(π, a)
            if out.smt is not None:
                z3_y = out.smt.get_const(name, typ)
                state_fn = out.smt.get_state_func(field.contract, field.field_name)
                z3_trace = out.smt.get_const(trace)
                z3_addr = out.smt.expr_to_z3(addr)
                try:
                    out.smt.add_z3_assertion(z3_y == state_fn(z3_trace, z3_addr))
                except Exception:
                    pass  # sort mismatch

            eff = ReadEffect(addr, field)
            return TypeResult(out, eff)

        # ── T-Emit  (§5.5 Event emission) ─────────────────────────────
        case Emit(out_trace=out_trace, action=action, in_trace=in_trace):
            out = env.copy()
            out.extend_sigma(out_trace)
            match action:
                case TransferAction(addr=addr):
                    return TypeResult(out, SendEffect(addr))
                case SelfDestructAction(addr=addr):
                    return TypeResult(out, SendEffect(addr))
                case _:
                    return TypeResult(out, EmptyEffect())

        # ── T-If  (§5.6 Control flow) ─────────────────────────────────
        case If(cond=cond, then_branch=then_b, else_branch=else_b, join=join):
            _ = type_of_expr(env, cond)

            # Then branch with push/pop
            then_env = env.copy()
            if then_env.smt:
                then_env.smt.push()
            then_env.extend_xi(_reflect(cond))
            r1 = check_stmt(then_env, then_b, diags)
            if then_env.smt:
                then_env.smt.pop()

            # Else branch with push/pop
            else_env = env.copy()
            if else_env.smt:
                else_env.smt.push()
            else_env.extend_xi(QNot(_reflect(cond)))
            r2 = check_stmt(else_env, else_b, diags)
            if else_env.smt:
                else_env.smt.pop()

            joined = _apply_join(env, r1, r2, join)
            eff = _union(r1.effect, r2.effect)
            return TypeResult(joined, eff)

        # ── T-While  (§5.6 Loops) ────────────────────────────────────
        case While(join=header, cond=cond, body=body):
            header_env = _header_env(env, header)
            _ = type_of_expr(header_env, cond)
            body_env = header_env.copy()
            body_env.extend_xi(_reflect(cond))
            r = check_stmt(body_env, body, diags)

            post_env = header_env.copy()
            post_env.extend_xi(QNot(_reflect(cond)))
            return TypeResult(post_env, r.effect)

        case _:
            return TypeResult(env, EmptyEffect())


# ═══════════════════════════════════════════════════════════════════════════════
#  Method typing  (T-Method)
# ═══════════════════════════════════════════════════════════════════════════════


def check_method(contract: Contract, method: Method) -> tuple[TypeResult, list[Diagnostic]]:
    """
    Check a method body against its declaration.
    Returns the typing result and any diagnostics.
    """
    diags: list[Diagnostic] = []

    # Create a fresh SMT context for this method
    smt = SmtContext()

    env = TypeEnv(contract_name=contract.name, smt=smt)

    # Δ — storage fields
    for sf in contract.storage:
        env.storage[sf.name] = sf.typ

    # Γ₀ — parameters
    for p in method.params:
        env.extend_gamma(p.name, p.typ)
        # Register parameter in Z3
        smt.get_const(p.name, p.typ.base)

    # Σ₀ — entry trace
    env.extend_sigma(method.in_trace)
    smt.get_const(method.in_trace)

    # Type-check body (passes diags list for VC failures)
    result = check_stmt(env, method.body, diags)

    # Verify output trace is in scope
    if method.out_trace not in result.env.sigma:
        diags.append(Diagnostic(
            Severity.ERROR, contract.name, method.name,
            f"Output trace {method.out_trace} not in scope after body",
            f"Available traces: {sorted(result.env.sigma)}",
        ))

    # Check effect containment: ε_body ⊆ ε_declared
    body_atoms = _collect_effect_atoms(result.effect)
    decl_atoms = _collect_effect_atoms(method.effect)
    for atom in body_atoms:
        if atom not in decl_atoms:
            diags.append(Diagnostic(
                Severity.WARNING, contract.name, method.name,
                f"Synthesized effect {atom} not declared",
            ))

    # Report VC statistics
    if smt.vc_log:
        total = len(smt.vc_log)
        valid = sum(1 for _, r in smt.vc_log if r.status == VCStatus.VALID)
        invalid = sum(1 for _, r in smt.vc_log if r.status == VCStatus.INVALID)
        if total > 0:
            diags.append(Diagnostic(
                Severity.INFO, contract.name, method.name,
                f"Z3 checked {total} VC(s): {valid} valid, {invalid} invalid",
            ))

    return result, diags


def check_constructor(contract: Contract, ctor: Constructor) -> tuple[TypeResult, list[Diagnostic]]:
    """Check a constructor body with Z3."""
    diags: list[Diagnostic] = []
    smt = SmtContext()
    env = TypeEnv(contract_name=contract.name, smt=smt)

    for sf in contract.storage:
        env.storage[sf.name] = sf.typ
    for p in ctor.params:
        env.extend_gamma(p.name, p.typ)
        smt.get_const(p.name, p.typ.base)
    env.extend_sigma(ctor.in_trace)
    smt.get_const(ctor.in_trace)

    result = check_stmt(env, ctor.body, diags)

    if ctor.out_trace not in result.env.sigma:
        diags.append(Diagnostic(
            Severity.ERROR, contract.name, "constructor",
            f"Output trace {ctor.out_trace} not in scope after body",
        ))

    return result, diags


def check_contract(contract: Contract) -> list[Diagnostic]:
    """Type-check all methods in a contract."""
    diags: list[Diagnostic] = []
    if contract.constructor:
        _, d = check_constructor(contract, contract.constructor)
        diags.extend(d)
    for m in contract.methods:
        _, d = check_method(contract, m)
        diags.extend(d)
    return diags


def check_program(program: Program) -> list[Diagnostic]:
    """Type-check an entire program."""
    global _contract_table
    # Populate Δ — the contract table for callee resolution
    _contract_table = {c.name: c for c in program.contracts}
    diags: list[Diagnostic] = []
    for c in program.contracts:
        diags.extend(check_contract(c))
    return diags


# ═══════════════════════════════════════════════════════════════════════════════
#  Callee resolution and postcondition instantiation (§5.5)
# ═══════════════════════════════════════════════════════════════════════════════


@dataclass
class CalleeSpec:
    """Resolved callee method specification  Spec_{C',f}."""
    contract_name: str
    method_name: str
    param_names: tuple[str, ...]
    in_trace: str
    out_trace: str
    return_type: RefinementType
    postcondition: Qualifier  # φ_post
    effect: Effect


# Module-level contract table, populated during program checking
_contract_table: dict[str, Contract] = {}


def _resolve_callee(env: TypeEnv, method_name: str) -> CalleeSpec | None:
    """
    calleeOf(cs) : resolve a call site to a callee specification.

    Currently looks up the method in all known contracts.
    Returns None if the callee is unknown (e.g., low-level call).
    """
    for cname, contract in _contract_table.items():
        for m in contract.methods:
            if m.name == method_name:
                return CalleeSpec(
                    contract_name=cname,
                    method_name=method_name,
                    param_names=tuple(p.name for p in m.params),
                    in_trace=m.in_trace,
                    out_trace=m.out_trace,
                    return_type=m.return_type,
                    postcondition=QTrue(),      # default: no postcondition annotation
                    effect=m.effect,
                )
    return None


def _instantiate_call_postcondition(
    env: TypeEnv, spec: CalleeSpec, result_name: str,
    _: tuple[Expr, ...], in_trace: str, out_trace: str,
) -> None:
    """
    T-Call postcondition instantiation:
      φ_post[e_i/z_i, x/z_r, π_k/π_in, π_{k+1}/π_out] → add to Ξ & Z3

    Also asserts trace freshness (π_out is opaque — no state frame assumed).
    """
    if env.smt is None:
        return

    # Register result and trace in Z3
    env.smt.get_const(result_name, spec.return_type.base)
    env.smt.get_const(out_trace)

    # Build substitution: callee trace names → caller trace names
    # This connects the callee's specification to the call site
    z3_in = env.smt.get_const(in_trace)
    z3_out = env.smt.get_const(out_trace)
    callee_in = env.smt.get_const(f"__callee_{spec.in_trace}")
    callee_out = env.smt.get_const(f"__callee_{spec.out_trace}")

    # Assert trace ordering: callee's view maps to caller's traces
    env.smt.add_z3_assertion(callee_in == z3_in)
    env.smt.add_z3_assertion(callee_out == z3_out)

    # If postcondition is non-trivial, instantiate it
    if not isinstance(spec.postcondition, QTrue):
        env.add_assumption(spec.postcondition)


def _instantiate_delegate_postcondition(
    env: TypeEnv, spec: CalleeSpec, result_name: str,
    _: tuple[Expr, ...], in_trace: str, out_trace: str,
) -> None:
    """
    T-Delegate postcondition instantiation with rebindPost:
      rebindPost(φ_post[e_i/z_i, x/z_r], self, π_k, π_{k+1})

    rebindPost: all callee storage references (State_{(C',g)} with C'=callee)
    are reinterpreted as if operating on the caller's self.
    """
    if env.smt is None:
        return

    env.smt.get_const(result_name, spec.return_type.base)
    env.smt.get_const(out_trace)

    # rebindPost: callee's storage effects apply to caller's address (self)
    # Assert that the delegate used caller's storage context
    _ = env.smt.get_const(in_trace)
    _ = env.smt.get_const(out_trace)
    _ = env.smt.get_const("self")

    # For each callee storage field, assert frame-through-self:
    # State_{(C',g)}(π_out, self) may have changed
    # (conservative: no frame for callee's fields, they ran as self)
    callee_contract = _contract_table.get(spec.contract_name)
    if callee_contract:
        # rebindEff: callee storage fields are now attributed to caller
        for sf in callee_contract.storage:
            if sf.name in env.storage:
                # Same-named field: callee operated on caller's storage
                _ = env.smt.get_state_func(
                    env.contract_name, sf.name)
                # No frame assertion — state may have changed

    if not isinstance(spec.postcondition, QTrue):
        env.add_assumption(spec.postcondition)


# ═══════════════════════════════════════════════════════════════════════════════
#  Helpers
# ═══════════════════════════════════════════════════════════════════════════════


def _rebind_effect(eff: Effect, new_self: Expr, callee_contract: str, caller_contract: str) -> Effect:
    """rebindEff: replace callee's self with caller's self in effect summary."""
    match eff:
        case EmptyEffect():
            return eff
        case ReadEffect(addr=a, field=f):
            # Only rebind if it's acting on callee's self
            if isinstance(a, This) and f.contract == callee_contract:
                return ReadEffect(new_self, QualifiedField(caller_contract, f.field_name))
            return eff
        case WriteEffect(addr=a, field=f):
            if isinstance(a, This) and f.contract == callee_contract:
                return WriteEffect(new_self, QualifiedField(caller_contract, f.field_name))
            return eff
        case InvkEffect():
            return eff
        case SendEffect():
            return eff
        case UnionEffect(left=l, right=r):
            return UnionEffect(
                _rebind_effect(l, new_self, callee_contract, caller_contract),
                _rebind_effect(r, new_self, callee_contract, caller_contract)
            )
        case _:
            return eff


def _union(a: Effect, b: Effect) -> Effect:
    if isinstance(a, EmptyEffect):
        return b
    if isinstance(b, EmptyEffect):
        return a
    return UnionEffect(a, b)


def _reflect(cond: Expr) -> Qualifier:
    """Extract a logical reflection φ_e from a Boolean expression e.  §5.6"""
    match cond:
        case BinOp(op=BinOpKind.Eq, left=l, right=r):
            return Compare(CmpOp.Eq, l, r)
        case BinOp(op=BinOpKind.Neq, left=l, right=r):
            return Compare(CmpOp.Neq, l, r)
        case BinOp(op=BinOpKind.Lt, left=l, right=r):
            return Compare(CmpOp.Lt, l, r)
        case BinOp(op=BinOpKind.Gt, left=l, right=r):
            return Compare(CmpOp.Gt, l, r)
        case BinOp(op=BinOpKind.Le, left=l, right=r):
            return Compare(CmpOp.Le, l, r)
        case BinOp(op=BinOpKind.Ge, left=l, right=r):
            return Compare(CmpOp.Ge, l, r)
        case BinOp(op=BinOpKind.And, left=l, right=r):
            return QAnd(_reflect(l), _reflect(r))
        case BinOp(op=BinOpKind.Or, left=l, right=r):
            return QOr(_reflect(l), _reflect(r))
        case Var(name=n):
            return Compare(CmpOp.Neq, Var(n), AtomExpr(BoolLit(False)))
        case _:
            return QTrue()


def _apply_join(base_env: TypeEnv, r1: TypeResult, r2: TypeResult,
                join: JoinPoint) -> TypeEnv:
    """Apply a JoinPoint to merge two branch environments.  §5.6"""
    out = base_env.copy()
    for pb in join.bindings:
        out.extend_gamma(pb.name, pb.typ)
    out.extend_sigma(join.trace_name)
    common_traces = r1.env.sigma & r2.env.sigma
    for t in common_traces:
        out.extend_sigma(t)
    return out


def _header_env(base_env: TypeEnv, header: JoinPoint) -> TypeEnv:
    """Build loop header environment from a JoinPoint."""
    env = base_env.copy()
    for pb in header.bindings:
        env.extend_gamma(pb.name, pb.typ)
    env.extend_sigma(header.trace_name)
    return env


def _collect_effect_atoms(eff: Effect) -> set[str]:
    atoms: set[str] = set()
    _walk_effect(eff, atoms)
    return atoms


def _walk_effect(eff: Effect, out: set[str]) -> None:
    match eff:
        case EmptyEffect():
            pass
        case ReadEffect(addr=_, field=f):
            out.add(f"rd({f.contract},{f.field_name})")
        case WriteEffect(addr=_, field=f):
            out.add(f"wr({f.contract},{f.field_name})")
        case InvkEffect(addr=_, method=m):
            out.add(f"invk({m})")
        case SendEffect(addr=_):
            out.add("send()")
        case UnionEffect(left=l, right=r):
            _walk_effect(l, out)
            _walk_effect(r, out)
        case _:
            pass
