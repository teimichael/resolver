"""
CEI (Checks–Effects–Interactions) reentrancy checker for Resol IR.

Classic reentrancy arises when a contract performs an external interaction
(call) *before* updating its own storage (effect).  The safe pattern is:

    1. Checks   — require / assert
    2. Effects  — storage writes
    3. Interactions — external calls

A CEI violation is any external call that precedes a storage write in the
same method (in program order).  In Resol IR, this manifests as:

    read g as g_0 at π_0;
    …
    let (x, π_k) = call a.f(…) with v from π_(k-1);  ← interaction
    …
    let π_(k+1) = write e to g from π_k;              ← effect AFTER interaction
                                                         → CEI VIOLATION

This module walks the Resol statement tree in program order, tracking
whether any external call has been encountered.  If a Write appears after
a Call, it reports a CEI violation (reentrancy risk).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from resolver.resol_ast import (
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
    Stmt,
    Method,
    Constructor,
    Contract,
    Program,
)
from resolver.diagnostics import Diagnostic, Severity


@dataclass(slots=True)
class CEIState:
    """Tracks CEI ordering state during a method walk."""

    # Call sites seen so far (method name + trace info for reporting)
    seen_calls: list[str] = field(default_factory=list)
    # Violations found
    violations: list[Diagnostic] = field(default_factory=list)
    # Context
    contract_name: str = ""
    method_name: str = ""


def check_cei_stmt(stmt: Stmt, state: CEIState) -> None:
    """Walk a statement tree in program order, checking CEI ordering."""
    match stmt:
        case Skip():
            pass

        case Let(name=_, typ=_, expr=_):
            pass  # Pure bindings are fine

        case Seq(first=s1, second=s2):
            check_cei_stmt(s1, state)
            check_cei_stmt(s2, state)

        case Assert(cond=_):
            pass  # Checks are always OK

        case Assume(cond=_):
            pass

        case Read(bindings=_, trace=_):
            pass  # Reads don't modify state

        case Write(out_trace=out_trace, assignments=assignments, in_trace=in_trace):
            # If we've seen a call, this is a CEI violation!
            if state.seen_calls:
                for _, field_name in assignments:
                    for call_desc in state.seen_calls:
                        state.violations.append(
                            Diagnostic(
                                severity=Severity.ERROR,
                                contract=state.contract_name,
                                method=state.method_name,
                                message=(
                                    f"CEI violation: storage write to `{field_name}` "
                                    f"occurs after external call"
                                ),
                                detail=(
                                    f"External call: {call_desc}\n"
                                    f"       Write: let {out_trace} = write … to "
                                    f"{field_name} from {in_trace}\n"
                                    f"       Fix: move the write before the external call "
                                    f"(Checks → Effects → Interactions)"
                                ),
                            )
                        )

        case Call(
            result_name=_,
            result_type=_,
            out_trace=out_trace,
            addr=addr,
            method=method,
            args=_,
            value=_,
            in_trace=in_trace,
        ):
            from resolver.printer import pp_expr
            addr_str = pp_expr(addr)
            state.seen_calls.append(
                f"call {addr_str}.{method}(…) from {in_trace} → {out_trace}"
            )

        case DelegateCall(
            result_name=_,
            result_type=_,
            out_trace=out_trace,
            addr=addr,
            method=method,
            args=_,
            in_trace=in_trace,
        ):
            from resolver.printer import pp_expr
            addr_str = pp_expr(addr)
            state.seen_calls.append(
                f"delegatecall {addr_str}.{method}(…) from {in_trace} → {out_trace}"
            )

        case Emit(out_trace=_, action=_, in_trace=_):
            pass  # Events don't cause reentrancy

        case If(cond=_, then_branch=then_b, else_branch=else_b, join=_):
            seen_before = list(state.seen_calls)
            
            check_cei_stmt(then_b, state)
            seen_after_then = list(state.seen_calls)
            
            state.seen_calls = list(seen_before)
            check_cei_stmt(else_b, state)
            seen_after_else = list(state.seen_calls)
            
            new_calls_in_else = seen_after_else[len(seen_before):]
            state.seen_calls = seen_after_then + new_calls_in_else

        case While(header=_, cond=_, body=body):
            check_cei_stmt(body, state)

        case _:
            pass


def check_cei_method(contract: Contract, method: Method) -> list[Diagnostic]:
    """Check a method body for CEI violations."""
    state = CEIState(
        contract_name=contract.name,
        method_name=method.name,
    )
    check_cei_stmt(method.body, state)
    return state.violations


def check_cei_constructor(contract: Contract, ctor: Constructor) -> list[Diagnostic]:
    """Check a constructor for CEI violations."""
    state = CEIState(
        contract_name=contract.name,
        method_name="constructor",
    )
    check_cei_stmt(ctor.body, state)
    return state.violations


def check_cei_contract(contract: Contract) -> list[Diagnostic]:
    """Check all methods in a contract for CEI violations."""
    diags: list[Diagnostic] = []
    if contract.constructor:
        diags.extend(check_cei_constructor(contract, contract.constructor))
    for m in contract.methods:
        diags.extend(check_cei_method(contract, m))
    return diags


def check_cei_program(program: Program) -> list[Diagnostic]:
    """Check an entire program for CEI violations (reentrancy risks)."""
    diags: list[Diagnostic] = []
    for c in program.contracts:
        diags.extend(check_cei_contract(c))
    return diags
