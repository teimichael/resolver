#!/usr/bin/env python3
"""
Spec-driven Resolver check for the SmartBugs access-control sample:
incorrect_constructor_name1.sol

Goal:
- Use ResolType-style refinement assertions to expose that `IamMissing` can
  overwrite `owner` after deployment, which violates owner-preservation.

Usage:
    /path/to/python smartbugs/results/spec_check/check_incorrect_constructor_name1.py \
        [path/to/incorrect_constructor_name1.sol]

Default target:
    smartbugs/dataset/access_control/incorrect_constructor_name1.sol
"""

from __future__ import annotations

import sys
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from resolver.compiler import compile_to_program
from resolver.diagnostics import Severity
from resolver.resol_ast import (
    Assert,
    Compare,
    CmpOp,
    Program,
    QualifiedField,
    Read,
    ReadEffect,
    This,
    Var,
    seq_stmts,
)
from resolver.typechecker import check_program


def _diag_line(diag) -> str:
    tag = {
        Severity.ERROR: "ERROR",
        Severity.WARNING: "WARNING",
        Severity.INFO: "INFO",
    }.get(diag.severity, "?")
    where = f"{diag.contract}.{diag.method}" if diag.method else diag.contract
    detail = f"\n    detail: {diag.detail}" if diag.detail else ""
    return f"- [{tag}] {where}: {diag.message}{detail}"


def _inject_owner_preservation_spec(program: Program) -> Program:
    """
    Encode developer intent for Missing.IamMissing:

        State_{Missing,owner}(pi_out, self) == State_{Missing,owner}(pi_in, self)

    We materialize that intent as:
    - read owner at pi_in  -> owner_before_spec
    - execute original body
    - read owner at pi_out -> owner_after_spec
    - assert owner_after_spec == owner_before_spec

    We also intentionally declare a strict effect (read-only owner) so
    effect-containment warns if the method writes owner.
    """

    target_contract = "Missing"
    target_method = "IamMissing"

    changed = False
    new_contracts = []

    for contract in program.contracts:
        if contract.name != target_contract:
            new_contracts.append(contract)
            continue

        new_methods = []
        for method in contract.methods:
            if method.name != target_method:
                new_methods.append(method)
                continue

            owner_before = "owner_before_spec"
            owner_after = "owner_after_spec"

            spec_body = seq_stmts(
                [
                    Read(bindings=(("owner", owner_before),), trace=method.in_trace),
                    method.body,
                    Read(bindings=(("owner", owner_after),), trace=method.out_trace),
                    Assert(
                        qualifier=Compare(
                            CmpOp.Eq,
                            Var(owner_after),
                            Var(owner_before),
                        )
                    ),
                ]
            )

            strict_effect = ReadEffect(
                This(),
                QualifiedField(target_contract, "owner"),
            )

            new_methods.append(
                replace(
                    method,
                    body=spec_body,
                    effect=strict_effect,
                )
            )
            changed = True

        new_contracts.append(replace(contract, methods=tuple(new_methods)))

    if not changed:
        raise RuntimeError(
            "Could not find Missing.IamMissing in compiled program. "
            "Verify the input contract is incorrect_constructor_name1.sol."
        )

    return replace(program, contracts=tuple(new_contracts))


def main() -> None:
    target = (
        Path(sys.argv[1])
        if len(sys.argv) > 1
        else ROOT
        / "smartbugs"
        / "dataset"
        / "access_control"
        / "incorrect_constructor_name1.sol"
    )

    if not target.exists():
        print(f"Input file does not exist: {target}", file=sys.stderr)
        raise SystemExit(1)

    print(f"Target Solidity: {target}")

    compiled = compile_to_program(target)

    print("Spec intent:")
    print("- post: State_{Missing,owner}(pi_out, self) == State_{Missing,owner}(pi_in, self)")
    print("- declared effect: rd(self, (Missing,owner))")
    print("- disallowed by policy: wr(self, (Missing,owner))")

    spec_program = _inject_owner_preservation_spec(compiled)
    spec_diags = check_program(spec_program)
    spec_findings = [d for d in spec_diags if d.severity in (Severity.ERROR, Severity.WARNING)]

    if spec_findings:
        for diag in spec_findings:
            print(_diag_line(diag))
    else:
        print("- No warnings/errors from spec check (unexpected for vulnerable sample).")

    assertion_broken = any("Assertion may not hold" in d.message for d in spec_findings)
    frame_broken = any(
        "Synthesized effect wr(Missing,owner) not declared" in d.message
        for d in spec_findings
    )

    print("\nResult summary")
    print(f"- total findings from spec check: {len(spec_findings)}")
    print(f"- owner-preservation unprovable: {'yes' if assertion_broken else 'no'}")
    print(f"- effect-containment violation: {'yes' if frame_broken else 'no'}")

    if assertion_broken or frame_broken:
        print("\nVulnerability confirmed")
        print("- IamMissing can rewrite owner post-deployment.")
        print("- This matches the exploit hint for incorrect constructor naming in Solidity 0.4.x.")


if __name__ == "__main__":
    main()
