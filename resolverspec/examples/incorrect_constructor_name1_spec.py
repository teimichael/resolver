"""Example ResolverSpec module for incorrect_constructor_name1.sol."""

from __future__ import annotations

from dataclasses import replace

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

SPEC_NAME = "Owner Preservation for Missing.IamMissing"
SPEC_DESCRIPTION = "Owner must remain unchanged by IamMissing after deployment."
SPEC_INTENT = (
    "post: State_{Missing,owner}(pi_out, self) == State_{Missing,owner}(pi_in, self)",
    "declared effect: rd(self, (Missing,owner))",
    "disallowed by policy: wr(self, (Missing,owner))",
)


def inject_spec(program: Program) -> Program:
    """Inject an owner-preservation assertion into Missing.IamMissing."""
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
