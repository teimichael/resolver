from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .runner import format_result, run_spec_check


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "ResolverSpec: run manual refinement specifications against Solidity "
            "contracts via Resolver."
        )
    )
    parser.add_argument(
        "contract",
        type=Path,
        help="Path to target Solidity file",
    )
    parser.add_argument(
        "spec",
        type=Path,
        help=(
            "Path to a spec file (.py or .json). "
            "Python specs expose inject_spec(program) -> Program."
        ),
    )
    parser.add_argument(
        "--inject-function",
        default=None,
        help="Specific injector function name (Python specs only)",
    )
    parser.add_argument(
        "--solc-version",
        default=None,
        help="Optional fixed solc version to pass through to Resolver",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON report",
    )
    parser.add_argument(
        "--allow-findings",
        action="store_true",
        help="Return exit code 0 even when warnings/errors are found",
    )
    return parser


def main() -> None:
    args = _build_parser().parse_args()
    try:
        result = run_spec_check(
            args.contract,
            args.spec,
            inject_function=args.inject_function,
            solc_version=args.solc_version,
        )
    except Exception as exc:
        print(f"ResolverSpec error: {exc}", file=sys.stderr)
        raise SystemExit(1)

    if args.json:
        payload = {
            "contract": str(result.contract_path),
            "spec_name": result.spec.name,
            "spec_path": str(result.spec.path),
            "description": result.spec.description,
            "intent": list(result.spec.intent),
            "total_findings": len(result.findings),
            "warnings": result.warning_count,
            "errors": result.error_count,
            "passed": result.passed,
            "findings": [
                {
                    "severity": d.severity.value,
                    "contract": d.contract,
                    "method": d.method,
                    "message": d.message,
                    "detail": d.detail,
                }
                for d in result.findings
            ],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(format_result(result))

    if result.findings and not args.allow_findings:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
