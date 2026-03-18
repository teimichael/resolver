from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable


def _repo_root() -> Path:
    # resolverspec/spec_check/run_all_specs.py -> repository root
    return Path(__file__).resolve().parents[2]


REPO_ROOT = _repo_root()
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


from resolverspec.runner import run_spec_check


@dataclass(frozen=True, slots=True)
class CaseResult:
    spec_path: str
    contract_path: str
    category: str
    status: str
    passed: bool
    total_findings: int
    warnings: int
    errors: int
    findings: list[dict]
    error: str = ""


def _iter_specs(spec_root: Path) -> Iterable[Path]:
    specs = list(spec_root.rglob("*_spec.json")) + list(spec_root.rglob("*_spec.py"))
    return sorted(p for p in specs if p.name != "run_all_specs.py")


def _contract_for_spec(spec_path: Path, spec_root: Path, dataset_root: Path) -> tuple[str, Path]:
    rel = spec_path.relative_to(spec_root)
    if len(rel.parts) < 2:
        raise ValueError(f"Spec path must be under a category folder: {spec_path}")

    category = rel.parts[0]
    stem = spec_path.stem
    if not stem.endswith("_spec"):
        raise ValueError(f"Spec file name must end with '_spec': {spec_path.name}")

    base = stem[: -len("_spec")]
    contract = dataset_root / category / f"{base}.sol"
    if not contract.exists():
        category_suffix = f"_{category}"
        if base.endswith(category_suffix):
            base_without_suffix = base[: -len(category_suffix)]
            candidate = dataset_root / category / f"{base_without_suffix}.sol"
            if candidate.exists():
                contract = candidate
    return category, contract


def _build_parser() -> argparse.ArgumentParser:
    repo = _repo_root()
    default_spec_root = repo / "resolverspec" / "spec_check"
    default_dataset_root = repo / "smartbugs" / "dataset"
    default_json_out = default_spec_root / "run_all_results.json"

    parser = argparse.ArgumentParser(
        description=(
            "Run all ResolverSpec checks under resolverspec/spec_check against "
            "the matching SmartBugs dataset contracts."
        )
    )
    parser.add_argument(
        "--spec-root",
        type=Path,
        default=default_spec_root,
        help="Root folder containing category subfolders with *_spec.json/*.py specs.",
    )
    parser.add_argument(
        "--dataset-root",
        type=Path,
        default=default_dataset_root,
        help="Root smartbugs dataset folder containing category subfolders.",
    )
    parser.add_argument(
        "--solc-version",
        default=None,
        help="Optional fixed solc version passed through to ResolverSpec runs.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=default_json_out,
        help="Write aggregate JSON results to this path.",
    )
    parser.add_argument(
        "--allow-findings",
        action="store_true",
        help="Return exit code 0 even when one or more checks fail with findings.",
    )
    return parser


def main() -> None:
    args = _build_parser().parse_args()

    spec_root = args.spec_root.resolve()
    dataset_root = args.dataset_root.resolve()
    json_out = args.json_out.resolve()

    specs = list(_iter_specs(spec_root))
    if not specs:
        print(f"No spec files found under: {spec_root}")
        raise SystemExit(1)

    case_results: list[CaseResult] = []

    print(f"Discovered {len(specs)} spec file(s).")
    for idx, spec in enumerate(specs, start=1):
        try:
            category, contract = _contract_for_spec(spec, spec_root, dataset_root)
        except Exception as exc:
            case = CaseResult(
                spec_path=str(spec),
                contract_path="",
                category="",
                status="error",
                passed=False,
                total_findings=0,
                warnings=0,
                errors=0,
                findings=[],
                error=str(exc),
            )
            case_results.append(case)
            print(f"[{idx}/{len(specs)}] ERROR {spec.name}: {exc}")
            continue

        if not contract.exists():
            msg = f"Missing contract for spec: {contract}"
            case = CaseResult(
                spec_path=str(spec),
                contract_path=str(contract),
                category=category,
                status="error",
                passed=False,
                total_findings=0,
                warnings=0,
                errors=0,
                findings=[],
                error=msg,
            )
            case_results.append(case)
            print(f"[{idx}/{len(specs)}] ERROR {spec.name}: {msg}")
            continue

        try:
            result = run_spec_check(
                contract,
                spec,
                solc_version=args.solc_version,
            )
            findings = [
                {
                    "severity": d.severity.value,
                    "contract": d.contract,
                    "method": d.method,
                    "message": d.message,
                    "detail": d.detail,
                }
                for d in result.findings
            ]
            case = CaseResult(
                spec_path=str(spec),
                contract_path=str(contract),
                category=category,
                status="ok",
                passed=result.passed,
                total_findings=len(result.findings),
                warnings=result.warning_count,
                errors=result.error_count,
                findings=findings,
            )
            state = "PASS" if result.passed else "FAIL"
            print(
                f"[{idx}/{len(specs)}] {state} {spec.name} -> "
                f"findings={len(result.findings)}"
            )
        except Exception as exc:
            case = CaseResult(
                spec_path=str(spec),
                contract_path=str(contract),
                category=category,
                status="error",
                passed=False,
                total_findings=0,
                warnings=0,
                errors=0,
                findings=[],
                error=str(exc),
            )
            print(f"[{idx}/{len(specs)}] ERROR {spec.name}: {exc}")

        case_results.append(case)

    total = len(case_results)
    errors = sum(1 for c in case_results if c.status == "error")
    failures = sum(1 for c in case_results if c.status == "ok" and not c.passed)
    passes = sum(1 for c in case_results if c.status == "ok" and c.passed)
    warning_count = sum(c.warnings for c in case_results)
    error_findings = sum(c.errors for c in case_results)

    payload = {
        "spec_root": str(spec_root),
        "dataset_root": str(dataset_root),
        "total_cases": total,
        "passes": passes,
        "failures": failures,
        "execution_errors": errors,
        "warnings": warning_count,
        "errors": error_findings,
        "cases": [asdict(c) for c in case_results],
    }

    json_out.parent.mkdir(parents=True, exist_ok=True)
    json_out.write_text(json.dumps(payload, indent=2) + "\n")

    print("\nSummary")
    print(f"- total cases: {total}")
    print(f"- pass: {passes}")
    print(f"- fail: {failures}")
    print(f"- execution errors: {errors}")
    print(f"- warning findings: {warning_count}")
    print(f"- error findings: {error_findings}")
    print(f"- wrote report: {json_out}")

    if errors > 0:
        raise SystemExit(1)
    if failures > 0 and not args.allow_findings:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
