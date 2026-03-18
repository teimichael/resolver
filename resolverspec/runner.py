from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from resolver.compiler import compile_to_program
from resolver.diagnostics import Diagnostic, Severity
from resolver.typechecker import check_program

from .api import LoadedSpec, load_spec


@dataclass(frozen=True, slots=True)
class RunResult:
    contract_path: Path
    spec: LoadedSpec
    diagnostics: tuple[Diagnostic, ...]
    findings: tuple[Diagnostic, ...]

    @property
    def warning_count(self) -> int:
        return sum(1 for d in self.findings if d.severity == Severity.WARNING)

    @property
    def error_count(self) -> int:
        return sum(1 for d in self.findings if d.severity == Severity.ERROR)

    @property
    def passed(self) -> bool:
        return not self.findings


def run_spec_check(
    contract_path: Path,
    spec_path: Path,
    *,
    inject_function: str | None = None,
    solc_version: str | None = None,
) -> RunResult:
    """Run a manual spec check against a Solidity contract via Resolver."""
    if not contract_path.exists():
        raise FileNotFoundError(f"Contract file does not exist: {contract_path}")

    loaded = load_spec(spec_path, inject_function=inject_function)
    program = compile_to_program(contract_path, solc_version=solc_version)
    spec_program = loaded.injector(program)

    diagnostics = tuple(check_program(spec_program))
    findings = tuple(
        d for d in diagnostics if d.severity in (Severity.ERROR, Severity.WARNING)
    )

    return RunResult(
        contract_path=contract_path,
        spec=loaded,
        diagnostics=diagnostics,
        findings=findings,
    )


def format_result(result: RunResult) -> str:
    """Human-readable report for a spec run."""
    lines: list[str] = []
    lines.append(f"Target Solidity: {result.contract_path}")
    lines.append(f"Spec: {result.spec.name}")
    lines.append(f"Spec source: {result.spec.path}")
    if result.spec.description:
        lines.append(f"Description: {result.spec.description}")

    if result.spec.intent:
        lines.append("Spec intent:")
        for item in result.spec.intent:
            lines.append(f"- {item}")

    if result.findings:
        lines.append("Findings:")
        for diag in result.findings:
            where = f"{diag.contract}.{diag.method}" if diag.method else diag.contract
            detail = f"\n    detail: {diag.detail}" if diag.detail else ""
            lines.append(f"- [{diag.severity.name}] {where}: {diag.message}{detail}")
    else:
        lines.append("Findings:")
        lines.append("- none")

    lines.append("Result summary")
    lines.append(f"- total findings: {len(result.findings)}")
    lines.append(f"- warnings: {result.warning_count}")
    lines.append(f"- errors: {result.error_count}")
    lines.append(f"- verification status: {'pass' if result.passed else 'fail'}")
    return "\n".join(lines)
