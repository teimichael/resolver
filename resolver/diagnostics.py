"""
Diagnostic reporting for ResolType verification.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Severity(Enum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


@dataclass(frozen=True)
class Diagnostic:
    """A single diagnostic emitted by the type checker or CEI checker."""

    severity: Severity
    contract: str
    method: str
    message: str
    detail: str = ""

    def __str__(self) -> str:
        tag = self.severity.value.upper()
        loc = f"{self.contract}.{self.method}" if self.method else self.contract
        s = f"[{tag}] {loc}: {self.message}"
        if self.detail:
            s += f"\n       {self.detail}"
        return s


def format_diagnostics(diags: list[Diagnostic]) -> str:
    """Format a list of diagnostics into human-readable output."""
    if not diags:
        return "✓ No issues found."
    lines: list[str] = []
    errors = [d for d in diags if d.severity == Severity.ERROR]
    warnings = [d for d in diags if d.severity == Severity.WARNING]
    infos = [d for d in diags if d.severity == Severity.INFO]
    for d in errors + warnings + infos:
        lines.append(str(d))
    summary_parts = []
    if errors:
        summary_parts.append(f"{len(errors)} error(s)")
    if warnings:
        summary_parts.append(f"{len(warnings)} warning(s)")
    if infos:
        summary_parts.append(f"{len(infos)} info(s)")
    lines.append(f"\n{'✗' if errors else '⚠'} {', '.join(summary_parts)}")
    return "\n".join(lines)
