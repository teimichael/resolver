"""
Compiler driver — orchestrates Solidity → Resol compilation and verification.

Usage:
    python -m resolver.compiler input.sol [-o output.resol] [--solc-version 0.8.28]
    python -m resolver.compiler --check input.sol
"""

from __future__ import annotations

import argparse
import glob
import json
import re
import sys
from pathlib import Path

from solcx import (
    compile_standard,
    install_solc,
    get_installed_solc_versions,
    set_solc_version,
)

from resolver.solidity_ast import parse_solc_output
from resolver.lowering import lower_program
from resolver.printer import pp_program
from resolver.resol_ast import Program


_DEFAULT_SOLC_BY_MINOR: dict[tuple[int, int], str] = {
    (0, 4): "0.4.26",
    (0, 5): "0.5.17",
    (0, 6): "0.6.12",
    (0, 7): "0.7.6",
    (0, 8): "0.8.28",
}


def _pragma_version_info(source_text: str) -> tuple[str, tuple[int, int, int], bool] | None:
    """Extract pragma text, parsed version tuple, and whether it is an exact pin."""
    pragma_match = re.search(r"pragma\s+solidity\s+([^;]+);", source_text)
    if not pragma_match:
        return None

    pragma_spec = pragma_match.group(1).strip()
    version_match = re.search(r"(\d+)\.(\d+)\.(\d+)", pragma_spec)
    if not version_match:
        return None

    version = (
        int(version_match.group(1)),
        int(version_match.group(2)),
        int(version_match.group(3)),
    )
    is_exact = re.fullmatch(r"=?\s*\d+\.\d+\.\d+", pragma_spec) is not None
    return pragma_spec, version, is_exact


def _select_solc_version(source_text: str, requested: str | None) -> str:
    """Choose a solc version, preferring an explicit request over pragma inference."""
    if requested:
        return requested

    pragma_info = _pragma_version_info(source_text)
    if pragma_info is None:
        return "0.8.28"

    _, version, is_exact = pragma_info
    major, minor, patch = version

    # py-solc-x does not support solc versions below 0.4.11.
    if is_exact and version >= (0, 4, 11):
        return f"{major}.{minor}.{patch}"

    return _DEFAULT_SOLC_BY_MINOR.get((major, minor), f"{major}.{minor}.{patch}")


def _normalize_source_for_solc(source_text: str, solc_version: str) -> str:
    """Rewrite unsupported legacy source constructs so solc can still emit an AST."""
    pragma_info = _pragma_version_info(source_text)
    if pragma_info is None:
        return source_text

    _, version, is_exact = pragma_info
    normalized = source_text

    if is_exact and f"{version[0]}.{version[1]}.{version[2]}" != solc_version:
        normalized = re.sub(
            r"(pragma\s+solidity\s+)[^;]+;",
            rf"\g<1>{solc_version};",
            normalized,
            count=1,
        )

    # Legacy inline assembly used by some 0.4.9-era samples does not compile under
    # the supported fallback solc versions. We do not lower InlineAssembly today, so
    # stripping the body is sufficient to recover the rest of the AST for analysis.
    if is_exact and version < (0, 4, 11):
        normalized = re.sub(r"assembly\s*\{.*?\}", "assembly { }", normalized, flags=re.S)

    return normalized


def _get_solc(solc_version: str) -> None:
    """Ensure the requested solc version is installed."""
    installed = [str(v) for v in get_installed_solc_versions()]
    if solc_version not in installed:
        print(f"Installing solc {solc_version} …", file=sys.stderr)
        install_solc(solc_version)
    set_solc_version(solc_version)


def _invoke_solc(source_path: Path, solc_version: str | None = None):
    """Invoke solc and return the JSON output."""
    source_text = source_path.read_text()
    selected_solc_version = _select_solc_version(source_text, solc_version)
    source_text = _normalize_source_for_solc(source_text, selected_solc_version)
    _get_solc(selected_solc_version)
    solc_input = {
        "language": "Solidity",
        "sources": {source_path.name: {"content": source_text}},
        "settings": {"outputSelection": {"*": {"": ["ast"]}}},
    }
    solc_output = compile_standard(solc_input, allow_paths=str(source_path.parent))

    for err in solc_output.get("errors", []):
        if err.get("severity") == "error":
            print(
                f"solc error: {err.get('formattedMessage', err.get('message', ''))}",
                file=sys.stderr,
            )
            sys.exit(1)

    return solc_output


def compile_to_program(
    source_path: Path,
    solc_version: str | None = None,
) -> Program:
    """Compile a Solidity file to a Resol Program AST."""
    solc_output = _invoke_solc(source_path, solc_version)
    source_units = parse_solc_output(solc_output)
    if not source_units:
        print("No source units found in solc output.", file=sys.stderr)
        sys.exit(1)
    return lower_program(source_units)


def compile_solidity(
    source_path: Path,
    solc_version: str | None = None,
) -> str:
    """Compile a Solidity file to Resol IR text."""
    program = compile_to_program(source_path, solc_version)
    return pp_program(program)


def check_solidity(
    source_path: Path,
    solc_version: str | None = None,
) -> tuple[str, str, list]:
    """Compile and type-check a Solidity file. Returns diagnostic text."""
    from resolver.typechecker import check_program
    from resolver.cei_checker import check_cei_program
    from resolver.arithmetic_checker import check_arithmetic_program
    from resolver.diagnostics import format_diagnostics

    program = compile_to_program(source_path, solc_version)
    resol_text = pp_program(program)

    # Run type checker
    type_diags = check_program(program)

    # Run CEI reentrancy checker
    cei_diags = check_cei_program(program)

    # Run arithmetic risk checker
    arithmetic_diags = check_arithmetic_program(program)

    all_diags = type_diags + cei_diags + arithmetic_diags
    return resol_text, format_diagnostics(all_diags), all_diags


def _expand_input_paths(raw_inputs: list[str]) -> list[Path]:
    """Expand CLI inputs into Solidity source files.

    Supports explicit files, shell globs, quoted globs, and directories.
    Directories are expanded to immediate `*.sol` files.
    """
    paths: list[Path] = []

    for raw in raw_inputs:
        has_magic = glob.has_magic(raw)
        expanded = [Path(p) for p in sorted(glob.glob(raw))] if has_magic else [Path(raw)]

        if has_magic and not expanded:
            continue

        for candidate in expanded:
            if candidate.is_dir():
                paths.extend(sorted(candidate.glob("*.sol")))
            else:
                if candidate.suffix == ".sol":
                    paths.append(candidate)

    # De-duplicate while preserving first-seen order.
    seen: set[Path] = set()
    unique_paths: list[Path] = []
    for p in paths:
        if p in seen:
            continue
        seen.add(p)
        unique_paths.append(p)

    return unique_paths


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Solidity → Resol compiler (SSA-based IR with explicit traces)",
    )
    parser.add_argument(
        "input",
        nargs="+",
        type=str,
        help="Path(s), glob(s), or folder(s) containing .sol source files",
    )
    parser.add_argument(
        "-o", "--output", type=Path, default=None, help="Output file (default: stdout)"
    )
    parser.add_argument(
        "--solc-version",
        default=None,
        help="Solidity compiler version (default: inferred from pragma, fallback 0.8.28)",
    )
    parser.add_argument(
        "--dump-ast", action="store_true", help="Dump the solc JSON AST and exit"
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Run ResolType type checker and CEI analysis",
    )

    args = parser.parse_args()

    inputs = _expand_input_paths(args.input)
    if not inputs:
        print("Error: no Solidity source files were found.", file=sys.stderr)
        sys.exit(1)

    missing = [Path(p) for p in inputs if not Path(p).exists()]
    if missing:
        print(f"Error: {missing[0]} does not exist.", file=sys.stderr)
        sys.exit(1)

    if not args.check and len(inputs) != 1:
        print(
            "Error: exactly one input source is required unless --check is used.",
            file=sys.stderr,
        )
        sys.exit(1)

    if args.dump_ast and len(inputs) != 1:
        print("Error: --dump-ast accepts exactly one input source.", file=sys.stderr)
        sys.exit(1)

    input_path = inputs[0]

    if args.dump_ast:
        source_text = input_path.read_text()
        _get_solc(_select_solc_version(source_text, args.solc_version))
        solc_input = {
            "language": "Solidity",
            "sources": {input_path.name: {"content": source_text}},
            "settings": {"outputSelection": {"*": {"": ["ast"]}}},
        }
        result = compile_standard(solc_input, allow_paths=str(input_path.parent))
        print(json.dumps(result, indent=2))
        return

    if args.check:
        from resolver.diagnostics import Severity

        has_errors = False
        for i, path in enumerate(inputs):
            if i > 0:
                print("\n" + "=" * 80)
            print(f"Checking {path}")
            resol_text, diag_text, diags = check_solidity(path, solc_version=args.solc_version)
            print(resol_text)
            print("\n" + "═" * 60)
            print("  ResolType Verification")
            print("═" * 60)
            print(diag_text)
            has_errors = has_errors or any(d.severity == Severity.ERROR for d in diags)

        sys.exit(1 if has_errors else 0)

    resol_text = compile_solidity(input_path, solc_version=args.solc_version)

    if args.output:
        args.output.write_text(resol_text)
        print(f"Wrote {args.output}", file=sys.stderr)
    else:
        print(resol_text)


if __name__ == "__main__":
    main()
