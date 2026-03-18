# ResolverSpec

ResolverSpec is a lightweight framework for manual-specification-driven
vulnerability checks built on top of Resolver (ResolType).

It provides:
- a reusable specification module format,
- a generic runner that compiles Solidity and injects specs,
- a CLI that emits human-readable or JSON verification reports.

## Specification module contract

Create either a Python or JSON spec file.

Python spec exports:

- `inject_spec(program: Program) -> Program` (required by default)
- `SPEC_NAME` (optional string)
- `SPEC_DESCRIPTION` (optional string)
- `SPEC_INTENT` (optional string or sequence of strings)

The `inject_spec` function should transform the compiled Resol program by
inserting assertions, assumptions, ghost observations, or strict effects.

JSON spec uses this shape:

```json
{
  "name": "...",
  "description": "...",
  "intent": ["..."],
  "targets": [
    {
      "contract": "Missing",
      "method": "IamMissing",
      "inject": {
        "pre_reads": [{"field": "owner", "as": "owner_before", "trace": "in"}],
        "post_reads": [{"field": "owner", "as": "owner_after", "trace": "out"}],
        "assumes": [{"op": "==", "left": {"var": "x"}, "right": {"int": 1}}],
        "asserts": [{"op": "==", "left": {"var": "owner_after"}, "right": {"var": "owner_before"}}],
        "declared_effects": [
          {
            "kind": "read",
            "addr": "this",
            "field": {"contract": "Missing", "name": "owner"}
          }
        ],
        "effect_mode": "replace"
      }
    }
  ]
}
```

JSON qualifier forms for `assumes` / `asserts` entries:

- Shorthand compare: `{ "op": "==", "left": {...}, "right": {...} }`
- Explicit compare: `{ "compare": { "op": "==", "left": {...}, "right": {...} } }`
- Conjunction: `{ "and": [<qualifier>, <qualifier>, ...] }`
- Disjunction: `{ "or": [<qualifier>, <qualifier>, ...] }`
- Negation: `{ "not": <qualifier> }`
- True literal: `{ "true": true }`

JSON term forms for compare `left` / `right`:

- `{"var": "x"}`
- `{"int": 42}`
- `{"bool": true}`
- `{"addr": "0x1234"}`
- `{"special": "this"}`
- `{"special": "msg.sender"}`
- `{"special": "msg.value"}`
- `{"binop": {"op": "+", "left": {"var": "x"}, "right": {"int": 1}}}`
- `{"unary": {"op": "-", "operand": {"var": "x"}}}`
- `{"index": {"base": {"var": "m"}, "index": {"var": "k"}}}`
- `{"update": {"base": {"var": "m"}, "index": {"var": "k"}, "value": {"int": 1}}}`
- `{"field": {"base": {"var": "s"}, "name": "owner"}}`
- `{"expr": <any expr form above>}`

Supported binary operators mirror Resol `BinOpKind`:

- `+`, `-`, `*`, `/`, `%`, `==`, `!=`, `<`, `>`, `<=`, `>=`, `&&`, `||`, `**`, `&`, `|`, `^`, `<<`, `>>`

Supported unary operators:

- `!`, `-`, `~`

JSON effect kinds:

- `read`, `write`, `send`, `invoke`

`effect_mode` values:

- `preserve` (default), `replace`, `union`

## CLI usage

Run with module mode:

```bash
python -m resolverspec <contract.sol> <spec.py>
```

or

```bash
python -m resolverspec <contract.sol> <spec.json>
```

Example:

```bash
python -m resolverspec \
  smartbugs/dataset/access_control/incorrect_constructor_name1.sol \
  resolverspec/examples/incorrect_constructor_name1_spec.py
```

JSON example:

```bash
python -m resolverspec \
  smartbugs/dataset/access_control/incorrect_constructor_name1.sol \
  resolverspec/examples/incorrect_constructor_name1_spec.json
```

Options:

- `--inject-function <name>`: use a specific function from a Python spec module.
- `--solc-version <version>`: pin a Solidity compiler version.
- `--json`: emit machine-readable JSON output.
- `--allow-findings`: return success exit code even if findings exist.

## Batch run all specs in resolverspec/spec_check

Run all specs under `resolverspec/spec_check/<category>/*_spec.json` (and
`*_spec.py`) against matching SmartBugs contracts:

```bash
python resolverspec/spec_check/run_all_specs.py
```

The runner maps each spec file to:

- `smartbugs/dataset/<category>/<basename>.sol`

where `<basename>` is the spec filename without `_spec`.

Useful options:

- `--allow-findings`: return exit code `0` even if checks report findings.
- `--solc-version <version>`: pin solc for all runs.
- `--json-out <path>`: write aggregate JSON report (default:
  `resolverspec/spec_check/run_all_results.json`).

## Understanding output

ResolverSpec prints:

- `Target Solidity`: analyzed contract file.
- `Spec`: spec name (`name` in JSON, `SPEC_NAME` in Python, or file stem fallback).
- `Spec source`: spec file path.
- `Description` / `Spec intent` (when provided by the spec).
- `Findings`: warnings/errors produced by Resolver type checking after spec injection.
- `Result summary`: aggregate counts and final verification status.

`Findings` contain only severities `WARNING` and `ERROR`.
If no findings are emitted, ResolverSpec prints `- none` under `Findings`.

### Verification status

`verification status` in the summary is derived from findings:

- `pass`: no warnings/errors were produced.
- `fail`: at least one warning or error was produced.

So in ResolverSpec, status is a practical "spec check outcome" signal:

- `pass` means the injected spec obligations were discharged without issues.
- `fail` means at least one obligation was not proved (or another warning/error occurred),
  so the target should be reviewed.

### Exit code behavior

- Exit code `0`: run succeeded and either
  - no findings existed, or
  - `--allow-findings` was used.
- Exit code `2`: findings existed and `--allow-findings` was not used.
- Exit code `1`: execution error (invalid spec format, load failure, compile failure, etc.).

### JSON output fields

With `--json`, ResolverSpec prints:

- `passed` (boolean): same meaning as `verification status` (`true` for `pass`, `false` for `fail`).
- `total_findings`, `warnings`, `errors`: summary counts.
- `findings[]`: each finding with `severity`, `contract`, `method`, `message`, `detail`.

## Programmatic usage

```python
from pathlib import Path
from resolverspec import run_spec_check

result = run_spec_check(
    Path("smartbugs/dataset/access_control/incorrect_constructor_name1.sol"),
    Path("resolverspec/examples/incorrect_constructor_name1_spec.py"),
)

print(result.passed, len(result.findings))
```
