
# Resolver: ResolType Refinement Type Verifier for Smart Contracts

**Resolver** implements the **ResolType** refinement type system for mechanically verifying Solidity smart contracts. It targets cross-contract modularity, delegated execution, and relational postconditions — properties that are difficult or impossible to express in ordinary static analysis tools.

It is built upon **Resol**, an SSA-based intermediate representation that makes global state transitions first-class. Every effectful operation (storage write, external call, `delegatecall`, event emission) advances a named *trace*, so that pre- and post-states can be named explicitly in specifications and verified automatically via Z3.

---

## Table of Contents

- [Resolver: ResolType Refinement Type Verifier for Smart Contracts](#resolver-resoltype-refinement-type-verifier-for-smart-contracts)
  - [Table of Contents](#table-of-contents)
  - [The Resol IR](#the-resol-ir)
    - [Lowering example](#lowering-example)
  - [Architecture](#architecture)
    - [Verification pipeline](#verification-pipeline)
    - [Modules (`resolver/`)](#modules-resolver)
    - [`resolverspec/` — specification-driven checks](#resolverspec--specification-driven-checks)
  - [Installation](#installation)
  - [Usage](#usage)
    - [Display the Resol IR](#display-the-resol-ir)
    - [Run the full verifier](#run-the-full-verifier)
  - [Vulnerability Detection Demo](#vulnerability-detection-demo)
  - [ResolverSpec: Specification-Driven Checks](#resolverspec-specification-driven-checks)
    - [Quick start](#quick-start)
    - [JSON spec format (excerpt)](#json-spec-format-excerpt)
  - [SmartBugs Integration](#smartbugs-integration)
  - [Testing](#testing)
  - [Project Layout](#project-layout)

---

## The Resol IR

Resol extends SSA with explicit *trace names* — symbolic identifiers for abstract global states at each program point. The key design invariants are:

- **Pure computation** does not advance the trace.
- **Every effectful command** (write, call, delegatecall, emit) consumes a trace `π_k` and produces a fresh successor `π_{k+1}`.
- **Relational postconditions** can reference any named trace, making it possible to state properties like "the balance after the call equals the balance before minus the withdrawn amount", indexed over named intermediate states.

### Lowering example

Consider the `Vault.withdraw` method, which queries a policy contract, delegates to a plugin, transfers tokens, and then asserts a relational balance invariant:

```solidity
contract Vault {
  IToken public token;
  IPolicy public policy;
  address public plugin;
  mapping(address => uint) public credit;

  function withdraw(address owner, uint amt) external {
    require(policy.canSpend(owner, amt));
    uint beforeBal = token.balanceOf(address(this));
    (bool ok, ) = plugin.delegatecall(
        abi.encodeWithSignature("debit(address,uint256)", owner, amt));
    require(ok);
    require(token.transferFrom(address(this), owner, amt));
    uint afterBal = token.balanceOf(address(this));
    assert(afterBal + amt == beforeBal);
  }
}
```

Resolver lowers this to Resol IR, introducing a fresh trace at each effectful step:

```
fun withdraw(owner_0:Addr, amt_0:UInt, π_0:Trace):Bool × Trace =
  read token as token_0 policy as policy_0 plugin as plugin_0 at π_0;
  ghost __ghost_canSpend_0:Bool = observe(policy_0, (IPolicy, canSpend), π_0);
  assert __ghost_canSpend_0 != false;
  let (__call_balanceOf_0:UInt, π_1) = call token_0.balanceOf(this) with 0 from π_0;
  let beforeBal_0:UInt = __call_balanceOf_0;
  let (__low_call_0:Bool, π_2) = delegatecall plugin_0.delegatecall(…) from π_1;
  let ok_0:Bool = __low_call_0;
  assert ok_0 != false;
  let (__call_transferFrom_0:UInt, π_3) = call token_0.transferFrom(this, owner_0, amt_0) with 0 from π_2;
  assert __call_transferFrom_0 != 0;
  let (__call_balanceOf_1:UInt, π_4) = call token_0.balanceOf(this) with 0 from π_3;
  let afterBal_0:UInt = __call_balanceOf_1;
  assert (afterBal_0 + amt_0) == beforeBal_0;
  (0, π_4)
```

The successive traces `π_0 … π_4` name the intermediate states: before any call, after the balance query, after delegation, after the transfer, and after the post-transfer query. The final relational assertion `afterBal_0 + amt_0 == beforeBal_0` is interpreted across two named states — something impossible to express without explicit trace names.

---

## Architecture

### Verification pipeline

```
Solidity source
      │
      ▼  (py-solc-x)
  solc JSON AST
      │
      ▼  solidity_ast.py
  SolNode tree
      │
      ▼  lowering.py
  Resol IR  ──────────────────┐
      │                       │
      ▼  typechecker.py       │  cei_checker.py
  SmtContext / VCs            │  CEI analysis
      │                       │
      ▼  smt.py               │
   Z3 solver                  │
      │                       │
      └───────────────────────┘
      ▼
  diagnostics.py  →  human-readable report
```

### Modules (`resolver/`)

| Module | Responsibility |
|---|---|
| `resol_ast.py` | AST node definitions for the Resol IR: types, expressions, qualifiers, effects, statements, methods, and contracts |
| `compiler.py` | CLI entry point; orchestrates solc invocation, lowering, type-checking, and reporting |
| `lowering.py` | Solidity AST → Resol IR: SSA renaming, trace threading, join-point insertion, `call` / `delegatecall` distinction |
| `typechecker.py` | ResolType rules (`T-Read`, `T-Write`, `T-Observe`, `T-Call`, `T-Delegate`, `T-If`, `T-While`); builds path conditions (Ξ) and effect summaries |
| `smt.py` | Z3 interface: translates Resol expressions and qualifiers to Z3 formulas, manages solver scopes (`push`/`pop`), discharges VCs |
| `cei_checker.py` | Checks-Effects-Interactions static analysis: flags any external call that precedes a storage write in program order |
| `diagnostics.py` | Structured diagnostic records (ERROR / WARNING / INFO) and formatted terminal output |
| `printer.py` | Human-readable pretty-printer for Resol IR nodes |
| `solidity_ast.py` | Parses solc's JSON AST into typed `SolNode` objects used by the lowering pass |

### `resolverspec/` — specification-driven checks

A companion framework for injecting user-defined assertions, assumptions, ghost observations, and effect annotations into a compiled Resol program before verification, enabling targeted property checks without modifying source contracts.

---

## Installation

**Requirements:** Python ≥ 3.13.

```bash
# Clone the repository
git clone <repo-url>
cd Resolver

# Install with pip (or uv)
pip install -e .
```

The `py-solc-x` dependency manages Solidity compiler versions automatically — the correct `solc` binary is downloaded on first use.

---

## Usage

### Display the Resol IR

```bash
# Emit the lowered Resol IR for a single contract
python -m resolver.compiler path/to/Contract.sol

# Pin a specific Solidity compiler version
python -m resolver.compiler --solc-version 0.8.24 path/to/Contract.sol

# Write the IR to a file instead of stdout
python -m resolver.compiler path/to/Contract.sol -o output.resol

# Dump the raw solc JSON AST and exit
python -m resolver.compiler --dump-ast path/to/Contract.sol
```

The installed entry point `resolver` is equivalent:

```bash
resolver path/to/Contract.sol
```

### Run the full verifier

The `--check` flag runs all three verification passes (ResolType type-checker, Z3 VC discharge, and CEI analysis) and exits with code `1` if any errors are found:

```bash
python -m resolver.compiler --check path/to/Contract.sol

# Check multiple files or an entire folder
python -m resolver.compiler --check smartbugs/dataset/reentrancy/*.sol
```

---

## Vulnerability Detection Demo

The following contract has a classic reentrancy bug: the external call occurs before the balance update (CEI violation), and both `require` preconditions are unprovable without additional context.

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Vulnerable {
    mapping(address => uint256) public balances;

    function deposit() public payable {
        balances[msg.sender] = balances[msg.sender] + msg.value;
    }

    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount, "Insufficient balance");

        // BUG: external call BEFORE state update — reentrancy vulnerability
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "Transfer failed");

        balances[msg.sender] = balances[msg.sender] - amount;
    }
}
```

Running the verifier:

```
$ python -m resolver.compiler --check tests/fixtures/Vulnerable.sol

════════════════════════════════════════════════════════════
  ResolType Verification
════════════════════════════════════════════════════════════
[ERROR] Vulnerable.withdraw: CEI violation: storage write to `balances` occurs after external call
       External call: call msg.sender.call(…) from π_0 → π_1
       Write: let π_2 = write … to balances from π_1
       Fix: move the write before the external call (Checks → Effects → Interactions)
[WARNING] Vulnerable: Assertion may not hold: balances_0[msg.sender] >= amount_0
       Z3 found counterexample: [balances_0 = K(Int, 0), amount_0 = 1, msg.sender = 2]
[WARNING] Vulnerable: Assertion may not hold: success_0 != false
       Z3 found counterexample: [success_0 = False, __low_call_0 = False,
 balances_0 = K(Int, 0), amount_0 = 0, msg.sender = 2]
[WARNING] Vulnerable.deposit: Potential arithmetic overflow/underflow in storage write `balances` (operators: +)
       No matching arithmetic safety guard was recognized for this write. Legacy Solidity
       arithmetic is unchecked by default. Add guards (require/assert), SafeMath-style
       checks, or a refinement spec.
[INFO] Vulnerable.withdraw: Z3 checked 2 VC(s): 0 valid, 2 invalid

✗ 1 error(s), 3 warning(s), 1 info(s)
```

---

## ResolverSpec: Specification-Driven Checks

**ResolverSpec** (`resolverspec/`) is a lightweight framework for injecting pre/post-conditions and effect declarations directly into the Resol IR before verification. Specs can be written as Python modules or JSON files.

### Quick start

```bash
# Run a single spec against its contract
python -m resolverspec \
  smartbugs/dataset/access_control/incorrect_constructor_name1.sol \
  resolverspec/examples/incorrect_constructor_name1_spec.json

# Emit machine-readable JSON output
python -m resolverspec \
  smartbugs/dataset/access_control/incorrect_constructor_name1.sol \
  resolverspec/examples/incorrect_constructor_name1_spec.json --json

# Run all specs in resolverspec/spec_check/ and write an aggregate report
python resolverspec/spec_check/run_all_specs.py \
  --json-out resolverspec/spec_check/run_all_results.json
```

### JSON spec format (excerpt)

```json
{
  "name": "access-control-owner-unchanged",
  "intent": ["Owner field must not change across this call"],
  "targets": [{
    "contract": "MyContract",
    "method":   "setOwner",
    "inject": {
      "pre_reads":  [{"field": "owner", "as": "owner_before", "trace": "in"}],
      "post_reads": [{"field": "owner", "as": "owner_after",  "trace": "out"}],
      "asserts":    [{"op": "==", "left": {"var": "owner_after"},
                                  "right": {"var": "owner_before"}}]
    }
  }]
}
```

See [resolverspec/README.md](resolverspec/README.md) for the complete qualifier and term grammar, Python spec API, and CLI reference.

---

## SmartBugs Integration

Resolver can run as a tool inside the [SmartBugs](https://github.com/smartbugs/smartbugs) benchmarking framework to compare against other Solidity analysis tools.

Build the SmartBugs-compatible Docker image:

```bash
docker build \
  -t smartbugs/resolver:latest \
  -f smartbugs/tools/resolver/Dockerfile .
```

```bash
docker build --platform linux/amd64 \
  -t smartbugs/resolver:latest \
  -f smartbugs/tools/resolver/Dockerfile .
```

The SmartBugs dataset is checked in under `smartbugs/dataset/` and results are written to `smartbugs/analyzer/`.

---

## Testing

The test suite covers unit behaviour, end-to-end compilation, typechecking, Z3 VC generation, and cross-contract vulnerability detection.

```bash
python -m unittest discover -s tests -v
```

---

## Project Layout

```
resolver/           Core verifier library
  resol_ast.py        Resol IR node definitions
  compiler.py         CLI driver and pipeline orchestration
  lowering.py         Solidity AST → Resol IR lowering
  typechecker.py      ResolType typing rules
  smt.py              Z3 interface and VC discharge
  cei_checker.py      Checks-Effects-Interactions analysis
  diagnostics.py      Diagnostic records and reporter
  printer.py          Resol IR pretty-printer
  solidity_ast.py     solc JSON AST parser

resolverspec/       Specification-driven verification framework
  api.py              Public injection API
  runner.py           Spec runner and report builder
  cli.py              resolverspec CLI
  json_spec.py        JSON spec parser
  spec_check/         Pre-built specs for SmartBugs categories

tests/              Test suite
  fixtures/           Sample Solidity contracts

smartbugs/          SmartBugs integration
  dataset/            Labelled vulnerability dataset
  analyzer/           Tool output and analysis tools

docs/
  resoltype.tex       ResolType formal specification (LaTeX)
```
