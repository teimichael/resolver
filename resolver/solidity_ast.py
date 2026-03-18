"""
Solidity AST wrappers — typed accessors over the JSON AST produced by
``solc --ast-compact-json``.

We only model the node types needed by the Solidity → Resol lowering.
"""

from __future__ import annotations

from typing import Any


# ── Generic AST node ─────────────────────────────────────────────────────────


class SolNode:
    """Thin wrapper around a raw JSON AST dict."""
    __slots__ = ('_raw',)

    def __init__(self, raw: dict[str, Any]) -> None:
        self._raw = raw

    # -- identity ----------------------------------------------------------

    @property
    def id(self) -> int:
        return self._raw["id"]

    @property
    def node_type(self) -> str:
        return self._raw["nodeType"]

    @property
    def src(self) -> str:
        return self._raw.get("src", "")

    # -- children ----------------------------------------------------------

    def children(self, key: str = "nodes") -> list["SolNode"]:
        return [SolNode(c) for c in self._raw.get(key, [])]

    def child(self, key: str) -> "SolNode | None":
        v = self._raw.get(key)
        return SolNode(v) if isinstance(v, dict) else None

    # -- raw access --------------------------------------------------------

    def __getitem__(self, key: str) -> Any:
        return self._raw[key]

    def get(self, key: str, default: Any = None) -> Any:
        return self._raw.get(key, default)

    def __repr__(self) -> str:
        return f"SolNode({self.node_type}, id={self.id})"


# ── Source-unit level helpers ────────────────────────────────────────────────


def parse_solc_output(solc_output: dict[str, Any]) -> list[SolNode]:
    """
    Given the standard JSON output from solc, return the list of top-level
    ``SourceUnit`` AST roots (one per .sol file compiled).
    """
    roots: list[SolNode] = []
    for path, info in solc_output.get("sources", {}).items():
        ast = info.get("ast")
        if ast:
            roots.append(SolNode(ast))
    return roots


def contracts_from_source_unit(su: SolNode) -> list[SolNode]:
    """Return all ContractDefinition nodes from a SourceUnit."""
    return [n for n in su.children() if n.node_type == "ContractDefinition"]


# ── Typed accessors (convenience) ────────────────────────────────────────────


def function_params(fn: SolNode) -> list[SolNode]:
    params = fn.child("parameters")
    if params is None:
        return []
    return params.children("parameters")


def function_returns(fn: SolNode) -> list[SolNode]:
    params = fn.child("returnParameters")
    if params is None:
        return []
    return params.children("parameters")


def function_body(fn: SolNode) -> SolNode | None:
    return fn.child("body")


def type_name_str(tn: SolNode) -> str:
    """Flatten a TypeName node into a simple string key."""
    match tn.node_type:
        case "ElementaryTypeName":
            return tn["name"]
        case "Mapping":
            kt = type_name_str(tn.child("keyType"))
            vt = type_name_str(tn.child("valueType"))
            return f"mapping({kt} => {vt})"
        case "UserDefinedTypeName":
            # Full path or just the name depending on solc version
            path = tn.get("pathNode")
            if path:
                return path["name"]
            return tn.get("name", tn.get("namePath", "?"))
        case "ArrayTypeName":
            base = type_name_str(tn.child("baseType"))
            return f"{base}[]"
        case _:
            return tn.get("name", "?")


def variable_type_str(vd: SolNode) -> str:
    """Get the type string from a VariableDeclaration."""
    tn = vd.child("typeName")
    if tn:
        return type_name_str(tn)
    return vd.get("typeDescriptions", {}).get("typeString", "?")
