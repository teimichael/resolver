from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, TypeVar

from resolver.resol_ast import (
    Assert,
    Assume,
    AtomExpr,
    AddrLit,
    BinOp,
    BinOpKind,
    BoolLit,
    Compare,
    CmpOp,
    Effect,
    EmptyEffect,
    Expr,
    FieldAccess,
    Index,
    IntLit,
    InvkEffect,
    LogicalTerm,
    MsgSender,
    MsgValue,
    Program,
    QAnd,
    QNot,
    QOr,
    QTrue,
    Qualifier,
    QualifiedField,
    Read,
    ReadEffect,
    SendEffect,
    This,
    UnionEffect,
    UnaryOp,
    Update,
    Var,
    WriteEffect,
    seq_stmts,
)


LoadedSpecT = TypeVar("LoadedSpecT")


class JsonSpecError(RuntimeError):
    """Raised when a JSON spec is malformed."""


_CMP_MAP: dict[str, CmpOp] = {
    "==": CmpOp.Eq,
    "!=": CmpOp.Neq,
    "<": CmpOp.Lt,
    ">": CmpOp.Gt,
    "<=": CmpOp.Le,
    ">=": CmpOp.Ge,
}


_BINOP_MAP: dict[str, BinOpKind] = {
    kind.value: kind for kind in BinOpKind
}


def _expect(obj: Any, typ: type, where: str) -> Any:
    if not isinstance(obj, typ):
        raise JsonSpecError(f"Expected {typ.__name__} at {where}.")
    return obj


def _as_str(value: Any, where: str) -> str:
    return _expect(value, str, where)


def _parse_trace_ref(raw: Any, method, where: str) -> str:
    value = _as_str(raw, where)
    if value == "in":
        return method.in_trace
    if value == "out":
        return method.out_trace
    return value


def _parse_term(data: Any, where: str) -> LogicalTerm:
    payload = _expect(data, dict, where)

    if "expr" in payload:
        return _parse_expr(payload["expr"], f"{where}.expr")
    if "var" in payload:
        return Var(_as_str(payload["var"], f"{where}.var"))
    if "int" in payload:
        raw = payload["int"]
        if not isinstance(raw, int):
            raise JsonSpecError(f"Expected int at {where}.int.")
        return AtomExpr(IntLit(raw))
    if "bool" in payload:
        raw = payload["bool"]
        if not isinstance(raw, bool):
            raise JsonSpecError(f"Expected bool at {where}.bool.")
        return AtomExpr(BoolLit(raw))
    if "special" in payload:
        value = _as_str(payload["special"], f"{where}.special")
        if value == "this":
            return This()
        if value == "msg.sender":
            return MsgSender()
        if value == "msg.value":
            return MsgValue()
        raise JsonSpecError(
            f"Unsupported special term '{value}' at {where}.special. "
            "Use one of: this, msg.sender, msg.value."
        )
    if "addr" in payload:
        raw = payload["addr"]
        value = _as_str(raw, f"{where}.addr")
        return AtomExpr(AddrLit(value))
    if "binop" in payload:
        return _parse_expr({"binop": payload["binop"]}, where)
    if "unary" in payload:
        return _parse_expr({"unary": payload["unary"]}, where)
    if "index" in payload:
        return _parse_expr({"index": payload["index"]}, where)
    if "update" in payload:
        return _parse_expr({"update": payload["update"]}, where)
    if "field" in payload and isinstance(payload["field"], dict) and "base" in payload["field"]:
        return _parse_expr({"field": payload["field"]}, where)

    raise JsonSpecError(
        f"Unsupported logical term at {where}. "
        "Use one of keys: var, int, bool, addr, special, expr, binop, unary, index, update, field."
    )


def _parse_expr(data: Any, where: str) -> Expr:
    payload = _expect(data, dict, where)

    if "var" in payload:
        return Var(_as_str(payload["var"], f"{where}.var"))
    if "int" in payload:
        raw = payload["int"]
        if not isinstance(raw, int):
            raise JsonSpecError(f"Expected int at {where}.int.")
        return AtomExpr(IntLit(raw))
    if "bool" in payload:
        raw = payload["bool"]
        if not isinstance(raw, bool):
            raise JsonSpecError(f"Expected bool at {where}.bool.")
        return AtomExpr(BoolLit(raw))
    if "addr" in payload:
        value = _as_str(payload["addr"], f"{where}.addr")
        return AtomExpr(AddrLit(value))
    if "special" in payload:
        value = _as_str(payload["special"], f"{where}.special")
        if value == "this":
            return This()
        if value == "msg.sender":
            return MsgSender()
        if value == "msg.value":
            return MsgValue()
        raise JsonSpecError(
            f"Unsupported special expr '{value}' at {where}.special. "
            "Use one of: this, msg.sender, msg.value."
        )

    if "binop" in payload:
        node = _expect(payload["binop"], dict, f"{where}.binop")
        op_text = _as_str(node.get("op"), f"{where}.binop.op")
        op = _BINOP_MAP.get(op_text)
        if op is None:
            options = ", ".join(sorted(_BINOP_MAP))
            raise JsonSpecError(
                f"Unsupported binary operator '{op_text}' at {where}.binop.op. "
                f"Allowed: {options}."
            )
        left = _parse_expr(node.get("left"), f"{where}.binop.left")
        right = _parse_expr(node.get("right"), f"{where}.binop.right")
        return BinOp(op, left, right)

    if "unary" in payload:
        node = _expect(payload["unary"], dict, f"{where}.unary")
        op = _as_str(node.get("op"), f"{where}.unary.op")
        if op not in ("!", "-", "~"):
            raise JsonSpecError(
                f"Unsupported unary operator '{op}' at {where}.unary.op. Allowed: !, -, ~."
            )
        operand = _parse_expr(node.get("operand"), f"{where}.unary.operand")
        return UnaryOp(op, operand)

    if "index" in payload:
        node = _expect(payload["index"], dict, f"{where}.index")
        base = _parse_expr(node.get("base"), f"{where}.index.base")
        index = _parse_expr(node.get("index"), f"{where}.index.index")
        return Index(base, index)

    if "update" in payload:
        node = _expect(payload["update"], dict, f"{where}.update")
        base = _parse_expr(node.get("base"), f"{where}.update.base")
        index = _parse_expr(node.get("index"), f"{where}.update.index")
        value = _parse_expr(node.get("value"), f"{where}.update.value")
        return Update(base, index, value)

    if "field" in payload:
        node = _expect(payload["field"], dict, f"{where}.field")
        base = _parse_expr(node.get("base"), f"{where}.field.base")
        field_name = _as_str(node.get("name"), f"{where}.field.name")
        return FieldAccess(base, field_name)

    raise JsonSpecError(
        f"Unsupported expr at {where}. "
        "Use one of keys: var, int, bool, addr, special, binop, unary, index, update, field."
    )


def _parse_compare(data: Any, where: str) -> Compare:
    payload = _expect(data, dict, where)
    op_text = _as_str(payload.get("op"), f"{where}.op")
    op = _CMP_MAP.get(op_text)
    if op is None:
        options = ", ".join(sorted(_CMP_MAP))
        raise JsonSpecError(
            f"Unsupported compare operator '{op_text}' at {where}.op. "
            f"Allowed: {options}."
        )

    left = _parse_term(payload.get("left"), f"{where}.left")
    right = _parse_term(payload.get("right"), f"{where}.right")
    return Compare(op, left, right)


def _parse_qualifier(data: Any, where: str) -> Qualifier:
    payload = _expect(data, dict, where)

    if payload.get("true") is True:
        return QTrue()

    if "and" in payload:
        parts = _expect(payload["and"], list, f"{where}.and")
        if len(parts) < 2:
            raise JsonSpecError(f"{where}.and must contain at least two qualifiers.")
        acc = _parse_qualifier(parts[0], f"{where}.and[0]")
        for idx, item in enumerate(parts[1:], start=1):
            acc = QAnd(acc, _parse_qualifier(item, f"{where}.and[{idx}]"))
        return acc

    if "or" in payload:
        parts = _expect(payload["or"], list, f"{where}.or")
        if len(parts) < 2:
            raise JsonSpecError(f"{where}.or must contain at least two qualifiers.")
        acc = _parse_qualifier(parts[0], f"{where}.or[0]")
        for idx, item in enumerate(parts[1:], start=1):
            acc = QOr(acc, _parse_qualifier(item, f"{where}.or[{idx}]"))
        return acc

    if "not" in payload:
        return QNot(_parse_qualifier(payload["not"], f"{where}.not"))

    # Backward-compatible shorthand: direct compare object.
    if {"op", "left", "right"}.issubset(payload.keys()):
        return _parse_compare(payload, where)

    # Explicit compare node.
    if "compare" in payload:
        return _parse_compare(payload["compare"], f"{where}.compare")

    raise JsonSpecError(
        f"Unsupported qualifier at {where}. "
        "Use one of keys: compare, and, or, not, true, or shorthand op/left/right."
    )


def _parse_addr_expr(raw: Any, where: str):
    value = _as_str(raw, where)
    if value == "this":
        return This()
    if value == "msg.sender":
        return MsgSender()
    return Var(value)


def _parse_declared_effects(raw: Any, where: str) -> Effect:
    effects_data = _expect(raw, list, where)
    if not effects_data:
        return EmptyEffect()

    built: list[Effect] = []
    for idx, item in enumerate(effects_data):
        entry = _expect(item, dict, f"{where}[{idx}]")
        kind = _as_str(entry.get("kind"), f"{where}[{idx}].kind").lower()

        if kind in ("read", "write"):
            field_data = _expect(entry.get("field"), dict, f"{where}[{idx}].field")
            contract = _as_str(field_data.get("contract"), f"{where}[{idx}].field.contract")
            field_name = _as_str(field_data.get("name"), f"{where}[{idx}].field.name")
            addr = _parse_addr_expr(entry.get("addr", "this"), f"{where}[{idx}].addr")
            qf = QualifiedField(contract, field_name)
            built.append(ReadEffect(addr, qf) if kind == "read" else WriteEffect(addr, qf))
            continue

        if kind == "send":
            addr = _parse_addr_expr(entry.get("addr", "this"), f"{where}[{idx}].addr")
            built.append(SendEffect(addr))
            continue

        if kind == "invoke":
            addr = _parse_addr_expr(entry.get("addr", "this"), f"{where}[{idx}].addr")
            method = _as_str(entry.get("method"), f"{where}[{idx}].method")
            built.append(InvkEffect(addr, method))
            continue

        raise JsonSpecError(
            f"Unsupported effect kind '{kind}' at {where}[{idx}].kind. "
            "Allowed: read, write, send, invoke."
        )

    out = built[0]
    for eff in built[1:]:
        out = UnionEffect(out, eff)
    return out


def _build_json_injector(spec_obj: dict[str, Any]) -> Callable[[Program], Program]:
    targets = _expect(spec_obj.get("targets"), list, "targets")
    if not targets:
        raise JsonSpecError("targets must contain at least one target.")

    def inject(program: Program) -> Program:
        new_contracts = []
        matched_any = False

        for contract in program.contracts:
            new_methods = []
            contract_changed = False

            for method in contract.methods:
                applied = None
                for idx, target in enumerate(targets):
                    t = _expect(target, dict, f"targets[{idx}]")
                    tc = _as_str(t.get("contract"), f"targets[{idx}].contract")
                    tm = _as_str(t.get("method"), f"targets[{idx}].method")
                    if contract.name == tc and method.name == tm:
                        applied = t
                        break

                if applied is None:
                    new_methods.append(method)
                    continue

                inj = _expect(applied.get("inject"), dict, "targets[*].inject")
                pre_reads = _expect(inj.get("pre_reads", []), list, "inject.pre_reads")
                post_reads = _expect(inj.get("post_reads", []), list, "inject.post_reads")
                asserts = _expect(inj.get("asserts", []), list, "inject.asserts")
                assumes = _expect(inj.get("assumes", []), list, "inject.assumes")
                effect_data = inj.get("declared_effects")
                effect_mode = _as_str(inj.get("effect_mode", "preserve"), "inject.effect_mode")

                stmts = []
                for i, read_data in enumerate(pre_reads):
                    r = _expect(read_data, dict, f"inject.pre_reads[{i}]")
                    field = _as_str(r.get("field"), f"inject.pre_reads[{i}].field")
                    var_name = _as_str(r.get("as"), f"inject.pre_reads[{i}].as")
                    trace = _parse_trace_ref(r.get("trace", "in"), method, f"inject.pre_reads[{i}].trace")
                    stmts.append(Read(bindings=((field, var_name),), trace=trace))

                stmts.append(method.body)

                for i, read_data in enumerate(post_reads):
                    r = _expect(read_data, dict, f"inject.post_reads[{i}]")
                    field = _as_str(r.get("field"), f"inject.post_reads[{i}].field")
                    var_name = _as_str(r.get("as"), f"inject.post_reads[{i}].as")
                    trace = _parse_trace_ref(r.get("trace", "out"), method, f"inject.post_reads[{i}].trace")
                    stmts.append(Read(bindings=((field, var_name),), trace=trace))

                for i, cmp_data in enumerate(assumes):
                    stmts.append(Assume(_parse_qualifier(cmp_data, f"inject.assumes[{i}]")))
                for i, cmp_data in enumerate(asserts):
                    stmts.append(Assert(_parse_qualifier(cmp_data, f"inject.asserts[{i}]")))

                next_effect = method.effect
                if effect_data is not None:
                    parsed_effect = _parse_declared_effects(effect_data, "inject.declared_effects")
                    if effect_mode == "replace":
                        next_effect = parsed_effect
                    elif effect_mode == "union":
                        next_effect = UnionEffect(method.effect, parsed_effect)
                    elif effect_mode == "preserve":
                        next_effect = method.effect
                    else:
                        raise JsonSpecError(
                            "inject.effect_mode must be one of: preserve, replace, union."
                        )

                new_methods.append(
                    replace(
                        method,
                        body=seq_stmts(stmts),
                        effect=next_effect,
                    )
                )
                matched_any = True
                contract_changed = True

            if contract_changed:
                new_contracts.append(replace(contract, methods=tuple(new_methods)))
            else:
                new_contracts.append(contract)

        if not matched_any:
            raise JsonSpecError(
                "No JSON spec target matched any contract.method in compiled program."
            )

        return replace(program, contracts=tuple(new_contracts))

    return inject


def load_json_spec(path: Path, loaded_spec_cls: type[LoadedSpecT]) -> LoadedSpecT:
    """Load a JSON spec and adapt it to ResolverSpec's runtime contract."""
    try:
        spec_obj = json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        raise JsonSpecError(f"Invalid JSON in {path}: {exc}") from exc

    spec_obj = _expect(spec_obj, dict, "root")

    name = str(spec_obj.get("name", path.stem))
    description = str(spec_obj.get("description", ""))

    raw_intent = spec_obj.get("intent", [])
    if isinstance(raw_intent, str):
        intent = (raw_intent,)
    elif isinstance(raw_intent, list):
        intent = tuple(str(x) for x in raw_intent)
    else:
        raise JsonSpecError("intent must be a string or an array of strings.")

    injector = _build_json_injector(spec_obj)
    return loaded_spec_cls(
        path=path,
        module=None,
        injector=injector,
        name=name,
        description=description,
        intent=intent,
    )
