from __future__ import annotations

from dataclasses import dataclass
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import ModuleType
from typing import Callable

from resolver.resol_ast import Program

from .json_spec import load_json_spec


class SpecLoadError(RuntimeError):
    """Raised when a spec module cannot be loaded or is invalid."""


SpecInjector = Callable[[Program], Program]


@dataclass(frozen=True, slots=True)
class LoadedSpec:
    """A validated, executable manual specification module."""

    path: Path
    module: ModuleType | None
    injector: SpecInjector
    name: str
    description: str
    intent: tuple[str, ...]


def _load_module(path: Path) -> ModuleType:
    module_name = f"resolverspec_dynamic_{path.stem}"
    spec = spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise SpecLoadError(f"Could not create import spec for: {path}")

    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _find_injector(module: ModuleType, inject_function: str | None) -> SpecInjector:
    if inject_function:
        fn = getattr(module, inject_function, None)
        if not callable(fn):
            raise SpecLoadError(
                f"Spec module does not define callable '{inject_function}'."
            )
        return fn

    default = getattr(module, "inject_spec", None)
    if callable(default):
        return default

    candidates: list[tuple[str, SpecInjector]] = []
    for name in dir(module):
        if "inject" not in name.lower():
            continue
        value = getattr(module, name)
        if callable(value):
            candidates.append((name, value))

    if len(candidates) == 1:
        return candidates[0][1]

    if not candidates:
        raise SpecLoadError(
            "No injector found. Define inject_spec(program) -> Program "
            "or pass --inject-function."
        )

    names = ", ".join(name for name, _ in candidates)
    raise SpecLoadError(
        "Multiple inject-like functions found. Pass --inject-function. "
        f"Candidates: {names}"
    )


def load_spec(path: Path, inject_function: str | None = None) -> LoadedSpec:
    """Load and validate a manual specification module."""
    if not path.exists():
        raise SpecLoadError(f"Spec file does not exist: {path}")
    if not path.is_file():
        raise SpecLoadError(f"Spec path is not a file: {path}")

    if path.suffix.lower() == ".json":
        if inject_function:
            raise SpecLoadError(
                "--inject-function is only valid for Python spec modules."
            )
        return load_json_spec(path, LoadedSpec)

    module = _load_module(path)
    injector = _find_injector(module, inject_function)

    name = getattr(module, "SPEC_NAME", path.stem)
    description = getattr(module, "SPEC_DESCRIPTION", "")

    raw_intent = getattr(module, "SPEC_INTENT", ())
    if isinstance(raw_intent, str):
        intent = (raw_intent,)
    elif isinstance(raw_intent, (list, tuple)):
        intent = tuple(str(x) for x in raw_intent)
    else:
        intent = ()

    return LoadedSpec(
        path=path,
        module=module,
        injector=injector,
        name=str(name),
        description=str(description),
        intent=intent,
    )
