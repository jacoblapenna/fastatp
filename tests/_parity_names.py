"""The public Python names the parity table must account for.

Every name in ``__all__`` of ``fastatp``, ``fastatp.authz``,
``fastatp.hooks`` and ``fastatp.tpm``; for a class, its public methods, properties and fields;
and for a callable, each parameter that has a default, since an option is a
feature. A required parameter is not a row: it is part of its function's.
"""

from __future__ import annotations

import dataclasses
import importlib
import inspect

MODULES = ("fastatp", "fastatp.authz", "fastatp.hooks", "fastatp.tpm")


def _members(cls: type) -> list[str]:
    found = {name for name in vars(cls) if not name.startswith("_")}
    if dataclasses.is_dataclass(cls):
        found |= {f.name for f in dataclasses.fields(cls) if not f.name.startswith("_")}
    found |= set(getattr(cls, "model_fields", ()))
    # pydantic's own machinery, not the package's API: model_post_init is
    # generated on a model with a private attribute
    return sorted(found - {"model_config", "model_post_init"})


def _options(function: object) -> list[str]:
    try:
        signature = inspect.signature(function)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return []
    variadic = (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
    return [
        name
        for name, parameter in signature.parameters.items()
        if parameter.default is not inspect.Parameter.empty
        and parameter.kind not in variadic
        and not name.startswith("_")
    ]


def public_names() -> list[str]:
    rows: list[str] = []
    seen: set[int] = set()
    for module_name in MODULES:
        module = importlib.import_module(module_name)
        prefix = "" if module_name == "fastatp" else module_name.removeprefix("fastatp.") + "."
        for name in sorted(module.__all__):
            thing = getattr(module, name)
            if inspect.ismodule(thing):
                continue
            # a name two modules export is one name, under the first
            if (inspect.isclass(thing) or inspect.isfunction(thing)) and id(thing) in seen:
                continue
            seen.add(id(thing))
            full = prefix + name
            rows.append(full)
            if inspect.isclass(thing):
                # a field with a default is an option of the constructor and
                # a member both: one row, the member's
                fields = set(_members(thing))
                if not issubclass(thing, BaseException):
                    rows += [f"{full}({o}=)" for o in _options(thing) if o not in fields]
                for member in _members(thing):
                    rows.append(f"{full}.{member}")
                    static = inspect.getattr_static(thing, member, None)
                    function = getattr(static, "__func__", static)
                    if inspect.isfunction(function):
                        rows += [f"{full}.{member}({o}=)" for o in _options(function)]
            elif callable(thing):
                rows += [f"{full}({o}=)" for o in _options(thing)]
    return rows


if __name__ == "__main__":
    print("\n".join(public_names()))
