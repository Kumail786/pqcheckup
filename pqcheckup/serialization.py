"""JSON (de)serialisation for the frozen data model (IMPLEMENTATION_PLAN.md §3.3).

Coordinator-owned.

* :func:`to_jsonable` turns dataclasses into dicts (field order kept), StrEnums into their
  values and tuples into lists. It never emits anything JSON can't encode.
* :func:`from_dict` rebuilds a dataclass recursively from ``typing.get_type_hints``; it handles
  ``X | None``, ``list[X]``, ``tuple[X, ...]``, ``dict[str, X]``, StrEnums and nested dataclasses.
  Unknown keys are ignored (forward compatibility) unless ``strict=True``; missing required
  fields always raise ``ValueError``.
"""

from __future__ import annotations

import dataclasses
import json
import types
import typing
from collections.abc import Mapping
from enum import Enum
from functools import cache
from os import PathLike
from pathlib import Path
from typing import Any, TypeVar

from pqcheckup.models import CodeScanResult, EndpointResult, Report

T = TypeVar("T")

__all__ = [
    "dumps",
    "from_dict",
    "load_code_result",
    "load_endpoint",
    "load_report",
    "to_jsonable",
]


def to_jsonable(obj: Any) -> Any:
    """Convert model objects into plain JSON-compatible Python values."""
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {f.name: to_jsonable(getattr(obj, f.name)) for f in dataclasses.fields(obj)}
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, Mapping):
        out: dict[str, Any] = {}
        for key, value in obj.items():
            if isinstance(key, Enum):
                key = key.value
            if not isinstance(key, str):
                raise TypeError(f"JSON object keys must be str, got {type(key).__name__}")
            out[key] = to_jsonable(value)
        return out
    if isinstance(obj, list | tuple | set | frozenset):
        items = sorted(obj) if isinstance(obj, set | frozenset) else obj
        return [to_jsonable(v) for v in items]
    if obj is None or isinstance(obj, bool | int | float | str):
        return obj
    if isinstance(obj, bytes | bytearray):
        raise TypeError("refusing to serialise raw bytes (key material must never be emitted)")
    raise TypeError(f"cannot serialise {type(obj).__name__}")


def dumps(obj: Any, indent: int | None = 2) -> str:
    """Deterministic JSON text for a model object (field order, UTF-8, trailing newline-free)."""
    return json.dumps(to_jsonable(obj), indent=indent, ensure_ascii=False, allow_nan=False)


@cache
def _hints(cls: type) -> dict[str, Any]:
    return typing.get_type_hints(cls)


def _convert(tp: Any, value: Any, where: str, strict: bool) -> Any:
    if tp is Any or tp is object:
        return value
    origin = typing.get_origin(tp)

    if origin is typing.Union or origin is types.UnionType:
        args = typing.get_args(tp)
        if value is None:
            if type(None) in args:
                return None
            raise ValueError(f"{where}: null not allowed")
        non_none = [a for a in args if a is not type(None)]
        if len(non_none) == 1:
            return _convert(non_none[0], value, where, strict)
        errors = []
        for candidate in non_none:
            try:
                return _convert(candidate, value, where, strict)
            except (TypeError, ValueError) as exc:
                errors.append(str(exc))
        raise ValueError(f"{where}: no union member matched ({'; '.join(errors)})")

    if value is None:
        raise ValueError(f"{where}: null not allowed")

    if origin is list:
        (item_tp,) = typing.get_args(tp) or (Any,)
        if not isinstance(value, list | tuple):
            raise ValueError(f"{where}: expected list, got {type(value).__name__}")
        return [_convert(item_tp, v, f"{where}[{i}]", strict) for i, v in enumerate(value)]

    if origin is tuple:
        args = typing.get_args(tp)
        if not isinstance(value, list | tuple):
            raise ValueError(f"{where}: expected list, got {type(value).__name__}")
        if len(args) == 2 and args[1] is Ellipsis:
            return tuple(_convert(args[0], v, f"{where}[{i}]", strict) for i, v in enumerate(value))
        if args and len(args) != len(value):
            raise ValueError(f"{where}: expected {len(args)} items, got {len(value)}")
        return tuple(
            _convert(a, v, f"{where}[{i}]", strict)
            for i, (a, v) in enumerate(zip(args, value, strict=True))
        )

    if origin is dict:
        key_tp, val_tp = typing.get_args(tp) or (str, Any)
        if not isinstance(value, Mapping):
            raise ValueError(f"{where}: expected object, got {type(value).__name__}")
        return {
            _convert(key_tp, k, f"{where}.<key>", strict): _convert(
                val_tp, v, f"{where}.{k}", strict
            )
            for k, v in value.items()
        }

    if isinstance(tp, type):
        if dataclasses.is_dataclass(tp):
            if not isinstance(value, Mapping):
                raise ValueError(f"{where}: expected object for {tp.__name__}")
            return _build(tp, value, where, strict)
        if issubclass(tp, Enum):
            try:
                return tp(value)
            except ValueError as exc:
                raise ValueError(f"{where}: {value!r} is not a valid {tp.__name__}") from exc
        if tp is bool:
            if not isinstance(value, bool):
                raise ValueError(f"{where}: expected bool, got {type(value).__name__}")
            return value
        if tp is int:
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{where}: expected int, got {type(value).__name__}")
            return value
        if tp is float:
            if isinstance(value, bool) or not isinstance(value, int | float):
                raise ValueError(f"{where}: expected number, got {type(value).__name__}")
            return float(value)
        if tp is str:
            if not isinstance(value, str):
                raise ValueError(f"{where}: expected str, got {type(value).__name__}")
            return value
    raise TypeError(f"{where}: unsupported annotation {tp!r}")


def _build(cls: type[T], data: Mapping[str, Any], where: str, strict: bool) -> T:
    hints = _hints(cls)
    fields = {f.name: f for f in dataclasses.fields(cls)}  # type: ignore[arg-type]
    if strict:
        unknown = sorted(set(data) - set(fields))
        if unknown:
            raise ValueError(f"{where}: unknown field(s) {unknown}")
    kwargs: dict[str, Any] = {}
    for name, f in fields.items():
        if name in data:
            kwargs[name] = _convert(hints[name], data[name], f"{where}.{name}", strict)
        elif f.default is dataclasses.MISSING and f.default_factory is dataclasses.MISSING:
            raise ValueError(f"{where}: missing required field {name!r}")
    return cls(**kwargs)


def from_dict(cls: type[T], data: Mapping[str, Any], *, strict: bool = False) -> T:
    """Rebuild ``cls`` (a model dataclass) from parsed JSON ``data``."""
    if not (isinstance(cls, type) and dataclasses.is_dataclass(cls)):
        raise TypeError("from_dict needs a dataclass type")
    if not isinstance(data, Mapping):
        raise ValueError(f"{cls.__name__}: expected a JSON object")
    return _build(cls, data, cls.__name__, strict)


def _load(cls: type[T], source: str | bytes | PathLike[str] | Mapping[str, Any], strict: bool) -> T:
    """``source``: a path (``PathLike``), JSON text (``str``/``bytes``) or a parsed dict."""
    if isinstance(source, Mapping):
        data = source
    elif isinstance(source, PathLike):
        data = json.loads(Path(source).read_text(encoding="utf-8"))
    elif isinstance(source, str | bytes):
        data = json.loads(source)
    else:
        raise TypeError(f"cannot load {cls.__name__} from {type(source).__name__}")
    return from_dict(cls, data, strict=strict)


def load_report(
    source: str | bytes | PathLike[str] | Mapping[str, Any], *, strict: bool = False
) -> Report:
    return _load(Report, source, strict)


def load_endpoint(
    source: str | bytes | PathLike[str] | Mapping[str, Any], *, strict: bool = False
) -> EndpointResult:
    return _load(EndpointResult, source, strict)


def load_code_result(
    source: str | bytes | PathLike[str] | Mapping[str, Any], *, strict: bool = False
) -> CodeScanResult:
    return _load(CodeScanResult, source, strict)
