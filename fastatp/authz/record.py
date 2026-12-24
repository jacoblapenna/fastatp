"""What FastATP's own record types share: how their fields are named."""

from __future__ import annotations

import inspect
from typing import Any

from pydantic import ConfigDict, ValidationInfo, model_validator
from pydantic.alias_generators import to_camel

from fastatp.lex.types import WIRE
from fastatp.lexicon import Lexicon


class AuthRecord(Lexicon):
    """A record type FastATP ships. In Python its fields are named as Python
    names things (``expires_at``); in the record, as atproto's lexicon style
    asks (``expiresAt``)."""

    model_config = ConfigDict(alias_generator=to_camel)

    @classmethod
    def __pydantic_init_subclass__(cls, **kwargs: Any) -> None:
        super().__pydantic_init_subclass__(**kwargs)
        # pydantic shows an argument by the record's spelling; code uses Python's
        names = {field.alias: name for name, field in cls.model_fields.items()}
        shown = inspect.signature(cls)
        arguments = [p.replace(name=names.get(p.name, p.name)) for p in shown.parameters.values()]
        cls.__signature__ = shown.replace(parameters=arguments)

    @model_validator(mode="before")
    @classmethod
    def _spelled_as_the_lexicon_does(cls, data: Any, info: ValidationInfo) -> Any:
        # Up to 0.5 the record had the Python names. One that still does is
        # refused, in Rust too: a reader that passed over an ``expires_at``
        # would take a grant that ends for one that never does.
        if isinstance(data, dict) and (info.context or {}).get(WIRE):
            for name, field in cls.model_fields.items():
                if field.alias != name and name in data:
                    raise ValueError(f"the field is {field.alias!r} in a record, not {name!r}")
        return data
