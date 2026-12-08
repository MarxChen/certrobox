"""Secret values in work messages: private keys and device credentials (M4 WP-1).

A ``Secret`` never shows its value: ``repr``, ``str``, logging, pickling and an ordinary
``model_dump`` all give the mask. Only a channel serializing a message on purpose, with
``context={REVEAL: True}``, writes the value (base64). In mode A that happens inside the worker
process (the local channel); from M5 the channel encrypts the message for the agent instead.

Python cannot promise to erase memory. The value is kept in a ``bytearray`` that ``wipe()``
overwrites when the job ends; copies made while using it (for example by a TLS or SSH library)
are out of reach, so the aim is a short life and no trace in results, exceptions or logs.
"""

import base64
import binascii
from typing import Any

from pydantic import GetCoreSchemaHandler, SerializationInfo
from pydantic_core import PydanticCustomError, core_schema

MASK = "**********"
# Serialization context key: ``model_dump_json(context={REVEAL: True})``.
REVEAL = "crx_reveal_secrets"


class Secret:
    __slots__ = ("_value",)

    def __init__(self, value: bytes | bytearray | str) -> None:
        raw = value.encode("utf-8") if isinstance(value, str) else bytes(value)
        self._value = bytearray(raw)

    def reveal(self) -> bytes:
        return bytes(self._value)

    def reveal_text(self) -> str:
        return self._value.decode("utf-8")

    def wipe(self) -> None:
        for i in range(len(self._value)):
            self._value[i] = 0
        self._value = bytearray()

    def __bool__(self) -> bool:
        return bool(self._value)

    def __repr__(self) -> str:
        return f"Secret({MASK!r})"

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return repr(self)

    def __reduce__(self) -> Any:
        # Never into a queue, a cache or a file by accident (arq pickles job arguments).
        raise TypeError("secrets cannot be pickled")

    @classmethod
    def _validate(cls, value: object) -> "Secret":
        if isinstance(value, Secret):
            return value
        if isinstance(value, str):
            try:
                return cls(base64.b64decode(value, validate=True))
            except (binascii.Error, ValueError):
                pass
        # The input is not echoed: it may be the secret itself.
        raise PydanticCustomError("secret_invalid", "secret must be base64")

    @staticmethod
    def _serialize(value: "Secret", info: SerializationInfo) -> str:
        context = info.context
        if isinstance(context, dict) and context.get(REVEAL) is True:
            return base64.b64encode(value.reveal()).decode("ascii")
        return MASK

    @classmethod
    def __get_pydantic_core_schema__(
        cls, source: Any, handler: GetCoreSchemaHandler
    ) -> core_schema.CoreSchema:
        return core_schema.no_info_plain_validator_function(
            cls._validate,
            serialization=core_schema.plain_serializer_function_ser_schema(
                cls._serialize, info_arg=True, return_schema=core_schema.str_schema()
            ),
        )
