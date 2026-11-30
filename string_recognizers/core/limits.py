"""Hard caps shared by the recognizers and the argument checks that enforce them.

Argument checks raise ``TypeError`` / ``ValueError``: a bad argument is a
programming error, not malformed input.
"""

from __future__ import annotations

from .reader import MAX_ADDRESS, check_int

__all__ = [
    "DEFAULT_MAX_BYTES",
    "HARD_MAX_BYTES",
    "POINTER_SIZES",
    "check_base",
    "check_bool",
    "check_byteorder",
    "check_max_bytes",
    "check_min_length",
    "check_offset",
    "check_ptrsize",
    "check_ratio",
]

#: Default cap on the character data of one string (bytes).
DEFAULT_MAX_BYTES = 1 << 20
#: No string recognizer ever accepts more character data than this (bytes).
HARD_MAX_BYTES = 16 << 20
POINTER_SIZES = (4, 8)


def check_bool(value: object, what: str) -> bool:
    if not isinstance(value, bool):
        raise TypeError(f"{what} must be a bool, not {type(value).__name__}")
    return value


def check_offset(value: object) -> int:
    """Offsets must be ints; negative offsets are data errors handled by the reader."""
    return check_int(value, "offset")


def check_base(value: object) -> int:
    check_int(value, "base")
    if not 0 <= value <= MAX_ADDRESS:  # type: ignore[operator]
        raise ValueError(f"base {value:#x} is not a 64-bit address")
    return value  # type: ignore[return-value]


def check_min_length(value: object) -> int:
    check_int(value, "min_length")
    if not 0 <= value <= HARD_MAX_BYTES:  # type: ignore[operator]
        raise ValueError(f"min_length must be between 0 and {HARD_MAX_BYTES}, not {value}")
    return value  # type: ignore[return-value]


def check_max_bytes(value: object) -> int:
    check_int(value, "max_bytes")
    if not 0 <= value <= HARD_MAX_BYTES:  # type: ignore[operator]
        raise ValueError(f"max_bytes must be between 0 and {HARD_MAX_BYTES:#x}, not {value}")
    return value  # type: ignore[return-value]


def check_ptrsize(value: object) -> int:
    check_int(value, "ptrsize")
    if value not in POINTER_SIZES:
        raise ValueError(f"ptrsize must be 4 or 8, not {value}")
    return value  # type: ignore[return-value]


def check_byteorder(value: object) -> str:
    if value not in ("little", "big"):
        raise ValueError(f"byteorder must be 'little' or 'big', not {value!r}")
    return value  # type: ignore[return-value]


def check_ratio(value: object, what: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{what} must be a number, not {type(value).__name__}")
    if not 0.0 <= float(value) <= 1.0:
        raise ValueError(f"{what} must be between 0 and 1, not {value}")
    return float(value)
