"""Which pointer types a decompiler string recognizer should look behind.

Decompiler callbacks run for every constant of every function, so the
recognizer only inspects constant pointers whose target type can plausibly
be string data: ``void``, 1- or 2-byte integers / characters, wide
characters, and the Windows counted-string structures.
"""

from __future__ import annotations

from typing import Optional

__all__ = ["COUNTED_STRING_TYPE_NAMES", "pointer_target_accepted"]

COUNTED_STRING_TYPE_NAMES = frozenset({
    "UNICODE_STRING", "_UNICODE_STRING", "ANSI_STRING", "_ANSI_STRING", "STRING", "_STRING", "OEM_STRING",
    "_OEM_STRING", "LSA_UNICODE_STRING", "_LSA_UNICODE_STRING",
})


def pointer_target_accepted(target_class: str, width: int = 0, name: Optional[str] = None) -> bool:
    """Decide from the pointer target's type class name (``"void"``, ``"integer"``, ``"wide_char"``,
    ``"structure"``, ``"named_reference"`` or anything else), its width in bytes and its type name."""
    if target_class in ("void", "wide_char"):
        return True
    if target_class == "integer":
        return width in (1, 2)
    if target_class in ("structure", "named_reference"):
        return name is not None and name.strip() in COUNTED_STRING_TYPE_NAMES
    return False
