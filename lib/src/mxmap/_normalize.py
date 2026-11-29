"""Input normalisation shared by the classifier and the command."""

from __future__ import annotations

import idna

# RFC 1035 section 2.3.4: a name is at most 255 octets on the wire, which is 253 characters.
_MAX_LENGTH = 253


def normalize_domain(domain: str) -> str:
    """Return ``domain`` stripped, in lower case, without one trailing dot, and IDNA-encoded.

    ``münchen.de`` gives ``xn--mnchen-3ya.de``.

    Raises:
        ValueError: When ``domain`` is not a host name (RFC 1123 section 2.1).
    """
    value = domain.strip().lower().removesuffix(".")
    try:
        name = idna.encode(value).decode("ascii")
    except idna.IDNAError:
        name = ""
    # idna checks the labels. It accepts one more trailing dot, the root, and a name of any length.
    if not name or name.endswith(".") or len(name) > _MAX_LENGTH:
        msg = f"invalid domain: {domain!r}"
        raise ValueError(msg)
    return name
