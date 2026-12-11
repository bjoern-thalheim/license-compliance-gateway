"""Normalization and inspection of SPDX license expressions."""

from __future__ import annotations

import re

from license_expression import AND, OR, ExpressionError, LicenseSymbol, get_spdx_licensing

_LICENSING = get_spdx_licensing()


class LicenseExpressionError(ValueError):
    """Raised when an expression cannot be understood at all."""


def normalize(expression: str, aliases: dict[str, str] | None = None) -> str:
    """Return a canonical SPDX expression for ``expression``.

    Known spellings are replaced by their canonical ids via ``aliases``
    (spelling, lowercased -> canonical id, see :mod:`lcg.license_name_aliases`)
    first, then the expression is parsed and printed back in canonical form.
    """
    raw = " ".join(expression.split())
    if not raw:
        return ""
    aliased = _apply_aliases(raw, aliases or {})
    try:
        parsed = _LICENSING.parse(aliased, simple=False)
    except (ExpressionError, TypeError) as exc:  # pragma: no cover - defensive
        raise LicenseExpressionError(f"cannot parse license expression {expression!r}") from exc
    if parsed is None:
        raise LicenseExpressionError(f"cannot parse license expression {expression!r}")
    return str(parsed)


def _apply_aliases(expression: str, aliases: dict[str, str]) -> str:
    """Replace known spellings with their canonical ids, longest first.

    Matching is case-insensitive, tolerant of whitespace differences and
    bounded by non-word characters, so hyphenated ids like GPL-2.0-OR-LATER
    and names containing parentheses stay intact.
    """
    if not aliases:
        return expression
    ordered = sorted(aliases, key=len, reverse=True)
    alternatives = [
        "(" + r"\s+".join(re.escape(piece) for piece in spelling.split()) + ")"
        for spelling in ordered
    ]
    # SPDX ids continue with word characters, hyphens, dots and plus signs;
    # without the dot an alias like apache-2 would corrupt the valid id Apache-2.0.
    combined = re.compile(
        r"(?<![\w.+-])(?:" + "|".join(alternatives) + r")(?![\w.+-])", re.IGNORECASE
    )
    canonicals = [aliases[spelling] for spelling in ordered]

    def replacement(match: re.Match[str]) -> str:
        return canonicals[(match.lastindex or 1) - 1]

    # One pass: replacement text is never rescanned, so a canonical id that
    # contains an alias spelling (Apache-2.0 contains apache-2) stays intact.
    return combined.sub(replacement, expression)


def license_ids(expression: str, aliases: dict[str, str] | None = None) -> list[str]:
    """All license ids appearing in ``expression``, in order of appearance."""
    parsed = _LICENSING.parse(normalize(expression, aliases), simple=False)
    return [str(symbol) for symbol in _LICENSING.license_symbols(parsed, unique=True)]


def license_only_ids(expression: str, aliases: dict[str, str] | None = None) -> list[str]:
    """License ids of ``expression`` without exception symbols.

    A ``WITH`` exception modifies its license but is no license itself, so
    it must not be a candidate for license-based matching.
    """
    parsed = _LICENSING.parse(normalize(expression, aliases), simple=False)
    return [
        str(symbol)
        for symbol in _LICENSING.license_symbols(parsed, unique=True)
        if not getattr(symbol, "is_exception", False)
    ]


def is_choice(expression: str, aliases: dict[str, str] | None = None) -> bool:
    """True when the expression offers a choice (``OR``) somewhere."""
    parsed = _LICENSING.parse(normalize(expression, aliases), simple=False)
    return _contains_or(parsed)


def conjunctive_ids(expression: str, aliases: dict[str, str] | None = None) -> list[str]:
    """License ids of a pure ``AND`` expression (all of them apply)."""
    return license_ids(expression, aliases)


def _contains_or(node: object) -> bool:
    if isinstance(node, OR):
        return True
    if isinstance(node, AND):
        return any(_contains_or(arg) for arg in node.args)
    if isinstance(node, LicenseSymbol):
        return False
    args = getattr(node, "args", ())
    return any(_contains_or(arg) for arg in args)
