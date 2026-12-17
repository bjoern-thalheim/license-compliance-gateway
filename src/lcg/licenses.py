"""Normalization and inspection of SPDX license expressions."""

from __future__ import annotations

import re

from license_expression import (
    AND,
    OR,
    ExpressionError,
    LicenseSymbol,
    LicenseWithExceptionSymbol,
    get_spdx_licensing,
)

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


def license_ids(
    expression: str,
    aliases: dict[str, str] | None = None,
    licenses_only: bool = False,
) -> list[str]:
    """All license units appearing in ``expression``, in order of appearance.

    A ``WITH`` exception is part of its license's identity —
    ``GPL-2.0-only WITH Classpath-exception-2.0`` is one licensing unit,
    weaker than bare ``GPL-2.0-only`` — so the exception is never split off
    its license. ``licenses_only`` drops *standalone* exception symbols:
    an exception alone is no license, but it must stay visible to the
    whitelist evaluation (default) so garbage input surfaces as a finding
    instead of passing silently.
    """
    parsed = _LICENSING.parse(normalize(expression, aliases), simple=False)
    seen: list[str] = []
    for symbol in _walk_license_units(parsed):
        if licenses_only and getattr(symbol, "is_exception", False):
            continue
        text = str(symbol)
        if text not in seen:
            seen.append(text)
    return seen


def _walk_license_units(node: object) -> list[object]:
    """License symbols of the expression tree, keeping WITH units intact."""
    if isinstance(node, LicenseWithExceptionSymbol):
        return [node]
    if isinstance(node, LicenseSymbol):
        return [node]
    units: list[object] = []
    for arg in getattr(node, "args", ()):
        units.extend(_walk_license_units(arg))
    return units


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
