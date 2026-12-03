"""Normalization and inspection of SPDX license expressions."""

from __future__ import annotations

import re

from license_expression import AND, OR, ExpressionError, LicenseSymbol, get_spdx_licensing

_LICENSING = get_spdx_licensing()

# Splits an expression into license tokens, keeping the separators. SPDX
# operators are matched case-sensitively, so names like "... and ..." stay whole.
# Single-character lookarounds instead of whitespace quantifiers: scanning
# stays linear even for pathological whitespace runs, operators touching
# parentheses split too, and hyphenated ids like GPL-2.0-OR-LATER stay whole.
_SEPARATOR = re.compile(r"((?<![\w-])(?:AND|OR)(?![\w-])|[()])")


class LicenseExpressionError(ValueError):
    """Raised when an expression cannot be understood at all."""


def normalize(expression: str, aliases: dict[str, str] | None = None) -> str:
    """Return a canonical SPDX expression for ``expression``.

    Each license token between ``AND``/``OR`` operators and parentheses is
    mapped via ``aliases`` (spelling, lowercased -> canonical id, see
    :mod:`lcg.license_name_aliases`) first, then the expression is parsed and
    printed back in canonical form.
    """
    raw = expression.strip()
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
    tokens: list[str] = []
    for part in _SEPARATOR.split(expression):
        if part in ("AND", "OR", "(", ")"):
            tokens.append(part)
        elif part.strip():
            # Collapse inner whitespace so aliasing and the canonical form do
            # not depend on the SBOM's spacing.
            token = " ".join(part.split())
            tokens.append(aliases.get(token.lower(), token))
    return " ".join(tokens)


def license_ids(expression: str, aliases: dict[str, str] | None = None) -> list[str]:
    """All license ids appearing in ``expression``, in order of appearance."""
    parsed = _LICENSING.parse(normalize(expression, aliases), simple=False)
    return [str(symbol) for symbol in _LICENSING.license_symbols(parsed, unique=True)]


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
