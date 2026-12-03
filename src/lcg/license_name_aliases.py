"""Loading of license-name alias configuration files.

SBOMs in the wild use license names that are not SPDX ids ("Apache 2.0",
URLs, marketing names). The alias configuration maps such spellings onto
canonical SPDX ids so the expression parser can work with them. The file
is YAML, keyed by canonical id with the list of known spellings below it:

.. code-block:: yaml

    Apache-2.0:
      - apache 2.0
      - apache2

The inverted form (spelling, lowercased -> canonical id) is what
:mod:`lcg.licenses` consumes during normalization.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


class AliasConfigError(ValueError):
    """The alias configuration file is invalid."""


def invert_aliases(mapping: dict[str, list[str]]) -> dict[str, str]:
    """Turn ``{canonical: [spellings]}`` into ``{spelling.lower(): canonical}``."""
    inverted: dict[str, str] = {}
    for canonical, spellings in mapping.items():
        if not isinstance(spellings, list) or not all(isinstance(s, str) for s in spellings):
            raise AliasConfigError(f"aliases for {canonical!r} must be a list of strings")
        for spelling in spellings:
            # Whitespace-collapsed like the matching in licenses._apply_aliases,
            # so conflicts that only differ in spacing are caught here.
            key = " ".join(spelling.split()).lower()
            if not key:
                raise AliasConfigError(f"blank alias for {canonical!r}")
            if key in inverted and inverted[key] != canonical:
                raise AliasConfigError(
                    f"alias {spelling!r} is mapped to both {inverted[key]!r} and {canonical!r}"
                )
            inverted[key] = canonical
    return inverted


def load_aliases(path: Path) -> dict[str, str]:
    """Read an alias configuration file and return the inverted mapping."""
    try:
        data: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise AliasConfigError(f"{path} is not valid YAML: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict) or not all(isinstance(k, str) for k in data):
        raise AliasConfigError(f"{path} must map canonical license ids to lists of aliases")
    try:
        return invert_aliases(data)
    except AliasConfigError as exc:
        raise AliasConfigError(f"{path}: {exc}") from exc
