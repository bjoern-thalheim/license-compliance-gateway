from __future__ import annotations

from pathlib import Path

import pytest

from lcg.license_name_aliases import AliasConfigError, invert_aliases, load_aliases


def test_invert_lowercases_spellings() -> None:
    inverted = invert_aliases({"Apache-2.0": ["Apache 2.0", "APACHE2"]})
    assert inverted == {"apache 2.0": "Apache-2.0", "apache2": "Apache-2.0"}


def test_invert_rejects_conflicting_duplicates() -> None:
    with pytest.raises(AliasConfigError, match="both"):
        invert_aliases({"MIT": ["foo"], "ISC": ["Foo"]})


def test_invert_rejects_non_list_values() -> None:
    with pytest.raises(AliasConfigError):
        invert_aliases({"MIT": "mit license"})  # type: ignore[dict-item]


def test_load_examples_file() -> None:
    aliases = load_aliases(
        Path(__file__).resolve().parents[1] / "examples" / "license-aliases.yaml"
    )
    assert aliases["the apache software license, version 2.0"] == "Apache-2.0"
    assert aliases["http://creativecommons.org/publicdomain/zero/1.0/"] == "CC0-1.0"


def test_invert_rejects_blank_aliases() -> None:
    with pytest.raises(AliasConfigError, match="blank"):
        invert_aliases({"MIT": ["  "]})


def test_invert_catches_conflicts_differing_only_in_spacing() -> None:
    with pytest.raises(AliasConfigError, match="both"):
        invert_aliases({"MIT": ["apache 2.0"], "ISC": ["apache  2.0"]})


def test_load_rejects_non_mapping(tmp_path: Path) -> None:
    path = tmp_path / "aliases.yaml"
    path.write_text("- just\n- a\n- list\n", encoding="utf-8")
    with pytest.raises(AliasConfigError):
        load_aliases(path)
