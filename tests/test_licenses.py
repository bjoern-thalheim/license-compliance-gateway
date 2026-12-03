from __future__ import annotations

import pytest

from lcg import licenses


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("MIT", "MIT"),
        ("Apache 2.0", "Apache-2.0"),
        ("apache2", "Apache-2.0"),
        ("mit license", "MIT"),
        ("MIT OR Apache-2.0", "MIT OR Apache-2.0"),
        ("https://creativecommons.org/publicdomain/zero/1.0", "CC0-1.0"),
        (
            "BSD-2-Clause AND http://creativecommons.org/publicdomain/zero/1.0/",
            "BSD-2-Clause AND CC0-1.0",
        ),
        ("(Apache 2.0) AND MIT", "Apache-2.0 AND MIT"),
        ("MIT OR (apache2)", "MIT OR Apache-2.0"),
        ("(MIT OR apache2) AND bsd-3", "(MIT OR Apache-2.0) AND BSD-3-Clause"),
        ("GPL-2.0-only WITH Classpath-exception-2.0", "GPL-2.0-only WITH Classpath-exception-2.0"),
        ("MIT AND(http://creativecommons.org/publicdomain/zero/1.0/)", "MIT AND CC0-1.0"),
        ("(mit license)", "MIT"),
        ("apache  2.0", "Apache-2.0"),
        ("MIT   OR\tApache-2.0", "MIT OR Apache-2.0"),
        ("GPL-2.0-OR-LATER", "GPL-2.0-or-later"),
        ("GPL-2.0-OR-LATER AND MIT", "GPL-2.0-or-later AND MIT"),
    ],
)
def test_normalize(raw: str, expected: str, aliases: dict[str, str]) -> None:
    assert licenses.normalize(raw, aliases) == expected


def test_valid_spdx_ids_are_not_corrupted_by_alias_prefixes(aliases: dict[str, str]) -> None:
    # apache-2 must not match inside the valid id Apache-2.0.
    assert licenses.normalize("MIT OR Apache-2.0", aliases) == "MIT OR Apache-2.0"


def test_alias_spelling_with_extra_spaces_matches(aliases: dict[str, str]) -> None:
    spelling = "the  apache   software license, version 2.0"
    assert licenses.normalize(spelling, aliases) == "Apache-2.0"


def test_alias_containing_parentheses_matches() -> None:
    aliases = {"eclipse public license (epl)": "EPL-1.0"}
    assert licenses.normalize("MIT AND Eclipse Public License (EPL)", aliases) == "MIT AND EPL-1.0"


def test_normalize_without_aliases_leaves_spellings_untouched() -> None:
    assert licenses.normalize("apache2") == "apache2"


def test_is_choice() -> None:
    assert licenses.is_choice("MIT OR Apache-2.0")
    assert licenses.is_choice("(MIT OR Apache-2.0) AND BSD-3-Clause")
    assert not licenses.is_choice("MIT AND BSD-3-Clause")
    assert not licenses.is_choice("MIT")


def test_license_ids_of_conjunction() -> None:
    assert licenses.conjunctive_ids("MIT AND BSD-3-Clause") == ["MIT", "BSD-3-Clause"]


def test_empty_expression_is_empty() -> None:
    assert licenses.normalize("   ") == ""
