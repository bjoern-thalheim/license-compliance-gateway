"""Step 5 of the pipeline: collect license texts and attributions.

Everything is read from the workspace — no network access — so a build is
reproducible and can run in a locked-down CI or a stateless service.

Lookup order for a license text (first hit wins):

1. ``<texts_dir>/<component-key>.txt`` / ``.md``  (component specific text)
2. ``<texts_dir>/<SPDX-ID>.txt`` / ``.md``        (shared text for that license)

Licenses ship in whatever format their publisher uses (plain text,
Markdown, HTML), so any extension is accepted — ``.txt`` and ``.md`` merely
sort first within each specificity level, keeping existing directories
authoritative. Matching is case-insensitive (``lgpl-2.0-or-later.txt``
serves ``LGPL-2.0-or-later``); exact case wins on ambiguity.

Attributions come from the SBOM ``copyright`` field or from
``<notices_dir>/<component-key>.txt``.
"""

from __future__ import annotations

import re
from pathlib import Path

from lcg.models import ResolvedComponent

_SAFE = re.compile(r"[^A-Za-z0-9._@-]+")


def safe_name(key: str) -> str:
    """Turn a purl or ``name@version`` into a file name."""
    return _SAFE.sub("_", key).strip("_") or "component"


def find_license_text(
    license_id: str, item: ResolvedComponent, texts_dir: Path | None
) -> tuple[str, str]:
    """License text and its file extension, whatever it is.

    Any extension is accepted — licenses ship as plain text, Markdown or
    HTML; the file keeps its extension in the package. ``.txt`` and ``.md``
    merely sort first so existing directories stay authoritative.
    Empty text means no hit; the extension is meaningless then.
    """
    if texts_dir is None:
        return "", ""
    key = safe_name(item.component.key)
    for stem in (key, license_id):
        for candidate, ext in _text_candidates(texts_dir, stem):
            # Publishers ship whatever encoding their tooling produced;
            # HTML pages are often Windows-1252. latin-1 never fails, so
            # the build writes its report instead of aborting — a few
            # misdecoded characters beat missing evidence.
            raw = candidate.read_bytes()
            try:
                return raw.decode("utf-8"), ext
            except UnicodeDecodeError:
                return raw.decode("latin-1"), ext
    return "", ""


def _text_candidates(texts_dir: Path, stem: str) -> list[tuple[Path, str]]:
    """Text files matching ``stem``, best first, with their extensions.

    Compound names count too: ``FSL-1.1-ALv2.template.md`` is a text for
    ``FSL-1.1-ALv2`` with extension ``.template.md`` — published templates
    carry such names. A missing or misconfigured directory yields no
    candidates (and the regular ``license_text_missing`` finding) rather
    than crashing the build.

    Matching is case-insensitive: users name files like the license texts
    they downloaded (``lgpl-2.0-or-later.txt``), not like SPDX ids. Exact
    case matches win over case-differing ones, so an ambiguous pair of
    files has a deterministic winner.
    """
    if not texts_dir.is_dir():
        return []
    prefix = stem + "."
    lowered = prefix.lower()

    # A digit right after the stem's dot is never a document extension —
    # it is version noise: lib@1.0.1.md belongs to lib@1.0.1, not lib@1.0,
    # and LicenseRef-Acme.2.md is not evidence for LicenseRef-Acme. Real
    # compound extensions start with a letter (.template.md), real simple
    # ones too (.txt, .md, .html). The guard is universal: license ids are
    # not immune to misnamed neighbours.
    def matches(candidate: Path) -> bool:
        if not candidate.is_file() or not candidate.name.lower().startswith(lowered):
            return False
        rest = candidate.name[len(prefix) :]
        if not rest:
            return True  # bare trailing dot — odd, but the user's file
        return not rest[0].isdigit()

    hits = [
        (
            candidate,
            candidate.name[len(prefix) - 1 :],  # extension, leading dot kept
            candidate.name.startswith(prefix),  # exact case match
        )
        for candidate in texts_dir.iterdir()
        if matches(candidate)
    ]

    def rank(hit: tuple[Path, str, bool]) -> tuple[int, int, str]:
        candidate, ext, exact = hit
        ext_priority = (".txt", ".md").index(ext.lower()) if ext.lower() in (".txt", ".md") else 2
        # Format priority comes first — it keeps existing directories
        # authoritative. Exact case only tiebreaks real case variants of
        # the same document (MIT.txt vs mit.txt); MIT.html vs mit.txt are
        # two different documents, and .txt stays preferred.
        return (ext_priority, 0 if exact else 1, candidate.name.lower())

    hits.sort(key=rank)
    return [(candidate, ext) for candidate, ext, _ in hits]


def find_attribution(item: ResolvedComponent, notices_dir: Path | None) -> str:
    if item.component.copyright.strip():
        return item.component.copyright.strip()
    if notices_dir is None:
        return ""
    candidate = notices_dir / f"{safe_name(item.component.key)}.txt"
    if candidate.is_file():
        return candidate.read_text(encoding="utf-8").strip()
    return ""
