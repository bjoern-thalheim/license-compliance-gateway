"""Step 5 of the pipeline: collect license texts and attributions.

Everything is read from the workspace — no network access — so a build is
reproducible and can run in a locked-down CI or a stateless service.

Lookup order for a license text (first hit wins):

1. ``<texts_dir>/<component-key>.txt`` / ``.md``  (component specific text)
2. ``<texts_dir>/<SPDX-ID>.txt`` / ``.md``        (shared text for that license)

Licenses ship in whatever format their publisher uses (plain text,
Markdown, HTML), so any extension is accepted — ``.txt`` and ``.md`` merely
sort first within each specificity level, keeping existing directories
authoritative.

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
        for ext in _text_extensions(texts_dir, stem):
            candidate = texts_dir / f"{stem}{ext}"
            if candidate.is_file():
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


def _text_extensions(texts_dir: Path, stem: str) -> list[str]:
    """Extensions present for ``stem``, ``.txt``/``.md`` first, rest sorted.

    Compound names count too: ``FSL-1.1-ALv2.template.md`` is a text for
    ``FSL-1.1-ALv2`` with extension ``.template.md`` — published templates
    carry such names. A missing or misconfigured directory yields no
    candidates (and the regular ``license_text_missing`` finding) rather
    than crashing the build.
    """
    if not texts_dir.is_dir():
        return []
    prefix = stem + "."

    # A digit right after the stem's dot is never a document extension —
    # it is version noise: lib@1.0.1.md belongs to lib@1.0.1, not lib@1.0,
    # and LicenseRef-Acme.2.md is not evidence for LicenseRef-Acme. Real
    # compound extensions start with a letter (.template.md), real simple
    # ones too (.txt, .md, .html). The guard is universal: license ids are
    # not immune to misnamed neighbours.
    def matches(candidate: Path) -> bool:
        if not candidate.is_file() or not candidate.name.startswith(prefix):
            return False
        rest = candidate.name[len(prefix) :]
        if not rest:
            return True  # bare trailing dot — odd, but the user's file
        return not rest[0].isdigit()

    found = sorted(
        candidate.name[len(prefix) - 1 :]  # keep the leading dot
        for candidate in texts_dir.iterdir()
        if matches(candidate)
    )
    return [e for e in (".txt", ".md") if e in found] + [
        e for e in found if e not in (".txt", ".md")
    ]


def find_attribution(item: ResolvedComponent, notices_dir: Path | None) -> str:
    if item.component.copyright.strip():
        return item.component.copyright.strip()
    if notices_dir is None:
        return ""
    candidate = notices_dir / f"{safe_name(item.component.key)}.txt"
    if candidate.is_file():
        return candidate.read_text(encoding="utf-8").strip()
    return ""
