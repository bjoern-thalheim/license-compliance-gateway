"""Reading CycloneDX SBOMs (JSON, spec 1.4 - 1.6)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from lcg.models import Component

# Positive list of CycloneDX component types that enter the pipeline.
# Everything else (``file``, ``operating-system``, entries without ``type``)
# is ignored; extend this list to evaluate further types. See ADR 0001.
INCLUDED_COMPONENT_TYPES: list[str] = ["library"]


class SbomError(ValueError):
    """The input is not a CycloneDX JSON document."""


def load_sbom(path: Path) -> tuple[dict[str, Any], str]:
    """Return the parsed SBOM and the SHA-256 of the file as shipped."""
    raw = path.read_bytes()
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SbomError(f"{path} is not valid JSON: {exc}") from exc
    return parse_document(document), hashlib.sha256(raw).hexdigest()


def parse_document(document: Any) -> dict[str, Any]:
    if not isinstance(document, dict):
        raise SbomError("SBOM must be a JSON object")
    if document.get("bomFormat") != "CycloneDX":
        raise SbomError("only CycloneDX SBOMs are supported (bomFormat != 'CycloneDX')")
    return document


def components_of(document: dict[str, Any]) -> list[Component]:
    """Flatten the component tree of a CycloneDX document."""
    components: list[Component] = []
    _walk(document.get("components", []), components)
    return components


def _walk(entries: Any, sink: list[Component]) -> None:
    if not isinstance(entries, list):
        return
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if entry.get("type") in INCLUDED_COMPONENT_TYPES:
            sink.append(_to_component(entry))
        _walk(entry.get("components", []), sink)


def _to_component(entry: dict[str, Any]) -> Component:
    return Component(
        name=str(entry.get("name", "")),
        type=str(entry.get("type", "")),
        version=str(entry.get("version", "")),
        purl=str(entry.get("purl", "")),
        license_expression=_license_expression(entry),
        copyright=str(entry.get("copyright", "")),
        homepage=_homepage(entry),
    )


def _license_expression(entry: dict[str, Any]) -> str:
    """CycloneDX allows several shapes; reduce them to one SPDX expression.

    ``[{"expression": "MIT OR Apache-2.0"}]`` is taken as-is, while a list of
    ``{"license": {"id": ...}}`` entries is joined with ``OR``: the license
    array is a *license choice* in CycloneDX (dual-licensed components are
    the common case — Maven POMs list alternative licenses exactly this
    way). Cumulative licensing (AND) is inexpressible as a list and belongs
    in an SPDX ``expression`` — so a list is never AND. Where a producer
    wrongly emits cumulative licenses as separate entries, the curation
    mechanism corrects the data rather than the interpretation.
    """
    licenses = entry.get("licenses")
    if not isinstance(licenses, list):
        return ""
    ids: list[str] = []
    for item in licenses:
        if not isinstance(item, dict):
            continue
        if expression := item.get("expression"):
            return str(expression)
        license_entry = item.get("license")
        if isinstance(license_entry, dict):
            value = license_entry.get("id") or license_entry.get("name")
            if value:
                ids.append(str(value))
    if not ids:
        return ""
    if len(ids) == 1:
        return ids[0]
    # Sorted so a reordered SBOM array — same licenses, other order —
    # yields the same expression and does not invalidate decisions.
    return " OR ".join(f"({i})" if " " in i else i for i in sorted(ids))


def _homepage(entry: dict[str, Any]) -> str:
    references = entry.get("externalReferences")
    if not isinstance(references, list):
        return ""
    for reference in references:
        if isinstance(reference, dict) and reference.get("type") in {"website", "distribution"}:
            return str(reference.get("url", ""))
    return ""
