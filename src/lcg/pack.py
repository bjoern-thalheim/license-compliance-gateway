"""Step 6 of the pipeline: write the shippable compliance package."""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, PackageLoader, select_autoescape

from lcg import collect
from lcg.config import load_curations, load_decisions, load_policy
from lcg.evaluate import evaluate
from lcg.license_name_aliases import load_aliases
from lcg.models import ComplianceReport, Finding, FindingCode, Policy, ResolvedComponent, Severity
from lcg.resolve import resolve
from lcg.sbom import INCLUDED_COMPONENT_TYPES, components_of, load_sbom, parse_document
from lcg.version import __version__

_ENV = Environment(
    loader=PackageLoader("lcg", "templates"),
    # The templates are named *.html.j2 / *.md.j2 — "html" alone never
    # matches them, so without "html.j2" here nothing was ever escaped.
    autoescape=select_autoescape(["html", "html.j2"]),
    trim_blocks=True,
    lstrip_blocks=True,
)


@dataclass(slots=True)
class PackInputs:
    """Everything the generator reads."""

    sbom: Path
    policy: Path
    decisions: Path | None = None
    license_texts: Path | None = None
    notices: Path | None = None
    license_aliases: Path | None = None
    source_code: Path | None = None
    curations: Path | None = None


@dataclass(slots=True)
class PackResult:
    report: ComplianceReport
    output_dir: Path
    files: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.report.passed


def build_package(inputs: PackInputs, output_dir: Path) -> PackResult:
    """Run the whole pipeline and write the package to ``output_dir``."""
    document, sbom_sha256 = load_sbom(inputs.sbom)
    policy = load_policy(inputs.policy)
    decisions = load_decisions(inputs.decisions)
    curations = load_curations(inputs.curations)
    return _build(
        document=document,
        sbom_bytes=inputs.sbom.read_bytes(),
        sbom_sha256=sbom_sha256,
        policy=policy,
        decisions_source=decisions,
        curations_source=curations,
        license_texts=inputs.license_texts,
        notices=inputs.notices,
        license_aliases=load_aliases(inputs.license_aliases) if inputs.license_aliases else {},
        source_code=inputs.source_code,
        output_dir=output_dir,
    )


def build_package_from_data(
    sbom_document: Any,
    policy: Policy,
    decisions_source: list[Any],
    output_dir: Path,
    license_aliases: dict[str, str] | None = None,
    curations_source: list[Any] | None = None,
) -> PackResult:
    """Same pipeline for in-memory input (used by the HTTP service)."""
    document = parse_document(sbom_document)
    sbom_bytes = json.dumps(document, indent=2, sort_keys=True).encode("utf-8")
    return _build(
        document=document,
        sbom_bytes=sbom_bytes,
        sbom_sha256=hashlib.sha256(sbom_bytes).hexdigest(),
        policy=policy,
        decisions_source=decisions_source,
        curations_source=curations_source or [],
        license_texts=None,
        notices=None,
        license_aliases=license_aliases or {},
        source_code=None,
        output_dir=output_dir,
    )


def _build(
    document: dict[str, Any],
    sbom_bytes: bytes,
    sbom_sha256: str,
    policy: Policy,
    decisions_source: list[Any],
    curations_source: list[Any],
    license_texts: Path | None,
    notices: Path | None,
    license_aliases: dict[str, str],
    source_code: Path | None,
    output_dir: Path,
) -> PackResult:
    components = components_of(document)
    resolved = resolve(components, list(decisions_source), license_aliases, list(curations_source))
    report = evaluate(resolved, policy, sbom_sha256=sbom_sha256, aliases=license_aliases)

    texts = _gather_license_texts(resolved, policy, license_texts, report)
    attributions = _gather_attributions(resolved, policy, notices, report)
    sources = _collect_sources(resolved, policy, source_code, report)

    # Every input is staged before the output directory is touched: a build
    # that fails on broken input must leave a previously generated package
    # intact, and inputs linking into the output directory survive the
    # cleanup of earlier build results.
    staging = Path(tempfile.mkdtemp(prefix="lcg-sources-"))
    try:
        # Content is staged with default permissions so the builder can
        # always read it back — the input might be readable only through
        # group or other bits, a shape that would lock out the new owner.
        staged: dict[str, Path] = {}
        for name, source in sorted(sources.items()):
            shutil.copyfile(source, staging / name)
            staged[name] = staging / name

        output_dir.mkdir(parents=True, exist_ok=True)
        # Artifacts of an earlier build must not linger in the package
        # unlisted in the manifest. The previous manifest is the only
        # reliable record of what was generated (anything else may be user
        # input, which must never be deleted — input directories are spared
        # either way).
        input_dirs = [p for p in (license_texts, notices, source_code) if p is not None]
        _clean_previous_outputs(output_dir, input_dirs)
        (output_dir / "licenses").mkdir(exist_ok=True)

        written: list[str] = [
            _write(output_dir, "sbom.cdx.json", sbom_bytes.decode("utf-8")),
            _write(
                output_dir,
                "sbom.enriched.cdx.json",
                json.dumps(_enrich(document, resolved, report), indent=2) + "\n",
            ),
        ]
        for file_name, text in sorted(texts.items()):
            written.append(_write(output_dir, f"licenses/{file_name}", text))
        for name, source in sorted(staged.items()):
            target = output_dir / "sources" / name
            target.parent.mkdir(exist_ok=True)
            if target.is_symlink() or target.exists():
                # Copying onto a link would write through it, outside the
                # package; copying onto a read-only file would fail. The
                # content is already staged, so replacing is safe.
                target.unlink()
            # Package files uniformly follow the builder's umask, exactly
            # like the reports and license texts: the package is meant for
            # distribution, and the builder controls access via the umask
            # and the permissions of the package directory itself.
            shutil.copyfile(source, target)
            written.append(f"sources/{name}")
        written.append(
            _write(
                output_dir,
                "THIRD-PARTY-NOTICES.md",
                _render("notices.md.j2", report=report, attributions=attributions),
            )
        )
        written.append(
            _write(output_dir, "decisions.md", _render("decisions.md.j2", report=report))
        )
        written.append(
            _write(output_dir, "compliance-report.json", report.model_dump_json(indent=2) + "\n")
        )
        written.append(
            _write(
                output_dir,
                "compliance-report.html",
                _render("report.html.j2", report=report, attributions=attributions),
            )
        )
        written.append(
            _write(
                output_dir,
                "manifest.json",
                json.dumps(_manifest(output_dir, written, report), indent=2) + "\n",
            )
        )
        return PackResult(report=report, output_dir=output_dir, files=sorted(written))
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def _collect_sources(
    resolved: list[ResolvedComponent],
    policy: Policy,
    source_code: Path | None,
    report: ComplianceReport,
) -> dict[str, Path]:
    """Source artifacts of whitelisted components, flattened to file names.

    Copyleft licenses obligate the distributor to offer the corresponding
    source; artifacts declared via ``sources`` in ``allowed_components`` are
    copied into the package, a missing artifact is an error.
    """
    collected: dict[str, Path] = {}
    for item in resolved:
        # Union over every matching rule: a broad wildcard without sources
        # must not hide a narrower rule that declares them.
        matching = [r for r in policy.allowed_components if r.matches(item.component)]
        for artifact in (a for rule in matching for a in rule.sources):
            name = Path(artifact).name
            if name in collected:
                continue
            source = source_code / name if source_code else None
            if source is None or not source.is_file():
                report.findings.append(
                    Finding(
                        code=FindingCode.SOURCE_MISSING,
                        severity=Severity.ERROR,
                        component=item.component.key,
                        message=(
                            f"Source artifact {name!r} required for "
                            f"{item.component.display} is missing."
                        ),
                        hint="Put it into the --source-code-dir directory.",
                    )
                )
                continue
            collected[name] = source
    return collected


def _gather_license_texts(
    resolved: list[ResolvedComponent],
    policy: Policy,
    texts_dir: Path | None,
    report: ComplianceReport,
) -> dict[str, str]:
    texts: dict[str, str] = {}
    for item in resolved:
        if item.ignore_rule is not None:
            # Deferred components are out of the evaluation entirely: no
            # license text is collected for them, and none is required.
            continue
        for license_id in item.effective_licenses:
            rule = policy.license_rule(license_id)
            if rule is not None and not rule.requires_license_text:
                continue
            text, ext = collect.find_license_text(license_id, item, texts_dir)
            if text:
                texts[f"{collect.safe_name(license_id)}{ext}"] = text
            elif policy.require_license_texts:
                report.findings.append(
                    Finding(
                        code=FindingCode.LICENSE_TEXT_MISSING,
                        severity=Severity.ERROR,
                        component=item.component.key,
                        message=f"No license text available for {license_id}.",
                        hint="Put the text into the license-texts directory.",
                    )
                )
    return texts


def _gather_attributions(
    resolved: list[ResolvedComponent],
    policy: Policy,
    notices_dir: Path | None,
    report: ComplianceReport,
) -> dict[str, str]:
    attributions: dict[str, str] = {}
    for item in resolved:
        if item.ignore_rule is not None:
            continue
        attribution = collect.find_attribution(item, notices_dir)
        if attribution:
            attributions[item.component.key] = attribution
            continue
        needs_notice = any(
            (rule := policy.license_rule(license_id)) is not None and rule.requires_notice
            for license_id in item.effective_licenses
        )
        if policy.require_attributions and needs_notice:
            report.findings.append(
                Finding(
                    code=FindingCode.ATTRIBUTION_MISSING,
                    severity=Severity.WARNING,
                    component=item.component.key,
                    message=f"No attribution found for {item.component.display}.",
                    hint="Add a copyright to the SBOM or a file in the notices directory.",
                )
            )
    return attributions


def _enrich(
    document: dict[str, Any], resolved: list[ResolvedComponent], report: ComplianceReport
) -> dict[str, Any]:
    """Annotate the SBOM with the effective licenses and decision references."""
    by_key = {item.component.key: item for item in resolved}
    enriched: dict[str, Any] = json.loads(json.dumps(document))
    for entry in _iter_components(enriched.get("components", [])):
        if entry.get("type") not in INCLUDED_COMPONENT_TYPES:
            # Not part of the evaluation; annotating it with a same-named
            # library's licenses would be misattribution.
            continue
        key = entry.get("purl") or f"{entry.get('name', '')}@{entry.get('version', '')}".rstrip("@")
        item = by_key.get(key) or by_key.get(str(entry.get("name", "")))
        if item is None:
            continue
        properties = entry.setdefault("properties", [])
        properties.append(
            {"name": "lcg:effective-licenses", "value": " AND ".join(item.effective_licenses)}
        )
        if item.ignore_rule is not None:
            rule = item.ignore_rule
            criteria = " ".join(
                part
                for part in (rule.match, f"license:{rule.license}" if rule.license else "")
                if part
            )
            properties.append({"name": "lcg:ignored", "value": criteria})
            properties.append({"name": "lcg:ignore-justification", "value": rule.justification})
        if item.curation is not None:
            properties.append({"name": "lcg:curation", "value": item.curation.license})
            properties.append(
                {"name": "lcg:curation-justification", "value": item.curation.justification}
            )
        if item.decision is not None:
            properties.append({"name": "lcg:decision", "value": item.decision.chosen})
            if item.decision.rationale:
                properties.append(
                    {"name": "lcg:decision-rationale", "value": item.decision.rationale}
                )
        for application in report.open_items:
            # Exact tuple comparison: the libraries were copied from precisely
            # these fields, so a rule matching one version must not annotate
            # same-named siblings of other versions.
            libs = {(lib.name, lib.version, lib.purl) for lib in application.libraries}
            if (item.component.name, item.component.version, item.component.purl) not in libs:
                continue
            # JSON-encoded arrays: a task containing a semicolon must stay
            # distinguishable from two tasks, and the note/match selector
            # belong to the record.
            properties.append({"name": "lcg:open-items-match", "value": application.match})
            properties.append({"name": "lcg:open-items", "value": json.dumps(application.open)})
            if application.done:
                properties.append(
                    {"name": "lcg:open-items-done", "value": json.dumps(application.done)}
                )
            if application.note:
                properties.append({"name": "lcg:open-items-note", "value": application.note})
    return enriched


def _iter_components(entries: Any) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    if not isinstance(entries, list):
        return found
    for entry in entries:
        if isinstance(entry, dict):
            found.append(entry)
            found.extend(_iter_components(entry.get("components", [])))
    return found


def _manifest(output_dir: Path, files: list[str], report: ComplianceReport) -> dict[str, Any]:
    """The evidence: hashes of every file plus the versions that produced them."""
    return {
        "tool": "license-compliance-gateway",
        "tool_version": __version__,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "policy": {"name": report.policy_name, "version": report.policy_version},
        "sbom_sha256": report.sbom_sha256,
        "result": "passed" if report.passed else "failed",
        "error_count": len(report.errors),
        "warning_count": len(report.warnings),
        "files": {
            name: hashlib.sha256((output_dir / name).read_bytes()).hexdigest()
            for name in sorted(files)
        },
    }


def _render(template: str, **context: Any) -> str:
    return _ENV.get_template(template).render(**context)


def _clean_previous_outputs(output_dir: Path, input_dirs: list[Path]) -> None:
    """Remove files a previous build wrote, as recorded in its manifest.

    User input files are never deleted, even when a previous build listed
    them — their location inside an input directory marks them as source
    material, not as generated output.
    """
    manifest_path = output_dir / "manifest.json"
    if not manifest_path.is_file():
        return
    try:
        previous = json.loads(manifest_path.read_text(encoding="utf-8")).get("files", {})
    except (OSError, json.JSONDecodeError):
        return
    for relative in previous:
        target = output_dir / relative
        if not _is_within(target, output_dir):
            continue
        if any(_is_within(target, inp) for inp in input_dirs):
            continue
        if target.is_file() or target.is_symlink():
            target.unlink()


def _is_within(path: Path, ancestor: Path) -> bool:
    try:
        path.resolve().relative_to(ancestor.resolve())
        return True
    except ValueError:
        return False


def _write(output_dir: Path, relative_path: str, content: str) -> str:
    path = output_dir / relative_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return relative_path
