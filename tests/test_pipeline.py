from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from lcg import licenses
from lcg.evaluate import evaluate
from lcg.models import Component, Curation, Decision, FindingCode, LicenseRule, Policy, Severity
from lcg.pack import PackInputs, build_package
from lcg.resolve import resolve
from lcg.sbom import components_of


def _decision(**overrides: Any) -> Decision:
    base: dict[str, Any] = {
        "component": "pkg:pypi/dual-licensed-lib@2.1.0",
        "expression": "MIT OR Apache-2.0",
        "chosen": "MIT",
        "rationale": "Ausreichend für proprietäre Auslieferung.",
        "decided_by": "test",
    }
    return Decision.model_validate(base | overrides)


def test_components_are_parsed(example_sbom: dict[str, Any]) -> None:
    components = components_of(example_sbom)
    assert [c.name for c in components] == [
        "simple-lib",
        "dual-licensed-lib",
        "combined-lib",
        "legacy-lib",
    ]
    assert components[2].license_expression == "MIT AND BSD-3-Clause"


def _typed_entry(type_value: str | None, name: str) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "name": name,
        "version": "1.0.0",
        "licenses": [{"license": {"id": "MIT"}}],
    }
    if type_value is not None:
        entry["type"] = type_value
    return entry


def test_library_entries_are_kept() -> None:
    document = {"components": [_typed_entry("library", "a-lib")]}
    components = components_of(document)
    assert [c.name for c in components] == ["a-lib"]
    assert components[0].type == "library"


def test_non_library_types_are_filtered() -> None:
    document = {
        "components": [
            _typed_entry("library", "a-lib"),
            _typed_entry("file", "a-file.jar"),
            _typed_entry("operating-system", "distroless"),
            _typed_entry("application", "the-app"),
            _typed_entry("framework", "a-framework"),
        ]
    }
    assert [c.name for c in components_of(document)] == ["a-lib"]


def test_entries_without_type_are_filtered() -> None:
    document = {
        "components": [
            _typed_entry("library", "a-lib"),
            _typed_entry(None, "typeless"),
        ]
    }
    assert [c.name for c in components_of(document)] == ["a-lib"]


def test_aliased_token_inside_conjunction_resolves(aliases: dict[str, str]) -> None:
    document = {
        "components": [
            {
                "type": "library",
                "name": "HdrHistogram",
                "version": "2.2.2",
                "licenses": [
                    {"license": {"id": "BSD-2-Clause"}},
                    {"license": {"name": "http://creativecommons.org/publicdomain/zero/1.0/"}},
                ],
            }
        ]
    }
    [item] = resolve(components_of(document), [], aliases)
    # CycloneDX license arrays are a license choice (OR) — HdrHistogram is
    # dual-licensed, so a documented decision is required; the aliased URL
    # token inside the array still resolves.
    assert item.normalized_expression == "BSD-2-Clause OR CC0-1.0"
    assert item.effective_licenses == []
    assert item.needs_decision


def test_choice_without_decision_is_an_error(
    example_sbom: dict[str, Any], example_policy: Policy
) -> None:
    resolved = resolve(components_of(example_sbom), [])
    report = evaluate(resolved, example_policy)
    codes = {f.code for f in report.findings}
    assert FindingCode.DECISION_REQUIRED in codes
    assert not report.passed


def test_decision_resolves_the_choice(example_sbom: dict[str, Any], example_policy: Policy) -> None:
    resolved = resolve(components_of(example_sbom), [_decision()])
    report = evaluate(resolved, example_policy)
    dual = next(i for i in report.components if i.component.name == "dual-licensed-lib")
    assert dual.effective_licenses == ["MIT"]
    assert not [f for f in report.findings if f.code is FindingCode.DECISION_REQUIRED]


def test_stale_decision_is_detected(example_policy: Policy) -> None:
    component = Component(
        name="dual-licensed-lib",
        version="2.1.0",
        purl="pkg:pypi/dual-licensed-lib@2.1.0",
        license_expression="MIT OR BSD-3-Clause",
    )
    resolved = resolve([component], [_decision()])
    report = evaluate(resolved, example_policy)
    assert FindingCode.DECISION_STALE in {f.code for f in report.findings}


def test_choice_outside_the_expression_is_rejected(example_policy: Policy) -> None:
    component = Component(
        name="dual-licensed-lib",
        version="2.1.0",
        purl="pkg:pypi/dual-licensed-lib@2.1.0",
        license_expression="MIT OR Apache-2.0",
    )
    resolved = resolve([component], [_decision(chosen="ISC", expression="")])
    report = evaluate(resolved, example_policy)
    assert FindingCode.DECISION_INVALID_CHOICE in {f.code for f in report.findings}


def test_denied_license_beats_whitelist() -> None:
    policy = Policy(
        allowed_licenses=[LicenseRule(id="AGPL-3.0-only")],
        denied_licenses=["AGPL-3.0-only"],
        require_license_texts=False,
    )
    component = Component(name="copyleft-lib", version="1.0", license_expression="AGPL-3.0-only")
    report = evaluate(resolve([component], []), policy)
    assert FindingCode.LICENSE_DENIED in {f.code for f in report.findings}


def test_copyleft_passes_when_whitelisted() -> None:
    policy = Policy(
        allowed_licenses=[LicenseRule(id="GPL-3.0-only")],
        require_license_texts=False,
    )
    component = Component(name="copyleft-lib", version="1.0", license_expression="GPL-3.0-only")
    report = evaluate(resolve([component], []), policy)
    assert report.passed


def test_component_allowance_skips_license_checks() -> None:
    policy = Policy.model_validate(
        {
            "allowed_licenses": [],
            "allowed_components": [{"match": "pkg:npm/@acme/*", "note": "Interner Code"}],
        }
    )
    component = Component(
        name="widget",
        version="1.0",
        purl="pkg:npm/@acme/widget@1.0",
        license_expression="Proprietary",
    )
    report = evaluate(resolve([component], []), policy)
    assert report.passed


def test_decision_with_alias_spelling_is_accepted(aliases: dict[str, str]) -> None:
    component = Component(name="alias-lib", version="1.0", license_expression="MIT OR apache2")
    decision = Decision(
        component="alias-lib@1.0",
        expression="MIT OR apache2",
        chosen="apache2",
        rationale="Wahl dokumentiert.",
        decided_by="test",
    )
    policy = Policy(
        allowed_licenses=[LicenseRule(id="MIT"), LicenseRule(id="Apache-2.0")],
        require_license_texts=False,
        require_attributions=False,
    )
    report = evaluate(resolve([component], [decision], aliases), policy, aliases=aliases)
    assert report.passed, [f.message for f in report.findings]


def test_missing_license_severity_is_configurable() -> None:
    component = Component(name="mystery", version="1.0")
    strict = evaluate(resolve([component], []), Policy(require_license_texts=False))
    lenient = evaluate(
        resolve([component], []),
        Policy(unknown_license_severity=Severity.WARNING, require_license_texts=False),
    )
    assert not strict.passed
    assert lenient.passed
    assert FindingCode.LICENSE_MISSING in {f.code for f in lenient.findings}


def test_enriched_sbom_does_not_annotate_excluded_types(tmp_path: Path) -> None:
    # An application entry sharing the library's name must not inherit the
    # library's licenses: it never entered the evaluation. Regression test
    # for the name fallback in pack._enrich.
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "widgets",
                "licenses": [{"license": {"id": "MIT"}}],
            },
            {"type": "application", "name": "widgets"},
            {"type": "file", "name": "widgets"},
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\n"
        "version: '1'\n"
        "allowed_licenses:\n"
        "  - id: MIT\n"
        "require_license_texts: false\n"
        "require_attributions: false\n",
        encoding="utf-8",
    )
    result = build_package(
        PackInputs(sbom=sbom, policy=policy),
        tmp_path / "compliance",
    )
    enriched = json.loads((result.output_dir / "sbom.enriched.cdx.json").read_text("utf-8"))
    by_type = {entry["type"]: entry for entry in enriched["components"]}
    annotated = {p["name"] for p in by_type["library"].get("properties", [])}
    assert "lcg:effective-licenses" in annotated
    for excluded in ("application", "file"):
        assert "properties" not in by_type[excluded] or not any(
            p["name"].startswith("lcg:") for p in by_type[excluded]["properties"]
        )


def _gpl_setup(tmp_path: Path) -> tuple[Path, Path]:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "alternatives",
                "version": "1.33-6.1.hum1",
                "purl": "pkg:rpm/redhat/alternatives@1.33-6.1.hum1",
                "licenses": [{"license": {"id": "GPL-2.0-only"}}],
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\n"
        "version: '1'\n"
        "allowed_licenses: []\n"
        "allowed_components:\n"
        "  - match: pkg:rpm/redhat/alternatives@1.33-6.1.hum1\n"
        "    note: Mere aggregation.\n"
        "    sources: [chkconfig-1.33-6.1.hum1.src.rpm]\n"
        "require_license_texts: false\n"
        "require_attributions: false\n",
        encoding="utf-8",
    )
    return sbom, policy


def test_declared_source_artifact_is_copied(tmp_path: Path) -> None:
    sbom, policy = _gpl_setup(tmp_path)
    source_dir = tmp_path / "source-code"
    source_dir.mkdir()
    (source_dir / "chkconfig-1.33-6.1.hum1.src.rpm").write_bytes(b"fake-rpm")
    result = build_package(
        PackInputs(sbom=sbom, policy=policy, source_code=source_dir),
        tmp_path / "compliance",
    )
    assert "sources/chkconfig-1.33-6.1.hum1.src.rpm" in result.files
    assert (
        result.output_dir / "sources" / "chkconfig-1.33-6.1.hum1.src.rpm"
    ).read_bytes() == b"fake-rpm"
    assert FindingCode.SOURCE_MISSING not in {f.code for f in result.report.findings}
    assert result.passed


def test_missing_source_artifact_is_an_error(tmp_path: Path) -> None:
    sbom, policy = _gpl_setup(tmp_path)
    source_dir = tmp_path / "source-code"
    source_dir.mkdir()
    result = build_package(
        PackInputs(sbom=sbom, policy=policy, source_code=source_dir),
        tmp_path / "compliance",
    )
    missing = [f for f in result.report.findings if f.code == FindingCode.SOURCE_MISSING]
    assert missing and missing[0].severity == Severity.ERROR
    assert not result.passed


def test_declared_sources_without_source_code_dir_is_an_error(tmp_path: Path) -> None:
    sbom, policy = _gpl_setup(tmp_path)
    result = build_package(
        PackInputs(sbom=sbom, policy=policy),
        tmp_path / "compliance",
    )
    assert FindingCode.SOURCE_MISSING in {f.code for f in result.report.findings}


def test_wildcard_rule_does_not_hide_declared_sources(tmp_path: Path) -> None:
    sbom, policy = _gpl_setup(tmp_path)
    text = policy.read_text("utf-8")
    # A broad wildcard without sources, listed BEFORE the specific rule.
    policy.write_text(
        text.replace(
            "allowed_components:\n",
            "allowed_components:\n  - match: pkg:rpm/redhat/*\n    note: breit\n",
        ),
        encoding="utf-8",
    )
    source_dir = tmp_path / "source-code"
    source_dir.mkdir()
    result = build_package(
        PackInputs(sbom=sbom, policy=policy, source_code=source_dir),
        tmp_path / "compliance",
    )
    assert FindingCode.SOURCE_MISSING in {f.code for f in result.report.findings}


def test_source_rule_matches_name_at_version_with_purl(tmp_path: Path) -> None:
    sbom, policy = _gpl_setup(tmp_path)
    policy.write_text(
        policy.read_text("utf-8").replace(
            "match: pkg:rpm/redhat/alternatives@1.33-6.1.hum1",
            "match: alternatives@1.33-6.1.hum1",
        ),
        encoding="utf-8",
    )
    source_dir = tmp_path / "source-code"
    source_dir.mkdir()
    (source_dir / "chkconfig-1.33-6.1.hum1.src.rpm").write_bytes(b"x")
    result = build_package(
        PackInputs(sbom=sbom, policy=policy, source_code=source_dir),
        tmp_path / "compliance",
    )
    assert result.passed, [f.message for f in result.report.findings]


def test_rebuild_removes_stale_source_artifacts(tmp_path: Path) -> None:
    sbom, policy = _gpl_setup(tmp_path)
    source_dir = tmp_path / "source-code"
    source_dir.mkdir()
    (source_dir / "chkconfig-1.33-6.1.hum1.src.rpm").write_bytes(b"x")
    output = tmp_path / "compliance"
    build_package(PackInputs(sbom=sbom, policy=policy, source_code=source_dir), output)
    # Policy ändert sich: keine sources mehr deklariert.
    policy.write_text(
        policy.read_text("utf-8").replace("    sources: [chkconfig-1.33-6.1.hum1.src.rpm]\n", ""),
        encoding="utf-8",
    )
    result = build_package(PackInputs(sbom=sbom, policy=policy, source_code=source_dir), output)
    assert not (output / "sources" / "chkconfig-1.33-6.1.hum1.src.rpm").exists()
    assert not any(f.startswith("sources/") for f in result.files)


def test_source_dir_inside_output_is_not_wiped(tmp_path: Path) -> None:
    sbom, policy = _gpl_setup(tmp_path)
    output = tmp_path / "compliance"
    source_dir = output / "sources"
    source_dir.mkdir(parents=True)
    (source_dir / "chkconfig-1.33-6.1.hum1.src.rpm").write_bytes(b"x")
    result = build_package(PackInputs(sbom=sbom, policy=policy, source_code=source_dir), output)
    assert result.passed, [f.message for f in result.report.findings]
    assert (output / "sources" / "chkconfig-1.33-6.1.hum1.src.rpm").read_bytes() == b"x"


def test_version_specific_decision_beats_name_only_with_purl(tmp_path: Path) -> None:
    component = Component(
        name="alib",
        version="2.0",
        purl="pkg:maven/acme/alib@2.0",
        license_expression="MIT OR Apache-2.0",
    )
    decisions = [
        Decision(component="alib", expression="MIT OR Apache-2.0", chosen="MIT"),
        Decision(component="alib@2.0", expression="MIT OR Apache-2.0", chosen="Apache-2.0"),
    ]
    resolved = resolve([component], decisions)
    assert resolved[0].effective_licenses == ["Apache-2.0"]


def test_rebuild_cleans_stale_artifacts_despite_overlapping_input(tmp_path: Path) -> None:
    sbom, policy = _gpl_setup(tmp_path)
    output = tmp_path / "compliance"
    source_dir = output / "sources"
    source_dir.mkdir(parents=True)
    (source_dir / "chkconfig-1.33-6.1.hum1.src.rpm").write_bytes(b"x")
    inputs = PackInputs(sbom=sbom, policy=policy, source_code=source_dir)
    build_package(inputs, output)
    # Veraltetes Artefakt eines früheren Builds — der nächste Build muss es
    # über das Manifest entfernen, obwohl das Input-Verzeichnis überlappt.
    stale = output / "licenses" / "MIT.txt"
    stale.write_text("stale", encoding="utf-8")
    # simuliere: es war Teil des ersten Builds
    import json as _json

    manifest = _json.loads((output / "manifest.json").read_text("utf-8"))
    manifest["files"]["licenses/MIT.txt"] = "0" * 64
    (output / "manifest.json").write_text(_json.dumps(manifest), encoding="utf-8")
    build_package(inputs, output)
    assert not stale.exists()
    # Input selbst bleibt immer erhalten
    assert (source_dir / "chkconfig-1.33-6.1.hum1.src.rpm").exists()


def test_in_place_symlink_is_replaced_by_real_content(tmp_path: Path) -> None:
    sbom, policy = _gpl_setup(tmp_path)
    output = tmp_path / "compliance"
    source_dir = output / "sources"
    source_dir.mkdir(parents=True)
    outside = tmp_path / "real.rpm"
    outside.write_bytes(b"real-content")
    (source_dir / "chkconfig-1.33-6.1.hum1.src.rpm").symlink_to(outside)
    result = build_package(PackInputs(sbom=sbom, policy=policy, source_code=source_dir), output)
    target = output / "sources" / "chkconfig-1.33-6.1.hum1.src.rpm"
    assert not target.is_symlink()
    assert target.read_bytes() == b"real-content"
    assert result.passed


def test_input_linking_to_previous_output_survives_rebuild(tmp_path: Path) -> None:
    sbom, policy = _gpl_setup(tmp_path)
    output = tmp_path / "compliance"
    input_dir = tmp_path / "srpms"
    input_dir.mkdir()
    (input_dir / "chkconfig-1.33-6.1.hum1.src.rpm").write_bytes(b"x")
    inputs = PackInputs(sbom=sbom, policy=policy, source_code=input_dir)
    build_package(inputs, output)
    # Kaputtes Nutzer-Setup: der Input wird durch einen Symlink auf das
    # Build-Ergebnis ersetzt. Der Inhalt wird vor dem Cleanup gestaged,
    # deshalb baut das Paket trotzdem korrekt.
    (input_dir / "chkconfig-1.33-6.1.hum1.src.rpm").unlink()
    (input_dir / "chkconfig-1.33-6.1.hum1.src.rpm").symlink_to(
        output / "sources" / "chkconfig-1.33-6.1.hum1.src.rpm"
    )
    result = build_package(inputs, output)
    assert result.passed, [f.message for f in result.report.findings]
    assert (output / "sources" / "chkconfig-1.33-6.1.hum1.src.rpm").read_bytes() == b"x"


def test_failed_rebuild_leaves_previous_package_intact(tmp_path: Path) -> None:
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [
                    {
                        "type": "library",
                        "name": "alib",
                        "version": "1.0",
                        "licenses": [{"license": {"id": "MIT"}}],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\nversion: '1'\nallowed_licenses:\n  - id: MIT\n"
        "require_license_texts: true\nrequire_attributions: false\n",
        encoding="utf-8",
    )
    texts_dir = tmp_path / "license-texts"
    texts_dir.mkdir()
    (texts_dir / "MIT.txt").write_text("MIT text", encoding="utf-8")
    output = tmp_path / "compliance"
    inputs = PackInputs(sbom=sbom, policy=policy, license_texts=texts_dir)
    build_package(inputs, output)
    manifest_before = (output / "manifest.json").read_bytes()
    # Kaputter Input: unleserbarer Lizenztext — der Rebuild wirft, aber das
    # alte Paket muss unangetastet bleiben.
    (texts_dir / "MIT.txt").chmod(0o000)
    try:
        build_package(inputs, output)
        raise AssertionError("erwartete einen Fehler beim Lesen des Lizenztexts")
    except PermissionError:
        pass
    assert (output / "manifest.json").read_bytes() == manifest_before
    assert (output / "licenses" / "MIT.txt").read_text(encoding="utf-8") == "MIT text"


def test_read_only_in_place_artifact_is_replaced_on_rebuild(tmp_path: Path) -> None:
    sbom, policy = _gpl_setup(tmp_path)
    output = tmp_path / "compliance"
    source_dir = output / "sources"
    source_dir.mkdir(parents=True)
    artifact = source_dir / "chkconfig-1.33-6.1.hum1.src.rpm"
    artifact.write_bytes(b"x")
    inputs = PackInputs(sbom=sbom, policy=policy, source_code=source_dir)
    build_package(inputs, output)
    artifact.chmod(0o444)
    result = build_package(inputs, output)
    assert result.passed, [f.message for f in result.report.findings]
    assert artifact.read_bytes() == b"x"


def test_source_artifact_is_owner_readable_in_package(tmp_path: Path) -> None:
    sbom, policy = _gpl_setup(tmp_path)
    source_dir = tmp_path / "source-code"
    source_dir.mkdir()
    artifact = source_dir / "chkconfig-1.33-6.1.hum1.src.rpm"
    artifact.write_bytes(b"x")
    artifact.chmod(0o600)
    output = tmp_path / "compliance"
    build_package(PackInputs(sbom=sbom, policy=policy, source_code=source_dir), output)
    packaged = output / "sources" / "chkconfig-1.33-6.1.hum1.src.rpm"
    # Paketdateien folgen einheitlich dem Umask des Builders; der Owner muss
    # sie in jedem Fall lesen können, sonst scheitert bereits das Hashing.
    assert packaged.stat().st_mode & 0o400
    assert packaged.read_bytes() == b"x"


def test_curation_fills_missing_license(tmp_path: Path) -> None:
    component = Component(
        name="antlr", version="2.7.7", purl="pkg:maven/antlr/antlr@2.7.7", license_expression=""
    )
    curations = [
        Curation(match="pkg:maven/antlr/antlr@2.7.7", license="BSD-3-Clause", justification="POM")
    ]
    resolved = resolve([component], [], curations=curations)
    assert resolved[0].effective_licenses == ["BSD-3-Clause"]
    assert resolved[0].curation is not None
    assert resolved[0].normalized_expression == "BSD-3-Clause"


def test_curation_overrides_wrong_sbom_license(tmp_path: Path) -> None:
    component = Component(
        name="hdr",
        version="2.2.2",
        license_expression="BSD-2-Clause AND CC0-1.0",
    )
    curations = [Curation(match="hdr", license="BSD-2-Clause", justification="LICENSE.txt")]
    resolved = resolve([component], [], curations=curations)
    assert resolved[0].effective_licenses == ["BSD-2-Clause"]


def test_curation_requires_justification() -> None:
    with pytest.raises(ValidationError):
        Curation(match="x", license="MIT", justification="")


def test_curation_rejects_blank_license() -> None:
    with pytest.raises(ValidationError):
        Curation(match="x", license="", justification="j")
    with pytest.raises(ValidationError):
        Curation(match="x", license="  ", justification="j")


def test_most_specific_curation_wins() -> None:
    component = Component(
        name="antlr", version="2.7.7", purl="pkg:maven/antlr/antlr@2.7.7", license_expression=""
    )
    curations = [
        Curation(match="antlr", license="MIT", justification="grob"),
        Curation(match="antlr@2.7.7", license="BSD-3-Clause", justification="genau"),
    ]
    resolved = resolve([component], [], curations=curations)
    assert resolved[0].effective_licenses == ["BSD-3-Clause"]


def test_uncurated_component_keeps_sbom_license() -> None:
    component = Component(name="x", version="1", license_expression="MIT")
    curations = [Curation(match="other", license="Apache-2.0", justification="j")]
    resolved = resolve([component], [], curations=curations)
    assert resolved[0].effective_licenses == ["MIT"]
    assert resolved[0].curation is None


def test_build_package_writes_all_artifacts(
    tmp_path: Path,
    sbom_path: Path,
    policy_path: Path,
    decisions_path: Path,
    license_texts_path: Path,
    license_aliases_path: Path,
) -> None:
    result = build_package(
        PackInputs(
            sbom=sbom_path,
            policy=policy_path,
            decisions=decisions_path,
            license_texts=license_texts_path,
            license_aliases=license_aliases_path,
        ),
        tmp_path / "compliance",
    )

    expected = {
        "sbom.cdx.json",
        "sbom.enriched.cdx.json",
        "THIRD-PARTY-NOTICES.md",
        "decisions.md",
        "compliance-report.json",
        "compliance-report.html",
        "manifest.json",
        "licenses/MIT.txt",
        "licenses/BSD-3-Clause.txt",
    }
    assert expected <= set(result.files)

    manifest = json.loads((result.output_dir / "manifest.json").read_text("utf-8"))
    assert manifest["sbom_sha256"] == result.report.sbom_sha256
    assert set(manifest["files"]) <= set(result.files)

    notices = (result.output_dir / "THIRD-PARTY-NOTICES.md").read_text("utf-8")
    assert "Copyright (c) 2024 Simple Lib Authors" in notices

    decisions_doc = (result.output_dir / "decisions.md").read_text("utf-8")
    assert "dual-licensed-lib" in decisions_doc

    enriched = json.loads((result.output_dir / "sbom.enriched.cdx.json").read_text("utf-8"))
    dual = next(c for c in enriched["components"] if c["name"] == "dual-licensed-lib")
    assert {"name": "lcg:decision", "value": "MIT"} in dual["properties"]


def test_example_package_reports_missing_attribution(
    tmp_path: Path,
    sbom_path: Path,
    policy_path: Path,
    decisions_path: Path,
    license_texts_path: Path,
    license_aliases_path: Path,
) -> None:
    result = build_package(
        PackInputs(
            sbom=sbom_path,
            policy=policy_path,
            decisions=decisions_path,
            license_texts=license_texts_path,
            license_aliases=license_aliases_path,
        ),
        tmp_path / "compliance",
    )
    codes = {f.code for f in result.report.findings}
    assert codes == {FindingCode.ATTRIBUTION_MISSING}
    assert result.passed


def _ignore_setup(tmp_path: Path) -> tuple[Path, Path]:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "bash",
                "version": "5.3.20-2.hum1",
                "purl": "pkg:rpm/redhat/bash@5.3.20-2.hum1",
                "licenses": [{"license": {"id": "GPL-3.0-or-later"}}],
            },
            {
                "type": "library",
                "name": "simple-lib",
                "version": "1.0.0",
                "purl": "pkg:pypi/simple-lib@1.0.0",
                "licenses": [{"license": {"id": "MIT"}}],
            },
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\n"
        "version: '1'\n"
        "allowed_licenses:\n"
        "  - id: MIT\n"
        "ignored_components:\n"
        "  - match: pkg:rpm/redhat/*\n"
        "    justification: RPM-GPL-Komponenten werden separat geprüft.\n"
        "  - match: pkg:npm/nichts-passendes@*\n"
        "    justification: Regel ohne Treffer.\n"
        "require_license_texts: false\n"
        "require_attributions: false\n",
        encoding="utf-8",
    )
    return sbom, policy


def test_ignored_component_produces_no_findings(tmp_path: Path) -> None:
    sbom, policy = _ignore_setup(tmp_path)
    result = build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    assert result.passed
    bash = next(i for i in result.report.components if i.component.name == "bash")
    assert bash.ignore_rule is not None
    assert bash.ignore_rule.match == "pkg:rpm/redhat/*"
    assert not [f for f in result.report.findings if "bash" in f.component]


def test_ignore_rule_application_is_in_report(tmp_path: Path) -> None:
    sbom, policy = _ignore_setup(tmp_path)
    result = build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    assert len(result.report.ignored) == 2
    rpm_rule = result.report.ignored[0]
    assert rpm_rule.match == "pkg:rpm/redhat/*"
    assert rpm_rule.justification == "RPM-GPL-Komponenten werden separat geprüft."
    assert [(lib.name, lib.version, lib.purl) for lib in rpm_rule.libraries] == [
        ("bash", "5.3.20-2.hum1", "pkg:rpm/redhat/bash@5.3.20-2.hum1")
    ]
    empty_rule = result.report.ignored[1]
    assert empty_rule.libraries == []


def test_html_report_has_ignored_libraries_section(tmp_path: Path) -> None:
    sbom, policy = _ignore_setup(tmp_path)
    result = build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    html = (result.output_dir / "compliance-report.html").read_text("utf-8")
    assert "Ignorierte Libraries" in html
    assert "Ignorier-Regel-Definition" in html
    assert "Ignorier-Regel-Justification" in html
    assert "Alle durch die Regel ignorierten Libraries" in html
    assert "pkg:rpm/redhat/*" in html
    assert "RPM-GPL-Komponenten werden separat geprüft." in html
    assert "bash 5.3.20-2.hum1" in html
    assert "pkg:rpm/redhat/bash@5.3.20-2.hum1" in html
    assert "Keine Libraries betroffen" in html


def test_ignored_component_needs_no_license_text(tmp_path: Path) -> None:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "bash",
                "version": "5.3.20-2.hum1",
                "purl": "pkg:rpm/redhat/bash@5.3.20-2.hum1",
                "licenses": [{"license": {"id": "GPL-3.0-or-later"}}],
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\n"
        "version: '1'\n"
        "allowed_licenses:\n"
        "  - id: GPL-3.0-or-later\n"
        "ignored_components:\n"
        "  - match: pkg:rpm/redhat/*\n"
        "    justification: Zurückgestellt.\n"
        "require_license_texts: true\n",
        encoding="utf-8",
    )
    result = build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    assert FindingCode.LICENSE_TEXT_MISSING not in {f.code for f in result.report.findings}
    assert not list((result.output_dir / "licenses").iterdir())


def test_allowed_component_wins_over_ignore_rule(tmp_path: Path) -> None:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "alternatives",
                "version": "1.33-6.1.hum1",
                "purl": "pkg:rpm/redhat/alternatives@1.33-6.1.hum1",
                "licenses": [{"license": {"id": "GPL-2.0-only"}}],
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\n"
        "version: '1'\n"
        "allowed_licenses: []\n"
        "allowed_components:\n"
        "  - match: pkg:rpm/redhat/alternatives@1.33-6.1.hum1\n"
        "    note: Mere aggregation.\n"
        "    sources: [chkconfig-1.33-6.1.hum1.src.rpm]\n"
        "ignored_components:\n"
        "  - match: pkg:rpm/redhat/*\n"
        "    justification: Zurückgestellt.\n"
        "require_license_texts: false\n",
        encoding="utf-8",
    )
    result = build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    item = result.report.components[0]
    assert item.ignore_rule is None
    # Still treated as allowed: the declared source artifact is enforced.
    assert FindingCode.SOURCE_MISSING in {f.code for f in result.report.findings}
    # And it is not listed as ignored.
    assert result.report.ignored[0].libraries == []


def test_denied_component_wins_over_ignore_rule(tmp_path: Path) -> None:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "bash",
                "version": "5.3.20-2.hum1",
                "purl": "pkg:rpm/redhat/bash@5.3.20-2.hum1",
                "licenses": [{"license": {"id": "GPL-3.0-or-later"}}],
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\n"
        "version: '1'\n"
        "allowed_licenses: []\n"
        "denied_components:\n"
        "  - match: bash\n"
        "    note: Explizites Veto.\n"
        "ignored_components:\n"
        "  - match: pkg:rpm/redhat/*\n"
        "    justification: Zurückgestellt.\n"
        "require_license_texts: false\n",
        encoding="utf-8",
    )
    result = build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    assert FindingCode.COMPONENT_DENIED in {f.code for f in result.report.findings}
    assert result.report.components[0].ignore_rule is None
    assert result.report.ignored[0].libraries == []


def test_overlapping_ignore_rules_list_library_in_each(tmp_path: Path) -> None:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "bash",
                "version": "5.3.20-2.hum1",
                "purl": "pkg:rpm/redhat/bash@5.3.20-2.hum1",
                "licenses": [{"license": {"id": "GPL-3.0-or-later"}}],
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\n"
        "version: '1'\n"
        "allowed_licenses: []\n"
        "ignored_components:\n"
        "  - match: pkg:rpm/redhat/*\n"
        "    justification: Erste Regel.\n"
        "  - match: bash\n"
        "    justification: Zweite Regel, ebenfalls treffend.\n"
        "require_license_texts: false\n",
        encoding="utf-8",
    )
    result = build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    assert len(result.report.ignored) == 2
    assert [lib.name for lib in result.report.ignored[0].libraries] == ["bash"]
    assert [lib.name for lib in result.report.ignored[1].libraries] == ["bash"]
    # … but the library is excluded only once.
    assert sum(1 for i in result.report.components if i.ignore_rule is not None) == 1


def test_ignore_rule_requires_justification() -> None:
    with pytest.raises(ValidationError):
        Policy.model_validate(
            {"ignored_components": [{"match": "pkg:rpm/redhat/*", "justification": "  "}]}
        )
    with pytest.raises(ValidationError):
        Policy.model_validate({"ignored_components": [{"match": "pkg:rpm/redhat/*"}]})


def test_enriched_sbom_marks_ignored_components(tmp_path: Path) -> None:
    sbom, policy = _ignore_setup(tmp_path)
    result = build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    enriched = json.loads((result.output_dir / "sbom.enriched.cdx.json").read_text("utf-8"))
    bash = next(c for c in enriched["components"] if c["name"] == "bash")
    assert {"name": "lcg:ignored", "value": "pkg:rpm/redhat/*"} in bash["properties"]
    assert any(p["name"] == "lcg:ignore-justification" for p in bash["properties"])


def test_policy_without_ignore_rules_unchanged(tmp_path: Path) -> None:
    sbom, policy = _gpl_setup(tmp_path)
    source_dir = tmp_path / "source-code"
    source_dir.mkdir()
    (source_dir / "chkconfig-1.33-6.1.hum1.src.rpm").write_bytes(b"fake-rpm")
    result = build_package(
        PackInputs(sbom=sbom, policy=policy, source_code=source_dir),
        tmp_path / "compliance",
    )
    assert result.passed
    assert result.report.ignored == []
    html = (result.output_dir / "compliance-report.html").read_text("utf-8")
    assert "Ignorierte Libraries" not in html


def test_license_criterion_matches_gpl_family(tmp_path: Path) -> None:
    sbom, policy_path = _ignore_setup(tmp_path)
    text = policy_path.read_text(encoding="utf-8")
    text = text.replace(
        "  - match: pkg:rpm/redhat/*\n"
        "    justification: RPM-GPL-Komponenten werden separat geprüft.\n",
        "  - license: GPL-*\n    justification: GPL-Familie zurückgestellt.\n",
    )
    policy_path.write_text(text, encoding="utf-8")
    result = build_package(PackInputs(sbom=sbom, policy=policy_path), tmp_path / "compliance")
    bash = next(i for i in result.report.components if i.component.name == "bash")
    simple = next(i for i in result.report.components if i.component.name == "simple-lib")
    assert bash.ignore_rule is not None  # GPL-3.0-or-later matches GPL-*
    assert simple.ignore_rule is None  # MIT does not
    assert result.report.ignored[0].license == "GPL-*"
    assert result.passed


def test_license_only_rule_without_match(tmp_path: Path) -> None:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "lgpl-lib",
                "version": "1.0",
                "purl": "pkg:maven/acme/lgpl-lib@1.0",
                "licenses": [{"license": {"id": "LGPL-2.1-only"}}],
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\nversion: '1'\nallowed_licenses: []\n"
        "ignored_components:\n"
        "  - license: '*GPL*'\n"
        "    justification: Alle GPL-Varianten zurückgestellt.\n"
        "require_license_texts: false\n",
        encoding="utf-8",
    )
    result = build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    assert result.report.components[0].ignore_rule is not None
    assert result.passed


def test_license_criterion_and_match_combine_with_and(tmp_path: Path) -> None:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "mit-rpm",
                "version": "1.0",
                "purl": "pkg:rpm/redhat/mit-rpm@1.0",
                "licenses": [{"license": {"id": "MIT"}}],
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\nversion: '1'\nallowed_licenses:\n  - id: MIT\n"
        "ignored_components:\n"
        "  - match: pkg:rpm/redhat/*\n"
        "    license: GPL-*\n"
        "    justification: Nur GPL-RPMs.\n"
        "require_license_texts: false\n",
        encoding="utf-8",
    )
    result = build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    # rpm matches but MIT does not match GPL-* — not ignored.
    assert result.report.components[0].ignore_rule is None
    assert result.report.ignored[0].libraries == []


def test_ignore_rule_rejects_empty_criteria() -> None:
    with pytest.raises(ValidationError):
        Policy.model_validate({"ignored_components": [{"justification": "nichts"}]})


def test_license_criterion_does_not_match_unparseable(tmp_path: Path) -> None:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "weird-lib",
                "version": "1.0",
                "purl": "pkg:maven/acme/weird-lib@1.0",
                "licenses": [{"license": {"name": "Some GPL thing nobody parses"}}],
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\nversion: '1'\nallowed_licenses: []\n"
        "ignored_components:\n"
        "  - license: GPL-*\n"
        "    justification: Nur parsebare GPL-Ids.\n"
        "require_license_texts: false\n",
        encoding="utf-8",
    )
    result = build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    # Unparseable expression yields no license candidates: the rule cannot
    # match and the unparseable finding must surface.
    assert result.report.components[0].ignore_rule is None
    assert FindingCode.LICENSE_UNPARSEABLE in {f.code for f in result.report.findings}


def test_ignored_or_component_keeps_no_decision_demand(tmp_path: Path) -> None:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "dual-lib",
                "version": "1.0",
                "purl": "pkg:pypi/dual-lib@1.0",
                "licenses": [{"expression": "CDDL-1.1 OR GPL-2.0-only"}],
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\nversion: '1'\nallowed_licenses: []\n"
        "ignored_components:\n"
        "  - match: dual-lib\n"
        "    justification: Zurückgestellt.\n"
        "require_license_texts: false\n",
        encoding="utf-8",
    )
    result = build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    item = result.report.components[0]
    assert item.ignore_rule is not None
    assert not item.needs_decision
    assert FindingCode.DECISION_REQUIRED not in {f.code for f in result.report.findings}
    decisions_doc = (result.output_dir / "decisions.md").read_text("utf-8")
    assert "dual-lib" not in decisions_doc


def test_malformed_decision_choice_does_not_crash(tmp_path: Path) -> None:
    component = Component(
        name="dual-licensed-lib",
        version="2.1.0",
        purl="pkg:pypi/dual-licensed-lib@2.1.0",
        license_expression="MIT OR Apache-2.0",
    )
    bad = _decision(chosen="not a license (((", expression="MIT OR Apache-2.0")
    resolved = resolve([component], [bad])
    assert resolved[0].effective_licenses == []
    policy = Policy(allowed_licenses=[LicenseRule(id="MIT")], require_license_texts=False)
    report = evaluate(resolved, policy)
    assert FindingCode.DECISION_INVALID_CHOICE in {f.code for f in report.findings}


def test_justification_is_html_escaped_in_report(tmp_path: Path) -> None:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "bash",
                "version": "1.0",
                "purl": "pkg:rpm/redhat/bash@1.0",
                "licenses": [{"license": {"id": "MIT"}}],
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\nversion: '1'\nallowed_licenses:\n  - id: MIT\n"
        "ignored_components:\n"
        "  - match: bash\n"
        '    justification: "böse <script>alert(1)</script>"\n'
        "require_license_texts: false\n",
        encoding="utf-8",
    )
    result = build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    html = (result.output_dir / "compliance-report.html").read_text("utf-8")
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_license_glob_matcher() -> None:
    from lcg.models import license_glob_matches

    assert license_glob_matches("GPL-*", "GPL-2.0-only")
    assert license_glob_matches("GPL-*", "GPL-3.0-or-later")
    assert not license_glob_matches("GPL-*", "LGPL-2.1-only")
    assert license_glob_matches("*GPL*", "LGPL-2.1-only")
    assert license_glob_matches("*", "anything")
    assert license_glob_matches("gpl-2.0-only", "GPL-2.0-only")
    assert license_glob_matches("MIT", "MIT")
    # casefold also unifies the two Greek sigma forms (final/medial).
    assert license_glob_matches("*ΧΡΉΣ*", "Άδεια χρήσης")
    assert not license_glob_matches("MIT", "MIT-0")
    assert license_glob_matches("Apache*2.0", "Apache-2.0")
    assert not license_glob_matches("", "MIT")
    # Pathological many-star patterns terminate quickly instead of
    # backtracking exponentially.
    assert license_glob_matches("*a*a*a*a*a*b", "a" * 40) is False
    assert license_glob_matches("*a*a*a*a*a*", "a" * 40) is True


def test_obsolete_decision_choice_does_not_trigger_license_ignore(tmp_path: Path) -> None:
    """Upstream dropped GPL from the choice; the saved GPL decision must not
    defer the component — the invalid choice has to surface."""
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "dual-lib",
                "version": "1.0",
                "purl": "pkg:pypi/dual-lib@1.0",
                "licenses": [{"expression": "MIT OR CDDL-1.1"}],
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    decisions = tmp_path / "decisions"
    decisions.mkdir()
    (decisions / "d.yaml").write_text(
        "component: pkg:pypi/dual-lib@1.0\nchosen: GPL-2.0-only\n",
        encoding="utf-8",
    )
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\nversion: '1'\nallowed_licenses: []\n"
        "ignored_components:\n"
        "  - license: GPL-*\n"
        "    justification: GPL zurückgestellt.\n"
        "require_license_texts: false\n",
        encoding="utf-8",
    )
    result = build_package(
        PackInputs(sbom=sbom, policy=policy, decisions=decisions), tmp_path / "compliance"
    )
    assert result.report.components[0].ignore_rule is None
    assert FindingCode.DECISION_INVALID_CHOICE in {f.code for f in result.report.findings}


def test_with_exception_is_no_license_candidate(tmp_path: Path) -> None:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "classpath-lib",
                "version": "1.0",
                "purl": "pkg:maven/acme/classpath-lib@1.0",
                "licenses": [{"expression": "GPL-2.0-only WITH Classpath-exception-2.0"}],
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\nversion: '1'\nallowed_licenses: []\n"
        "ignored_components:\n"
        "  - license: Classpath-*\n"
        "    justification: Ausnahmen sind keine Lizenzen.\n"
        "  - license: GPL-*\n"
        "    justification: GPL zurückgestellt.\n"
        "require_license_texts: false\n",
        encoding="utf-8",
    )
    result = build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    item = result.report.components[0]
    assert item.ignore_rule is not None  # matched by GPL-*, not by Classpath-*
    assert item.ignore_rule.license == "GPL-*"
    assert result.report.ignored[0].libraries == []  # Classpath-* hits nothing


def test_enriched_sbom_shows_license_criterion(tmp_path: Path) -> None:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "lgpl-lib",
                "version": "1.0",
                "purl": "pkg:maven/acme/lgpl-lib@1.0",
                "licenses": [{"license": {"id": "LGPL-2.1-only"}}],
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\nversion: '1'\nallowed_licenses: []\n"
        "ignored_components:\n"
        "  - license: '*GPL*'\n"
        "    justification: Lizenzbasiert zurückgestellt.\n"
        "require_license_texts: false\n",
        encoding="utf-8",
    )
    result = build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    enriched = json.loads((result.output_dir / "sbom.enriched.cdx.json").read_text("utf-8"))
    entry = next(c for c in enriched["components"] if c["name"] == "lgpl-lib")
    ignored_prop = next(p for p in entry["properties"] if p["name"] == "lcg:ignored")
    assert ignored_prop["value"]  # never empty for a license-only rule
    assert "license:*GPL*" in ignored_prop["value"]


def test_with_exception_stays_one_license_unit(tmp_path: Path) -> None:
    """jrt-fs scenario: curated GPL-2.0-only WITH Classpath-exception-2.0 must
    be whitelisted as one unit — bare GPL-2.0-only must not suffice and must
    not be required."""
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "jrt-fs",
                "version": "25.0.5.1",
                "purl": "pkg:maven/jrt-fs/jrt-fs@25.0.5.1",
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    curations = tmp_path / "curations.yaml"
    curations.write_text(
        "- match: pkg:maven/jrt-fs/jrt-fs@25.0.5.1\n"
        "  license: GPL-2.0-only WITH Classpath-exception-2.0\n"
        "  justification: OpenJDK source header.\n",
        encoding="utf-8",
    )
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\nversion: '1'\n"
        "allowed_licenses:\n"
        "  - id: GPL-2.0-only WITH Classpath-exception-2.0\n"
        "require_license_texts: false\n",
        encoding="utf-8",
    )
    result = build_package(
        PackInputs(sbom=sbom, policy=policy, curations=curations), tmp_path / "compliance"
    )
    item = result.report.components[0]
    assert item.effective_licenses == ["GPL-2.0-only WITH Classpath-exception-2.0"]
    assert result.passed, [f.message for f in result.report.findings]


def test_with_exception_unit_does_not_whitelist_bare_gpl(tmp_path: Path) -> None:
    """The inverse: whitelisting the WITH unit must not allow bare GPL-2.0-only."""
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "bare-gpl-lib",
                "version": "1.0",
                "purl": "pkg:pypi/bare-gpl-lib@1.0",
                "licenses": [{"license": {"id": "GPL-2.0-only"}}],
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\nversion: '1'\n"
        "allowed_licenses:\n"
        "  - id: GPL-2.0-only WITH Classpath-exception-2.0\n"
        "require_license_texts: false\n",
        encoding="utf-8",
    )
    result = build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    assert FindingCode.LICENSE_NOT_ALLOWED in {f.code for f in result.report.findings}
    assert not result.passed


def test_and_expression_keeps_with_units_intact() -> None:
    ids = licenses.license_ids("MIT AND GPL-2.0-only WITH Classpath-exception-2.0")
    assert ids == ["MIT", "GPL-2.0-only WITH Classpath-exception-2.0"]


def test_standalone_exception_is_no_license_candidate(tmp_path: Path) -> None:
    """An SBOM listing only an exception (garbage input) must surface as a
    finding — a license-based ignore rule must not swallow it."""
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "exc-only",
                "version": "1.0",
                "purl": "pkg:pypi/exc-only@1.0",
                "licenses": [{"license": {"id": "Classpath-exception-2.0"}}],
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\nversion: '1'\n"
        "allowed_licenses:\n  - id: MIT\n"
        "require_license_texts: false\n"
        "ignored_components:\n"
        '  - license: "Classpath-*"\n'
        "    justification: must not match a standalone exception.\n",
        encoding="utf-8",
    )
    result = build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    assert not result.report.ignored[0].libraries
    assert FindingCode.LICENSE_NOT_ALLOWED in {f.code for f in result.report.findings}
    assert not result.passed


def test_license_text_accepts_markdown(tmp_path: Path) -> None:
    """License texts may be Markdown files (e. g. the FSL template)."""
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "fsl-lib",
                "version": "1.0",
                "purl": "pkg:pypi/fsl-lib@1.0",
                "licenses": [{"license": {"id": "FSL-1.1-ALv2"}}],
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    texts = tmp_path / "texts"
    texts.mkdir()
    (texts / "FSL-1.1-ALv2.md").write_text(
        "# Functional Source License\n\nmarkdown text", encoding="utf-8"
    )
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\nversion: '1'\nallowed_licenses:\n  - id: FSL-1.1-ALv2\n",
        encoding="utf-8",
    )
    result = build_package(
        PackInputs(sbom=sbom, policy=policy, license_texts=texts), tmp_path / "compliance"
    )
    assert result.passed, [f.message for f in result.report.findings]
    package_text = (tmp_path / "compliance" / "licenses" / "FSL-1.1-ALv2.md").read_text()
    assert "markdown text" in package_text
    manifest = json.loads((tmp_path / "compliance" / "manifest.json").read_text())
    assert "licenses/FSL-1.1-ALv2.md" in manifest["files"]


def test_txt_wins_over_md_for_same_license(tmp_path: Path) -> None:
    """Within one specificity level an existing .txt stays authoritative."""
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "duo",
                "version": "1.0",
                "purl": "pkg:pypi/duo@1.0",
                "licenses": [{"license": {"id": "MIT"}}],
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    texts = tmp_path / "texts"
    texts.mkdir()
    (texts / "MIT.txt").write_text("txt version", encoding="utf-8")
    (texts / "MIT.md").write_text("md version", encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text("name: t\nversion: '1'\nallowed_licenses:\n  - id: MIT\n", encoding="utf-8")
    result = build_package(
        PackInputs(sbom=sbom, policy=policy, license_texts=texts), tmp_path / "compliance"
    )
    assert result.passed
    assert (tmp_path / "compliance" / "licenses" / "MIT.txt").read_text() == "txt version"
    assert not (tmp_path / "compliance" / "licenses" / "MIT.md").exists()


def _open_items_fixture(tmp_path: Path, extra_policy: str = "") -> tuple[Path, Path]:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "jrt-fs",
                "version": "25.0.5.1",
                "purl": "pkg:maven/jrt-fs/jrt-fs@25.0.5.1",
                "licenses": [{"license": {"id": "MIT"}}],
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\nversion: '1'\n"
        "allowed_licenses:\n  - id: MIT\n"
        "require_license_texts: false\n"
        "open_items:\n"
        "  - match: pkg:maven/jrt-fs/jrt-fs@25.0.5.1\n"
        "    done:\n"
        "      - Lizenz kuratiert\n"
        "    open:\n"
        "      - Quelltext-Angebot beschaffen\n"
        "    note: Teil der OpenJDK-Laufzeit.\n" + extra_policy,
        encoding="utf-8",
    )
    return sbom, policy


def test_open_items_in_json_report(tmp_path: Path) -> None:
    sbom, policy = _open_items_fixture(tmp_path)
    result = build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    application = result.report.open_items[0]
    assert application.match == "pkg:maven/jrt-fs/jrt-fs@25.0.5.1"
    assert application.done == ["Lizenz kuratiert"]
    assert application.open == ["Quelltext-Angebot beschaffen"]
    assert application.note == "Teil der OpenJDK-Laufzeit."
    assert [lib.name for lib in application.libraries] == ["jrt-fs"]


def test_open_items_in_html_report(tmp_path: Path) -> None:
    sbom, policy = _open_items_fixture(tmp_path)
    build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    html = (tmp_path / "compliance" / "compliance-report.html").read_text(encoding="utf-8")
    assert "Offene Klärungspunkte" in html
    assert "Lizenz kuratiert" in html
    assert "Quelltext-Angebot beschaffen" in html
    assert "jrt-fs" in html


def test_open_items_entry_without_hits_stays_visible(tmp_path: Path) -> None:
    sbom, policy = _open_items_fixture(tmp_path)
    result = build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    # entry matches; add a non-matching entry case in a second run
    policy.write_text(
        policy.read_text(encoding="utf-8")
        + "  - match: pkg:pypi/verschwunden@9.9\n"
        + "    open:\n      - veralteter Eintrag\n",
        encoding="utf-8",
    )
    result = build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    stale = result.report.open_items[1]
    assert stale.libraries == []
    html = (tmp_path / "compliance" / "compliance-report.html").read_text(encoding="utf-8")
    assert "Keine Libraries betroffen" in html


def test_open_items_apply_to_ignored_components(tmp_path: Path) -> None:
    sbom, policy = _open_items_fixture(
        tmp_path,
        "ignored_components:\n  - match: pkg:maven/jrt-fs/*\n    justification: zurückgestellt\n",
    )
    result = build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    assert result.report.ignored[0].libraries  # ignored…
    assert result.report.open_items[0].libraries  # …but still documented


def test_open_items_requires_done_or_open() -> None:
    import pytest as _pytest

    from lcg.models import OpenItemRule

    with _pytest.raises(ValueError):
        OpenItemRule(match="x", done=[], open=[])


def test_open_items_in_enriched_sbom(tmp_path: Path) -> None:
    sbom, policy = _open_items_fixture(tmp_path)
    build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    enriched = json.loads((tmp_path / "compliance" / "sbom.enriched.cdx.json").read_text())
    props = {
        p["name"]: p["value"]
        for p in enriched["components"][0]["properties"]
        if p["name"].startswith("lcg:")
    }
    assert json.loads(props["lcg:open-items"]) == ["Quelltext-Angebot beschaffen"]
    assert json.loads(props["lcg:open-items-done"]) == ["Lizenz kuratiert"]
    assert props["lcg:open-items-match"] == "pkg:maven/jrt-fs/jrt-fs@25.0.5.1"
    assert props["lcg:open-items-note"] == "Teil der OpenJDK-Laufzeit."


def test_open_items_enrichment_does_not_leak_across_versions(tmp_path: Path) -> None:
    """A rule matching foo@1.0 must not annotate foo@2.0 in the enriched SBOM."""
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "foo",
                "version": "1.0",
                "licenses": [{"license": {"id": "MIT"}}],
            },
            {
                "type": "library",
                "name": "foo",
                "version": "2.0",
                "licenses": [{"license": {"id": "MIT"}}],
            },
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\nversion: '1'\n"
        "allowed_licenses:\n  - id: MIT\n"
        "require_license_texts: false\n"
        "open_items:\n"
        "  - match: foo@1.0\n"
        "    open:\n      - nur für 1.0\n",
        encoding="utf-8",
    )
    build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    enriched = json.loads((tmp_path / "compliance" / "sbom.enriched.cdx.json").read_text())
    per_version = {}
    for entry in enriched["components"]:
        per_version[entry["version"]] = {
            p["name"] for p in entry.get("properties", []) if p["name"].startswith("lcg:open-items")
        }
    assert per_version["1.0"]
    assert not per_version["2.0"]


def test_license_text_accepts_any_extension(tmp_path: Path) -> None:
    """No format constraints: e. g. an HTML license text is picked up as-is."""
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "html-lic",
                "version": "1.0",
                "purl": "pkg:pypi/html-lic@1.0",
                "licenses": [{"license": {"id": "X11"}}],
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    texts = tmp_path / "texts"
    texts.mkdir()
    (texts / "X11.html").write_text("<html><body>x11 license</body></html>", encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text("name: t\nversion: '1'\nallowed_licenses:\n  - id: X11\n", encoding="utf-8")
    result = build_package(
        PackInputs(sbom=sbom, policy=policy, license_texts=texts), tmp_path / "compliance"
    )
    assert result.passed, [f.message for f in result.report.findings]
    assert (tmp_path / "compliance" / "licenses" / "X11.html").is_file()


def _x11_fixture(tmp_path: Path, filenames: dict[str, str | bytes]) -> tuple[Path, Path, Path]:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "lic",
                "version": "1.0",
                "purl": "pkg:pypi/lic@1.0",
                "licenses": [{"license": {"id": "X11"}}],
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    texts = tmp_path / "texts"
    texts.mkdir()
    for name, content in filenames.items():
        target = texts / name
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text("name: t\nversion: '1'\nallowed_licenses:\n  - id: X11\n", encoding="utf-8")
    return sbom, texts, policy


def test_missing_license_texts_dir_is_finding_not_crash(tmp_path: Path) -> None:
    sbom, texts, policy = _x11_fixture(tmp_path, {})
    import shutil

    shutil.rmtree(texts)
    result = build_package(
        PackInputs(sbom=sbom, policy=policy, license_texts=texts), tmp_path / "compliance"
    )
    assert FindingCode.LICENSE_TEXT_MISSING in {f.code for f in result.report.findings}


def test_compound_template_extension_is_found(tmp_path: Path) -> None:
    """The real-world FSL file name: FSL-1.1-ALv2.template.md must match FSL-1.1-ALv2-style ids."""
    sbom, texts, policy = _x11_fixture(tmp_path, {"X11.template.md": "template text"})
    result = build_package(
        PackInputs(sbom=sbom, policy=policy, license_texts=texts), tmp_path / "compliance"
    )
    assert result.passed, [f.message for f in result.report.findings]
    assert (tmp_path / "compliance" / "licenses" / "X11.template.md").is_file()


def test_non_utf8_license_text_does_not_crash(tmp_path: Path) -> None:
    content = b"<html>windows-1252: \xe4\xf6\xfc</html>"
    sbom, texts, policy = _x11_fixture(tmp_path, {"X11.html": content})
    result = build_package(
        PackInputs(sbom=sbom, policy=policy, license_texts=texts), tmp_path / "compliance"
    )
    assert result.passed, [f.message for f in result.report.findings]
    assert (tmp_path / "compliance" / "licenses" / "X11.html").is_file()


def test_version_continuation_file_not_matched_for_earlier_version(tmp_path: Path) -> None:
    """lib@1.0.1.md must not serve as the license text of lib@1.0."""
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "lib",
                "version": "1.0",
                "licenses": [{"license": {"id": "X11"}}],
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    texts = tmp_path / "texts"
    texts.mkdir()
    (texts / "lib@1.0.1.md").write_text("newer release terms", encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text("name: t\nversion: '1'\nallowed_licenses:\n  - id: X11\n", encoding="utf-8")
    result = build_package(
        PackInputs(sbom=sbom, policy=policy, license_texts=texts), tmp_path / "compliance"
    )
    assert FindingCode.LICENSE_TEXT_MISSING in {f.code for f in result.report.findings}


def test_bare_trailing_dot_file_does_not_crash(tmp_path: Path) -> None:
    """A file named exactly ``X11.`` must not raise; the .txt beside it wins."""
    sbom, texts, policy = _x11_fixture(tmp_path, {"X11.": "odd", "X11.txt": "real text"})
    result = build_package(
        PackInputs(sbom=sbom, policy=policy, license_texts=texts), tmp_path / "compliance"
    )
    assert result.passed
    assert (tmp_path / "compliance" / "licenses" / "X11.txt").read_text() == "real text"


def test_digit_extension_is_version_noise_not_document(tmp_path: Path) -> None:
    """A digit-leading suffix is version noise for any stem: LicenseRef-Acme.2.md
    is no evidence for LicenseRef-Acme, X11.7 none for X11."""
    sbom, texts, policy = _x11_fixture(tmp_path, {"X11.7": "digit ext"})
    result = build_package(
        PackInputs(sbom=sbom, policy=policy, license_texts=texts), tmp_path / "compliance"
    )
    assert FindingCode.LICENSE_TEXT_MISSING in {f.code for f in result.report.findings}


def test_license_array_entries_are_a_choice(tmp_path: Path) -> None:
    """Logback shape: [EPL-2.0, LGPL-2.1-or-later] as separate entries means
    dual licensing — the pipeline must demand a decision, not require both."""
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "logback-classic",
                "version": "1.6.6",
                "purl": "pkg:maven/ch.qos.logback/logback-classic@1.6.6",
                "licenses": [
                    {"license": {"id": "EPL-2.0"}},
                    {"license": {"id": "LGPL-2.1-or-later"}},
                ],
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\nversion: '1'\nallowed_licenses:\n  - id: EPL-2.0\nrequire_license_texts: false\n",
        encoding="utf-8",
    )
    result = build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    codes = {f.code for f in result.report.findings}
    assert FindingCode.DECISION_REQUIRED in codes
    assert FindingCode.LICENSE_NOT_ALLOWED not in codes

    decisions = tmp_path / "decisions"
    decisions.mkdir()
    (decisions / "logback.yaml").write_text(
        'component: "pkg:maven/ch.qos.logback/logback-classic@1.6.6"\n'
        'expression: "EPL-2.0 OR LGPL-2.1-or-later"\n'
        'chosen: "EPL-2.0"\n'
        'rationale: "EPL-2.0 ist schwaches Copyleft und unternehmenstauglich."\n'
        'decided_by: "test"\n',
        encoding="utf-8",
    )
    result = build_package(
        PackInputs(sbom=sbom, policy=policy, decisions=decisions), tmp_path / "compliance"
    )
    assert result.passed, [f.message for f in result.report.findings]
    item = result.report.components[0]
    assert item.effective_licenses == ["EPL-2.0"]


def test_and_expression_stays_cumulative(tmp_path: Path) -> None:
    """Cumulative licensing expressed as SPDX expression keeps requiring all ids."""
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "cumulative",
                "version": "1.0",
                "licenses": [{"expression": "MIT AND BSD-3-Clause"}],
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\nversion: '1'\nallowed_licenses:\n  - id: MIT\nrequire_license_texts: false\n",
        encoding="utf-8",
    )
    result = build_package(PackInputs(sbom=sbom, policy=policy), tmp_path / "compliance")
    # BSD-3-Clause is not whitelisted and there is no choice to escape it.
    assert FindingCode.LICENSE_NOT_ALLOWED in {f.code for f in result.report.findings}
    assert FindingCode.DECISION_REQUIRED not in {f.code for f in result.report.findings}


def test_reordered_license_array_yields_same_expression() -> None:
    """Same licenses in different array order must produce identical output,
    so upstream reordering never invalidates an existing decision."""

    def entry(order: list[str]) -> dict[str, Any]:
        return {
            "type": "library",
            "name": "x",
            "version": "1.0",
            "licenses": [{"license": {"id": i}} for i in order],
        }

    a = components_of({"components": [entry(["LGPL-2.1-or-later", "EPL-2.0"])]})
    b = components_of({"components": [entry(["EPL-2.0", "LGPL-2.1-or-later"])]})
    assert a[0].license_expression == b[0].license_expression


def test_blank_chosen_is_rejected() -> None:
    """A decision with a blank chosen license must not pass validation —
    otherwise license_ids('') is empty and vacuously 'offered'."""
    with pytest.raises(ValidationError):
        Decision.model_validate(
            {"component": "x", "expression": "MIT OR Apache-2.0", "chosen": "  "}
        )


def test_license_text_lookup_is_case_insensitive(tmp_path: Path) -> None:
    """Files named like the downloaded text (lowercase) must be found for
    SPDX-id stems (uppercase): lgpl-2.0-or-later.txt serves LGPL-2.0-or-later."""
    texts = tmp_path / "license-texts"
    texts.mkdir()
    (texts / "lgpl-2.0-or-later.txt").write_text("GNU LESSER GPL", encoding="utf-8")
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "some-lib",
                "version": "1.0",
                "licenses": [{"license": {"id": "LGPL-2.0-or-later"}}],
            }
        ],
    }
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "name: t\nversion: '1'\nallowed_licenses:\n  - id: LGPL-2.0-or-later\n",
        encoding="utf-8",
    )
    result = build_package(
        PackInputs(sbom=sbom, policy=policy, license_texts=texts), tmp_path / "compliance"
    )
    assert result.passed, [f.message for f in result.report.findings]
    assert (tmp_path / "compliance" / "licenses" / "lgpl-2.0-or-later.txt").is_file() or (
        tmp_path / "compliance" / "licenses" / "LGPL-2.0-or-later.txt"
    ).is_file()


def test_exact_case_wins_over_case_differing(tmp_path: Path) -> None:
    """With both MIT.txt and mit.txt present, the exact-case file is authoritative."""
    from lcg.collect import find_license_text
    from lcg.models import Component, ResolvedComponent

    texts = tmp_path / "license-texts"
    texts.mkdir()
    (texts / "mit.txt").write_text("lowercase variant", encoding="utf-8")
    (texts / "MIT.txt").write_text("exact variant", encoding="utf-8")
    item = ResolvedComponent(
        component=Component(name="x", version="1.0", license_expression="MIT"),
        normalized_expression="MIT",
        effective_licenses=["MIT"],
    )
    text, _ = find_license_text("MIT", item, texts)
    assert text == "exact variant"


def test_format_priority_beats_exact_case(tmp_path: Path) -> None:
    """MIT.html (exact case) and mit.txt (differing case) are two different
    documents — the .txt preference is not overridden by exact casing."""
    from lcg.collect import find_license_text
    from lcg.models import Component, ResolvedComponent

    texts = tmp_path / "license-texts"
    texts.mkdir()
    (texts / "MIT.html").write_text("<html>exact but html</html>", encoding="utf-8")
    (texts / "mit.txt").write_text("lowercase txt", encoding="utf-8")
    item = ResolvedComponent(
        component=Component(name="x", version="1.0", license_expression="MIT"),
        normalized_expression="MIT",
        effective_licenses=["MIT"],
    )
    text, ext = find_license_text("MIT", item, texts)
    assert text == "lowercase txt"
    assert ext == ".txt"
