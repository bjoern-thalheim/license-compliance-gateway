"""Step 4 of the pipeline: apply the policy and collect findings."""

from __future__ import annotations

from datetime import UTC, datetime

from lcg import licenses
from lcg.models import (
    ComplianceReport,
    Finding,
    FindingCode,
    IgnoreApplication,
    IgnoredLibrary,
    OpenItemApplication,
    Policy,
    ResolvedComponent,
    Severity,
)
from lcg.version import __version__


def evaluate(
    resolved: list[ResolvedComponent],
    policy: Policy,
    sbom_sha256: str = "",
    aliases: dict[str, str] | None = None,
) -> ComplianceReport:
    findings: list[Finding] = []
    for item in resolved:
        findings.extend(_check_component(item, policy, aliases))
    # Ignoring has the last word on decision debt: a deferred library must not
    # keep its decision demand in the report or the decisions document.
    for item in resolved:
        if item.ignore_rule is not None:
            item.needs_decision = False
    return ComplianceReport(
        policy_name=policy.name,
        policy_version=policy.version,
        tool_version=__version__,
        generated_at=datetime.now(UTC).isoformat(timespec="seconds"),
        sbom_sha256=sbom_sha256,
        components=resolved,
        findings=findings,
        ignored=_ignore_applications(resolved, policy),
        open_items=_open_item_applications(resolved, policy),
    )


def _open_item_applications(
    resolved: list[ResolvedComponent], policy: Policy
) -> list[OpenItemApplication]:
    """One entry per configured open_items entry, even when it hits nothing —
    stale entries (e.g. after a version bump) must stay visible in the report.

    Matching is documentation-only and applies to every component, including
    ones excluded through ignore rules: the deferred GPL system libraries
    are exactly the case the entries exist for.
    """
    applications: list[OpenItemApplication] = []
    for rule in policy.open_items:
        libraries = [
            IgnoredLibrary(
                name=item.component.name,
                version=item.component.version,
                purl=item.component.purl,
            )
            for item in resolved
            if rule.matches(item.component)
        ]
        applications.append(
            OpenItemApplication(
                match=rule.match,
                done=rule.done,
                open=rule.open,
                note=rule.note,
                libraries=libraries,
            )
        )
    return applications


def _ignore_applications(
    resolved: list[ResolvedComponent], policy: Policy
) -> list[IgnoreApplication]:
    """One entry per configured ignore rule, even when it hits nothing.

    Only effectively excluded libraries are listed: a component matched by
    the denylist or the component whitelist is never ignored, so it does
    not appear here either. A library matched by several ignore rules shows
    up in each of them — it is still excluded only once.
    """
    applications: list[IgnoreApplication] = []
    for rule in policy.ignored_components:
        libraries = [
            IgnoredLibrary(
                name=item.component.name,
                version=item.component.version,
                purl=item.component.purl,
            )
            for item in resolved
            if item.ignore_rule is not None
            and rule.matches(item.component, _license_candidates(item))
        ]
        applications.append(
            IgnoreApplication(
                match=rule.match,
                license=rule.license,
                justification=rule.justification,
                libraries=libraries,
            )
        )
    return applications


def _license_candidates(item: ResolvedComponent) -> list[str]:
    """License units a license criterion may match: every license the
    component is actually offered under — the normalized expression's ids,
    with WITH exceptions kept attached to their license.

    Deliberately not the effective licenses: a decision's chosen license
    that upstream no longer offers is obsolete and must not defer the
    validation that would flag exactly that. An unparseable expression
    yields no candidates, so license criteria cannot match it.
    """
    if not item.normalized_expression:
        return []
    try:
        return licenses.license_ids(item.normalized_expression, licenses_only=True)
    except licenses.LicenseExpressionError:
        return []


def _check_component(
    item: ResolvedComponent, policy: Policy, aliases: dict[str, str] | None = None
) -> list[Finding]:
    component = item.component
    key = component.key

    for rule in policy.denied_components:
        if rule.matches(component):
            return [
                Finding(
                    code=FindingCode.COMPONENT_DENIED,
                    severity=Severity.ERROR,
                    component=key,
                    message=f"{component.display} is on the component denylist.",
                    hint=rule.note,
                )
            ]

    allowance = next((r for r in policy.allowed_components if r.matches(component)), None)
    if allowance is not None:
        return []

    license_ids = _license_candidates(item)
    ignore = next(
        (r for r in policy.ignored_components if r.matches(component, license_ids)),
        None,
    )
    if ignore is not None:
        # Deferred, not approved: no findings at all, but the rule stays
        # visible on the item so the report and the enriched SBOM can
        # document the exclusion. A pending decision request is part of the
        # evaluation and leaves with it.
        item.ignore_rule = ignore
        item.needs_decision = False
        return []

    findings = _check_expression(item, policy)
    findings.extend(_check_decision(item, aliases))
    findings.extend(_check_effective_licenses(item, policy))
    return findings


def _check_expression(item: ResolvedComponent, policy: Policy) -> list[Finding]:
    component = item.component
    if not component.license_expression.strip():
        return [
            Finding(
                code=FindingCode.LICENSE_MISSING,
                severity=policy.unknown_license_severity,
                component=component.key,
                message=f"{component.display} declares no license in the SBOM.",
                hint="Add the license to the SBOM or allow the component explicitly.",
            )
        ]
    if not item.normalized_expression:
        return [
            Finding(
                code=FindingCode.LICENSE_UNPARSEABLE,
                severity=policy.unknown_license_severity,
                component=component.key,
                message=(
                    f"{component.display} has an unparseable license expression "
                    f"{component.license_expression!r}."
                ),
                hint="Add an alias mapping or record a decision for this component.",
            )
        ]
    return []


def _check_decision(
    item: ResolvedComponent, aliases: dict[str, str] | None = None
) -> list[Finding]:
    component = item.component
    if item.needs_decision:
        return [
            Finding(
                code=FindingCode.DECISION_REQUIRED,
                severity=Severity.ERROR,
                component=component.key,
                message=(
                    f"{component.display} is multi-licensed "
                    f"({item.normalized_expression}) and needs a documented decision."
                ),
                hint="Add a decision file with the chosen license and a rationale.",
            )
        ]

    decision = item.decision
    if decision is None:
        return []

    findings: list[Finding] = []
    if decision.expression and _differs(decision.expression, item.normalized_expression, aliases):
        findings.append(
            Finding(
                code=FindingCode.DECISION_STALE,
                severity=Severity.ERROR,
                component=component.key,
                message=(
                    f"The decision for {component.display} was made for "
                    f"{decision.expression!r} but the SBOM now declares "
                    f"{item.normalized_expression!r}."
                ),
                hint="Review the decision and update it.",
            )
        )
    if not _is_offered(decision.chosen, item.normalized_expression, aliases):
        findings.append(
            Finding(
                code=FindingCode.DECISION_INVALID_CHOICE,
                severity=Severity.ERROR,
                component=component.key,
                message=(
                    f"The chosen license {decision.chosen!r} is not part of "
                    f"{item.normalized_expression!r}."
                ),
            )
        )
    return findings


def _check_effective_licenses(item: ResolvedComponent, policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    for license_id in item.effective_licenses:
        if policy.is_denied_license(license_id):
            findings.append(
                Finding(
                    code=FindingCode.LICENSE_DENIED,
                    severity=Severity.ERROR,
                    component=item.component.key,
                    message=f"{item.component.display}: license {license_id} is denied.",
                )
            )
            continue
        if policy.license_rule(license_id) is None:
            findings.append(
                Finding(
                    code=FindingCode.LICENSE_NOT_ALLOWED,
                    severity=policy.unknown_license_severity,
                    component=item.component.key,
                    message=(
                        f"{item.component.display}: license {license_id} is not on the whitelist."
                    ),
                    hint="Add it to allowed_licenses or allow the component explicitly.",
                )
            )
    return findings


def _differs(recorded: str, current: str, aliases: dict[str, str] | None = None) -> bool:
    try:
        return licenses.normalize(recorded, aliases) != current
    except licenses.LicenseExpressionError:
        return True


def _is_offered(chosen: str, expression: str, aliases: dict[str, str] | None = None) -> bool:
    try:
        offered = {i.lower() for i in licenses.license_ids(expression)}
        return all(i.lower() in offered for i in licenses.license_ids(chosen, aliases))
    except licenses.LicenseExpressionError:
        return False
