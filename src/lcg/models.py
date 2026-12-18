"""Data model of the compliance gateway.

The whole pipeline is built around three kinds of input:

* the SBOM              -> :class:`Component`
* the policy            -> :class:`Policy`
* license decisions     -> :class:`Decision`

and produces one :class:`ComplianceReport`.
"""

from __future__ import annotations

from datetime import date
from enum import StrEnum
from typing import Annotated

from pydantic import BaseModel, Field, StringConstraints, model_validator


class Severity(StrEnum):
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


class FindingCode(StrEnum):
    """Every reason why a component can show up in the report."""

    LICENSE_MISSING = "license_missing"
    LICENSE_UNPARSEABLE = "license_unparseable"
    LICENSE_NOT_ALLOWED = "license_not_allowed"
    LICENSE_DENIED = "license_denied"
    COMPONENT_NOT_ALLOWED = "component_not_allowed"
    COMPONENT_DENIED = "component_denied"
    DECISION_REQUIRED = "decision_required"
    DECISION_STALE = "decision_stale"
    DECISION_INVALID_CHOICE = "decision_invalid_choice"
    LICENSE_TEXT_MISSING = "license_text_missing"
    ATTRIBUTION_MISSING = "attribution_missing"
    SOURCE_MISSING = "source_missing"


class Component(BaseModel):
    """One third-party library, as read from the SBOM."""

    name: str
    type: str = "library"
    """CycloneDX component type, e.g. ``library``. Only types in
    ``lcg.sbom.INCLUDED_COMPONENT_TYPES`` reach the pipeline at all."""
    version: str = ""
    purl: str = ""
    license_expression: str = ""
    """SPDX expression exactly as declared in the SBOM (may be empty)."""
    copyright: str = ""
    homepage: str = ""

    @property
    def key(self) -> str:
        """Stable identifier used in policies, decisions and reports."""
        return self.purl or (f"{self.name}@{self.version}" if self.version else self.name)

    @property
    def display(self) -> str:
        return f"{self.name} {self.version}".strip()


class LicenseRule(BaseModel):
    """An entry of the license whitelist."""

    id: str
    """SPDX license id, e.g. ``Apache-2.0``."""
    requires_notice: bool = True
    requires_license_text: bool = True
    note: str = ""


class ComponentRule(BaseModel):
    """An entry of the component whitelist / denylist.

    ``match`` is either a purl, a ``name@version`` string or a name. A trailing
    ``*`` makes it a prefix match, so ``pkg:npm/@acme/*`` covers a whole scope.
    """

    match: str
    note: str = ""
    sources: list[str] = []
    """Source artifacts (e.g. SRPMs) required for copyleft compliance, as
    file names within the directory passed via ``--source-code-dir``."""

    def matches(self, component: Component) -> bool:
        candidates = [
            component.purl,
            component.key,
            f"{component.name}@{component.version}" if component.version else "",
            component.name,
        ]
        if self.match.endswith("*"):
            prefix = self.match[:-1]
            return any(c.startswith(prefix) for c in candidates if c)
        return any(c == self.match for c in candidates if c)


class Policy(BaseModel):
    """The rules a project applies to its dependencies.

    Copyleft is not special-cased anywhere in the code: a project that may ship
    copyleft simply lists those licenses in ``allowed_licenses``.
    """

    name: str = "default"
    version: str = "1"
    allowed_licenses: list[LicenseRule] = Field(default_factory=list)
    denied_licenses: list[str] = Field(default_factory=list)
    """Always an error, even when listed as allowed (explicit veto)."""
    unknown_license_severity: Severity = Severity.ERROR
    """How to treat components whose license is missing or not in the whitelist."""
    allowed_components: list[ComponentRule] = Field(default_factory=list)
    """Exceptions: these components pass even if their license does not."""
    denied_components: list[ComponentRule] = Field(default_factory=list)
    ignored_components: list[IgnoredComponentRule] = Field(default_factory=list)
    """Components excluded from the evaluation without being approved.

    Precedence: a component matched by ``denied_components`` or
    ``allowed_components`` is never ignored — the explicit veto and the
    documented approval both outrank the deferral."""
    open_items: list[OpenItemRule] = Field(default_factory=list)
    """Structured open/done clarification state per component (documentation)."""
    require_license_texts: bool = True
    require_attributions: bool = False

    def license_rule(self, license_id: str) -> LicenseRule | None:
        for rule in self.allowed_licenses:
            if rule.id.lower() == license_id.lower():
                return rule
        return None

    def is_denied_license(self, license_id: str) -> bool:
        return any(denied.lower() == license_id.lower() for denied in self.denied_licenses)


class Decision(BaseModel):
    """A documented choice for a multi-licensed component.

    The tool never picks a license on its own — an ``OR`` expression is only
    compliant once a decision exists, and the decision is part of the shipped
    package.
    """

    component: str
    """purl, ``name@version``, name, or a ``*``-suffixed prefix."""
    expression: str = ""
    """Expression the decision was made for; used to detect upstream changes."""
    chosen: NonBlankStr
    rationale: str = ""
    decided_by: str = ""
    decided_at: date | None = None

    def matches(self, component: Component) -> bool:
        return ComponentRule(match=self.component).matches(component)


NonBlankStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class IgnoredComponentRule(BaseModel):
    """Excludes matching components from the compliance evaluation.

    Ignoring is not an approval: the components stay in the inventory, are
    documented in the report and can be reactivated simply by removing the
    rule — which is why every rule must carry a ``justification``.

    Two optional criteria combine with AND; at least one must be set:

    * ``match``   — purl, ``name@version``, name, or a ``*``-suffixed prefix
    * ``license`` — glob over the component's license ids, case-insensitive,
      ``*`` matching any substring (``GPL-*`` covers every GPL-2/3 variant)
    """

    match: str = ""
    license: str = ""
    justification: NonBlankStr

    @model_validator(mode="after")
    def _at_least_one_criterion(self) -> IgnoredComponentRule:
        if not self.match.strip() and not self.license.strip():
            raise ValueError("an ignore rule needs a match or a license criterion")
        return self

    def matches(self, component: Component, license_ids: list[str] | None = None) -> bool:
        if self.match.strip() and not ComponentRule(match=self.match).matches(component):
            return False
        if self.license.strip():
            ids = license_ids or []
            if not any(license_glob_matches(self.license, license_id) for license_id in ids):
                return False
        return True


class OpenItemRule(BaseModel):
    """Structured documentation of what is clarified and what is still open
    for a component — pure documentation, no effect on the evaluation.

    Compliance clarification is a multi-step process (license curated,
    attribution in place, source offer still missing, ...). ``done`` and
    ``open`` record both sides per component, so nothing rests on memory
    outside the tool. Entries can also cover components excluded through
    ignore rules: the deferred GPL system libraries are exactly the case.
    """

    match: NonBlankStr
    done: list[str] = Field(default_factory=list)
    open: list[str] = Field(default_factory=list)
    note: str = ""

    @model_validator(mode="after")
    def _at_least_one_item(self) -> OpenItemRule:
        if not self.done and not self.open:
            raise ValueError("an open_items entry needs at least one done or open item")
        return self

    def matches(self, component: Component) -> bool:
        return ComponentRule(match=self.match).matches(component)


def license_glob_matches(pattern: str, license_id: str) -> bool:
    """Glob match where ``*`` matches any substring, case-insensitive.

    Iterative star matching instead of a regex: the policy can be
    caller-supplied through the HTTP API, and nested ``.*`` backtracking
    would be a CPU-exhaustion vector.
    """
    glob = pattern.casefold()
    text = license_id.casefold()
    pi = si = 0
    star = -1
    star_pos = 0
    while si < len(text):
        if pi < len(glob) and glob[pi] == text[si]:
            pi += 1
            si += 1
        elif pi < len(glob) and glob[pi] == "*":
            star = pi
            star_pos = si
            pi += 1
        elif star != -1:
            pi = star + 1
            star_pos += 1
            si = star_pos
        else:
            return False
    while pi < len(glob) and glob[pi] == "*":
        pi += 1
    return pi == len(glob)


class Curation(BaseModel):
    """A corrected or missing license, declared per component.

    Curations override whatever the SBOM declares — including a wrong
    license — which is why every entry must carry a ``justification``
    naming the evidence the correction is based on.
    """

    match: str
    """purl, ``name@version``, name, or a ``*``-suffixed prefix."""
    license: NonBlankStr
    justification: NonBlankStr

    def matches(self, component: Component) -> bool:
        return ComponentRule(match=self.match).matches(component)


class ResolvedComponent(BaseModel):
    """A component after license normalization and decision resolution."""

    component: Component
    normalized_expression: str = ""
    """SPDX expression after alias mapping, e.g. ``MIT OR Apache-2.0``."""
    effective_licenses: list[str] = Field(default_factory=list)
    """Licenses that actually apply after the decision has been taken.

    ``AND`` expressions keep every license, ``OR`` expressions keep the chosen one.
    """
    decision: Decision | None = None
    curation: Curation | None = None
    """Curation that supplied or corrected the license expression, if any."""
    needs_decision: bool = False
    ignore_rule: IgnoredComponentRule | None = None
    """Rule that excluded the component from the evaluation, if any."""


class Finding(BaseModel):
    code: FindingCode
    severity: Severity
    component: str = ""
    message: str
    hint: str = ""


class IgnoredLibrary(BaseModel):
    """One library excluded from the evaluation by an ignore rule."""

    name: str
    version: str = ""
    purl: str = ""


class IgnoreApplication(BaseModel):
    """How one ignore rule applied: the rule and every library it excluded."""

    match: str
    license: str = ""
    justification: str
    libraries: list[IgnoredLibrary] = Field(default_factory=list)


class OpenItemApplication(BaseModel):
    """How one open_items entry applied: the entry and its matched libraries."""

    match: str
    done: list[str] = Field(default_factory=list)
    open: list[str] = Field(default_factory=list)
    note: str = ""
    libraries: list[IgnoredLibrary] = Field(default_factory=list)


class ComplianceReport(BaseModel):
    """Machine readable result — the evidence of the compliance check."""

    policy_name: str
    policy_version: str
    tool_version: str
    generated_at: str
    sbom_sha256: str
    components: list[ResolvedComponent]
    findings: list[Finding]
    ignored: list[IgnoreApplication] = Field(default_factory=list)
    """One entry per configured ignore rule, including rules without hits."""
    open_items: list[OpenItemApplication] = Field(default_factory=list)
    """One entry per configured open_items entry, including entries without hits."""

    @property
    def errors(self) -> list[Finding]:
        return [f for f in self.findings if f.severity is Severity.ERROR]

    @property
    def warnings(self) -> list[Finding]:
        return [f for f in self.findings if f.severity is Severity.WARNING]

    @property
    def passed(self) -> bool:
        return not self.errors
