"""Step 3 of the pipeline: one effective license set per component.

An ``AND`` expression keeps every license. An ``OR`` expression is a choice the
tool refuses to make on its own — it needs a :class:`~lcg.models.Decision`.
"""

from __future__ import annotations

from lcg import licenses
from lcg.models import Component, Curation, Decision, ResolvedComponent


def resolve(
    components: list[Component],
    decisions: list[Decision],
    aliases: dict[str, str] | None = None,
    curations: list[Curation] | None = None,
) -> list[ResolvedComponent]:
    return [resolve_one(component, decisions, aliases, curations) for component in components]


def resolve_one(
    component: Component,
    decisions: list[Decision],
    aliases: dict[str, str] | None = None,
    curations: list[Curation] | None = None,
) -> ResolvedComponent:
    curation = find_curation(component, curations or [])
    if curation is not None:
        component = component.model_copy(update={"license_expression": curation.license})

    if not component.license_expression.strip():
        return ResolvedComponent(component=component, curation=curation)

    try:
        normalized = licenses.normalize(component.license_expression, aliases)
    except licenses.LicenseExpressionError:
        return ResolvedComponent(component=component, normalized_expression="", curation=curation)

    if not licenses.is_choice(normalized):
        return ResolvedComponent(
            component=component,
            normalized_expression=normalized,
            effective_licenses=licenses.conjunctive_ids(normalized),
            curation=curation,
        )

    decision = find_decision(component, decisions)
    if decision is None:
        return ResolvedComponent(
            component=component,
            normalized_expression=normalized,
            needs_decision=True,
            curation=curation,
        )
    try:
        chosen_ids = licenses.license_ids(decision.chosen, aliases)
    except licenses.LicenseExpressionError:
        # A malformed chosen license must not abort the whole run: the
        # decision check reports it as decision_invalid_choice instead.
        chosen_ids = []
    return ResolvedComponent(
        component=component,
        normalized_expression=normalized,
        effective_licenses=chosen_ids,
        decision=decision,
        curation=curation,
    )


def find_decision(component: Component, decisions: list[Decision]) -> Decision | None:
    """Most specific decision wins: exact purl before name before prefix."""
    matching = [decision for decision in decisions if decision.matches(component)]
    if not matching:
        return None
    return max(matching, key=lambda decision: _specificity(decision.component, component))


def find_curation(component: Component, curations: list[Curation]) -> Curation | None:
    """Most specific curation wins, ranked exactly like decisions."""
    matching = [curation for curation in curations if curation.matches(component)]
    if not matching:
        return None
    return max(matching, key=lambda curation: _specificity(curation.match, component))


def _specificity(selector: str, component: Component) -> int:
    if selector.endswith("*"):
        return len(selector)
    if component.purl and selector == component.purl:
        return 10_000
    versioned = f"{component.name}@{component.version}" if component.version else ""
    if selector == versioned or selector == component.key:
        return 9_000
    return 1_000
