# 7. Keine Konfigurations-Governance innerhalb des LCG

Datum: 2026-12-10

## Status

Akzeptiert

## Kontext

Ignorierregeln können dazu führen, dass relevante Compliance-Befunde
unterdrückt werden.

Daher ist eine organisatorische Kontrolle ihrer Verwendung sinnvoll.

## Entscheidung

Das LCG implementiert keine Governance-Prozesse für
Konfigurationsentscheidungen.

Insbesondere werden nicht implementiert:

- Genehmigungsworkflows
- Rollen- und Berechtigungskonzepte für Ausnahmen
- Verpflichtende Ablaufdaten
- Verantwortlichkeitszuweisungen
- Automatische Wiedervorlagen
- Inhaltliche Bewertung der Justification

Die Governance erfolgt außerhalb des LCG, beispielsweise über
Repository-Reviews, Pull Requests und organisatorische Freigabeprozesse.

## Konsequenzen

Das LCG ist ausschließlich verantwortlich für:

1. Technische Validierung der Konfiguration.
2. Anwendung der Ignorierregeln.
3. Korrekte Compliance-Auswertung.
4. Transparente Dokumentation im Report.

Die fachliche Verantwortung für die Zulässigkeit und Pflege der
Ignorierregeln verbleibt beim jeweiligen Projekt beziehungsweise dessen
Compliance-Verantwortlichen.
