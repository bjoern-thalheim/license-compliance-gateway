# Feature: Semantisch korrekte Auswertung von SPDX-Lizenzausdrücken

**Priorität:** P2

## Hintergrund

Open-Source-Komponenten können unter mehreren Lizenzen oder unter Lizenzen
mit zusätzlichen Ausnahmen stehen.

SPDX unterstützt dafür zusammengesetzte Lizenzausdrücke mit den Operatoren

- AND
- OR
- WITH

Die Operatoren besitzen unterschiedliche Bedeutungen.

Beispiel:

`GPL-2.0-only WITH Classpath-exception-2.0`

Dieser Ausdruck beschreibt eine GPL-Lizenz mit einer zusätzlichen Ausnahme.

Die Classpath Exception darf nicht als eigenständige Lizenz behandelt
werden.

Bei komplexen SPDX-Ausdrücken besteht die Gefahr, dass das LCG einzelne
Lizenzbestandteile isoliert bewertet und dadurch fachlich falsche
Compliance-Befunde erzeugt.

## Ziel

Das LCG soll SPDX-Lizenzausdrücke vollständig und semantisch korrekt
auswerten.

Dabei müssen Lizenzalternativen, kombinierte Lizenzbedingungen und
Ausnahmen korrekt berücksichtigt werden.

## Lösungsansatz

Die Auswertung erfolgt anhand eines strukturierten SPDX-Ausdrucksbaums.

Die Operatoren werden folgendermaßen interpretiert:

### AND

Alle verbundenen Lizenzbedingungen müssen berücksichtigt werden.

Beispiel:

`MIT AND Apache-2.0`

### OR

Es bestehen alternative Lizenzierungswege.

Eine dokumentierte Entscheidung kann festlegen, welcher Lizenzweg
verwendet wird.

Beispiel:

`CDDL-1.1 OR GPL-2.0-only`

### WITH

Eine Lizenz wird zusammen mit einer spezifischen Ausnahme betrachtet.

Beispiel:

`GPL-2.0-only WITH Classpath-exception-2.0`

Die Ausnahme darf weder entfernt noch als eigenständige Lizenz bewertet
werden.

Zusammengesetzte Ausdrücke müssen einschließlich ihrer Klammerung erhalten
bleiben.

## Akzeptanzkriterien

- [ ] SPDX-Lizenzausdrücke werden vollständig geparst.
- [ ] AND-Verknüpfungen werden korrekt ausgewertet.
- [ ] OR-Verknüpfungen werden korrekt ausgewertet.
- [x] WITH-Ausnahmen bleiben mit der jeweiligen Basislizenz verbunden. (umgesetzt in PR #9)
- [x] Ausnahmen werden nicht als eigenständige Lizenzen bewertet. (umgesetzt in PR #9)
- [ ] Die Klammerung komplexer Ausdrücke bleibt erhalten.
- [ ] Dokumentierte Lizenzentscheidungen werden berücksichtigt.
