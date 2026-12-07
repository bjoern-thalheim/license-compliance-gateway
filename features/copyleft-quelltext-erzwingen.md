# Feature: Quelltext-Nachweis für Copyleft-Lizenzen erzwingen

Status: vorgemerkt, noch nicht implementiert (aufgenommen am 2026-12-07)

## Kontext

Mit `--source-code-dir` und dem `sources`-Feld in `allowed_components` kann
eine Policy deklarieren, welche Quelltext-Artefakte zu einer freigestellten
Komponente gehören; fehlende Artefakte erzeugen den Fehler `source_missing`.
Das deckt den Fall ab, in dem der Nachweis bewusst dokumentiert wird.

## Lücke

Die umgekehrte Richtung ist ungeschützt: Erscheint eine **neue** Komponente
mit Copyleft-Lizenz (GPL, LGPL, AGPL, MPL, EPL, …) in der SBOM, kann ein
Projekt sie versehentlich freistellen oder die Lizenz whitelisten, ohne an
die Quelltext-Pflicht zu denken. Nichts im Paket macht sichtbar, dass ein
Quelltext-Angebot fehlt.

## Gewünschtes Verhalten

- Das Tool erkennt Komponenten mit Copyleft-Lizenzen (erkennbar z. B. an
  einer kuratierten Lizenzliste oder einem Flag `copyleft: true` in den
  Policy-Lizenzregeln).
- Erzeugt eine Komponente mit einer solchen Lizenz Bestandteil des Pakets
  und hat **keine** `sources`-Deklaration, entsteht ein Finding
  `source_missing` (Schweregrad konfigurierbar, Default: Error).
- Ausgenommen sind Komponenten, deren Nutzung keine Verbreitung darstellt —
  dafür braucht es ggf. eine explizite Freistellung mit Begründung im
  `note`-Feld.

## Offene Fragen bei der Umsetzung

- Woher weiß das Tool, welche Lizenzen Copyleft sind? Feste Liste im Tool
  vs. `copyleft: true` an den Lizenzregeln der Policy (projektseitig
  steuerbar, aber vergesslich).
- Gilt die Pflicht auch für LGPL bei dynamischem Linken bzw. für reine
  Datenpakete (z. B. tzdata)? Die Regel braucht eventuell eine
  komponentenweise Ausnahme mit Begründung.
- Interaktion mit `denied_licenses`: verbotene Lizenzen brauchen keine
  Quelltext-Prüfung, sie scheitern ohnehin.
