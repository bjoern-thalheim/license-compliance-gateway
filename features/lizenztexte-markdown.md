# Feature: Lizenztexte in beliebigem Format (.md, .html, …) zulassen

**Priorität:** P1 — **Status: umgesetzt**

## Hintergrund

Lizenztexte mussten bisher als `*.txt` im Verzeichnis `license-texts/`
vorliegen. Lizenzen werden jedoch in verschiedenen Formaten veröffentlicht —
etwa die Functional Source License (FSL-1.1), deren offizielles Template
als `FSL-1.1-ALv2.template.md` vorliegt, oder HTML-Lizenzseiten.
Eine Konvertierung nach `.txt` ist unnötiger manueller Schritt und
verwässert die Originalquelle.

## Ziel

Das LCG akzeptiert Lizenztexte in beliebigem Format — die Endung ist frei,
komponentenspezifisch wie geteilt pro Lizenz.

## Umsetzung

- Suchreihenfolge: komponentenspezifisch vor geteilt; innerhalb derselben
  Spezifitätsstufe sortieren `.txt` und `.md` zuerst (bestehende Verzeichnisse
  bleiben damit autoritativ), alle weiteren Endungen folgen alphabetisch.
- Die Datei wird mit ihrer ursprünglichen Endung in `licenses/` im
  Compliance-Paket abgelegt und im Manifest gehasht.

## Akzeptanzkriterien

- [x] Lizenztexte werden mit beliebiger Endung gefunden. (umgesetzt)
- [x] Bei Gleichstand sortieren `.txt`/`.md` vor anderen Endungen. (umgesetzt)
- [x] Die ursprüngliche Endung bleibt im Paket erhalten. (umgesetzt)
- [x] Bestehende Konfigurationen bleiben kompatibel. (umgesetzt)
