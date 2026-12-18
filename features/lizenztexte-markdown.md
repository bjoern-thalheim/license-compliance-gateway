# Feature: Lizenztexte als Markdown (.md) zulassen

**Priorität:** P1 — **Status: umgesetzt**

## Hintergrund

Lizenztexte mussten bisher als `*.txt` im Verzeichnis `license-texts/`
vorliegen. Manche Lizenzen werden jedoch als Markdown veröffentlicht —
etwa die Functional Source License (FSL-1.1), deren offizielles Template
als `FSL-1.1-ALv2.template.md` vorliegt. Eine Konvertierung nach `.txt`
ist unnötiger manueller Schritt und verwässert die Originalquelle.

## Ziel

Das LCG akzeptiert Lizenztexte sowohl als `*.txt` als auch als `*.md` —
komponentenspezifisch wie geteilt pro Lizenz.

## Umsetzung

- Suchreihenfolge: komponentenspezifisch vor geteilt; innerhalb derselben
  Spezifitätsstufe hat `.txt` Vorrang vor `.md` (bestehende Verzeichnisse
  bleiben damit autoritativ).
- Die Datei wird mit ihrer ursprünglichen Endung in `licenses/` im
  Compliance-Paket abgelegt und im Manifest gehasht.

## Akzeptanzkriterien

- [x] Lizenztexte werden als `.txt` und `.md` gefunden. (umgesetzt)
- [x] Bei Gleichstand gewinnt `.txt`. (umgesetzt)
- [x] Die ursprüngliche Endung bleibt im Paket erhalten. (umgesetzt)
- [x] Bestehende Konfigurationen bleiben kompatibel. (umgesetzt)
