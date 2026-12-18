# ADR 0008: Mehrere Einträge im CycloneDX-`licenses`-Array sind Alternativen (OR)

## Status

Akzeptiert — 2026-12-18

## Kontext

CycloneDX kennt zwei Formen der Lizenzangabe: das `licenses`-Array mit
einzelnen Lizenzobjekten und die SPDX-`expression`. Die bisherige
Implementierung verknüpfte mehrere Array-Einträge mit `AND` — jede gelistete
Lizenz galt als kumulativ verpflichtend.

Am Beispiel von Logback 1.6.6 (dual-lizenziert unter EPL-2.0 oder LGPL-2.1)
zeigte sich der Fehler: Die SBOM listet beide Lizenzen als Einzeleinträge,
das LCG verlangte fälschlich die Einhaltung *beider* Lizenzen und meldete
`license_not_allowed` für die nicht gewhitelistete LGPL — statt eine
dokumentierte Lizenzentscheidung für die Wahl zu verlangen (wie es bei
`jakarta.transaction-api` über die `expression`-Form bereits geschieht).

Die CycloneDX-Spezifikation benennt das Konstrukt als **License Choice**:
Eine Liste von Lizenzobjekten drückt Alternativen aus. Kumulative
Lizenzierung ist als Liste nicht darstellbar und gehört in eine
SPDX-`expression` — dafür existiert das Feld. Die Lesart „Array = AND"
würde umgekehrt die Wahl-Lizenzierung für Werkzeuge, die nur Lizenzobjekte
schreiben, unausdrückbar machen. Dieselbe Semantik liegt Maven-POMs
zugrunde, aus denen die meisten dieser Einträge stammen: Mehrere
`<license>`-Elemente bedeuten alternative Lizenzierung.

## Entscheidung

1. Mehrere Einträge im `licenses`-Array werden mit `OR` verknüpft —
   die Komponente ist damit mehrfachlizenziert und verlangt eine
   dokumentierte Entscheidung (bestehender Decision-Mechanismus).
2. Kumulative Lizenzierung wird ausschließlich über die SPDX-`expression`
   abgebildet (`MIT AND BSD-3-Clause`); ihre Auswertung bleibt unverändert.
3. Erzeugt ein Werkzeug kumulative Lizenzen fälschlich als Einzeleinträge,
   korrigiert die **Kuratierung** die Daten komponentenspezifisch — die
   Interpretation bleibt generisch.

## Konsequenzen

- Komponenten mit mehreren Array-Einträgen wechseln von „alle Lizenzen
  müssen erfüllt sein" zu „eine dokumentierte Wahl ist erforderlich".
  Bestehende Projekte, die sich auf die AND-Lesart verließen, müssen für
  solche Komponenten entweder eine Decision hinterlegen oder — bei
  tatsächlich kumulativer Lizenzierung — eine Kuratierung mit dem
  korrekten AND-Ausdruck.
- HdrHistogram (BSD-2-Clause / CC0) ist ein solcher Fall: Die Einträge
  bedeuten eine Wahl und verlangen jetzt eine Decision bzw. Kuratierung.
- Die Beispiel-SBOM drückt die kumulative Lizenzierung von `combined-lib`
  spec-konform als `expression` aus.

## Alternativen

- **Beibehaltung der AND-Lesart:** Verwirft die License-Choice-Semantik
  von CycloneDX und macht alternative Lizenzierung für viele SBOM-Erzeuger
  unausdrückbar. Verworfen.
- **Heuristik nach Lizenztyp:** Willkürlich, nicht spec-konform,
  unerklärbar im Report. Verworfen.
