# 4. Kuratierung überschreibt vorhandene SBOM-Lizenzen

Datum: 2026-12-07

## Status

Akzeptiert

## Kontext

Für die Kuratierung (ADR 0003) stellt sich die Frage, ob sie nur Lücken
füllen oder auch vorhandene SBOM-Angaben korrigieren darf. SBOM-Angaben sind
nicht immer richtig: Werkzeuge verknüpfen mehrere gefundene Lizenzangaben
mechanisch mit `AND` — bei HdrHistogram entstand so
`BSD-2-Clause AND CC0-1.0`, obwohl die LICENSE.txt des Projekts eine Wahl
beschreibt (Public-Domain-Abgabe, alternativ BSD-2-Clause). Auch falsche oder
veraltete Upstream-Angaben kommen vor. Ein reines Lückenfüllen ließe solche
Fehler dauerhaft im Compliance-Paket stehen — oder zwänge zu Umwegen wie
komponentenweiten Ausnahmen, die weniger dokumentieren statt mehr.

Gleichzeitig ist ein Überschreiben riskant: Die Kuratierung stellt sich
über die Quelle, auf die sich alle weiteren Prüfungen verlassen. Eine
unbegründete oder veraltete Kuratierung erzeugt schlimmeren Schaden als ein
offener Befund, weil das Paket dann falsche Lizenzangaben als zutreffend
dokumentiert.

## Entscheidung

Die Kuratierung **überschreibt** die SBOM-Angabe vollständig — sie ersetzt
den Lizenz-Ausdruck, bevor Normalisierung, Aliase und Entscheidungsauflösung
ablaufen. Als Gegenlenkung gegen das Risiko ist die `justification`
verpflichtend und nicht leer: Jede Korrektur muss ihre Evidenz benennen
(z. B. POM-Inhalt, LICENSE.txt im Repository, Prüfdatum). Begründung und
Ergebnis werden über die angereicherte SBOM ins Compliance-Paket übernommen,
sodass ein Auditor jede Überschreibung nachvollziehen kann.

## Alternativen

* **Nur Lücken füllen (Überschreiben verboten):** Sicherer gegen Missbrauch,
  lässt aber keine Korrektur nachgewiesenermaßen falscher Angaben zu; der
  konkrete HdrHistogram-Fall bliebe unlösbar. Verworfen.
* **Überschreiben mit Warnung:** Eine Warnung pro überschriebener Komponente
  würde bei legitimen, dauerhaften Kuratierungen dauerhaft rauschen und den
  strengen Modus (`--strict`) blockieren. Verworfen — die Sichtbarkeit in der
  angereicherten SBOM und im Paket ist der geeignete Nachweis.

## Konsequenzen

* Fehlerhafte SBOM-Angaben sind projektseitig korrigierbar, ohne das
  Werkzeug oder die Upstream-Quelle ändern zu müssen.
* Wer eine Kuratierung ändert, ändert die dokumentierte Compliance-Wahrheit;
  die Review-Pflicht der Kuratierungsdatei ist deshalb so ernst zu nehmen
  wie die der Policy.
* Eine Kuratierung wird nicht automatisch alt: Ändert Upstream die Lizenz,
  gilt weiterhin die Kuratierung. Die `justification` sollte deshalb Datum
  und geprüfte Version benennen.
