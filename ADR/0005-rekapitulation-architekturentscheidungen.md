# 5. Rekapitulation der Architekturentscheidungen

Datum: 2026-12-08

## Status

Akzeptiert

## Kontext

Im Verlauf der Arbeit am License-Compliance-Gateway wurden eine Reihe von
Architekturentscheidungen getroffen, die in den ADRs 0001–0004 und in den
jeweiligen Implementierungen niedergelegt sind. Dieser ADR rekapituliert
die übergreifenden Entscheidungen als bereits getroffene Festlegungen und
dient als verbindliche Zusammenfassung. Einzelne Entscheidungen, die in
eigenen ADRs detailliert begründet sind, werden hier referenziert.

## Entscheidungen

| Nr. | Entscheidung | Begründung |
|-----|--------------|------------|
| E1 | Syft-SBOM bleibt einzige SBOM-Eingabe | Beschreibt das tatsächlich ausgelieferte Container-Image |
| E2 | CycloneDX-Maven-SBOM dient nur zur Recherche | Liefert bessere Maven-Lizenzmetadaten, wird aber nicht als Werkzeugeingabe verwendet |
| E3 | Lizenz-Aliase bleiben eigenständig | Normalisieren unterschiedliche Lizenzbezeichnungen (siehe `--license-aliases`) |
| E4 | Curations bleiben komponentenspezifisch | Korrigieren fehlende oder falsche Lizenzangaben (siehe ADR 0003 und 0004) |
| E5 | Eigene Komponenten werden ausgeschlossen | Keine Drittanbieterkomponenten; Ausschluss über `allowed_components` |
| E6 | Starke Copyleft-Lizenzen nicht pauschal erlauben | Schutz der Closed-Source-Anwendung; keine generelle Whitelist-Aufnahme von GPL/AGPL |
| E7 | Eigenständige GPL-OS-Programme über `allowed_components` freigeben | Dokumentierte Einzelfallentscheidung (mere aggregation, siehe ADR 0002) |
| E8 | Source RPMs über `allowed_components.sources` referenzieren | Korrespondierenden Quellcode mitliefern (siehe ADR 0002) |
| E9 | Copyright-Hinweise über `notices/` bereitstellen | Erforderliche Attribution, wenn die SBOM kein Copyright-Feld liefert |
| E10 | Lizenztexte zentral über `license-texts/` bereitstellen | Vermeidung mehrfacher Lizenztexte |
| E11 | LGPL-Austauschbarkeit zunächst zurückstellen | Separater technischer Nachweis, der bei Bedarf nachgeholt wird |
| E12 | `policy-fulfilment.yaml` zunächst nicht implementieren | Erst bei tatsächlichem Bedarf (vorgemerkt als Feature) |

## Konsequenzen

- Die Syft-SBOM des Container-Images ist die alleinige verbindliche
  Eingabe; alle anderen Informationsquellen (Maven-SBOM, Recherche) fließen
  ausschließlich über die projektseitigen Kuratierungs- und Alias-Dateien
  in die Bewertung ein.
- Fehlende oder falsche Lizenzinformationen werden nicht in der SBOM
  selbst korrigiert, sondern über dokumentierte, begründungspflichtige
  Projektdateien (E3, E4).
- Copyleft-Komponenten erfordern immer eine Einzelfallprüfung (E6, E7);
  das Werkzeug erzwingt mit `source_missing`, dass deklarierte Quelltexte
  auch tatsächlich vorliegen (E8).
- Die zurückgestellten Punkte (E11, E12) sind als mögliche Features im
  Verzeichnis `features/` vorgemerkt; eine Implementierung erfolgt erst
  bei nachgewiesenem Bedarf.
