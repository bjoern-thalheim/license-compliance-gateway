# Feature: Validierung von Source-RPM-Referenzen

**Priorität:** P1

## Hintergrund

Das LCG unterstützt die Referenzierung von Source RPMs über
`allowed_components.sources`.

Die referenzierten Dateien werden in das Compliance-Ausgabeverzeichnis
übernommen.

Bislang wird jedoch nicht ausreichend geprüft, ob ein angegebenes
Source RPM tatsächlich zur ausgelieferten Binärkomponente gehört.

Dadurch können versehentlich Source RPMs anderer Paketversionen als
Compliance-Nachweis verwendet werden.

Beispiel:

Ausgelieferte Komponente:
`audit-libs 4.2.1-2.1.hum1`

Korrespondierendes Source RPM:
`audit-4.2.1-2.1.hum1.src.rpm`

Ein Source RPM der Version `4.2.2` wäre kein ausreichender Nachweis für
die ausgelieferte Version `4.2.1`.

## Ziel

Das LCG soll referenzierte Source RPMs automatisch validieren und
sicherstellen, dass sie den in der SBOM dokumentierten Quellpaketen
entsprechen.

## Lösungsansatz

1. Referenzierte Source RPMs aus der Policy ermitteln.
2. Zugehörige Komponenten anhand der PURL identifizieren.
3. Den erwarteten Source-RPM-Dateinamen aus `upstream` auslesen.
4. Existenz und Lesbarkeit der referenzierten Datei prüfen.
5. RPM-Metadaten aus der Datei auslesen.
6. Name, Version und Release mit der erwarteten Quelle vergleichen.
7. Das Validierungsergebnis im Compliance-Report dokumentieren.

Der Vergleich muss berücksichtigen, dass der Name des Binärpakets vom
Namen des Source Packages abweichen kann.

Beispiel:

`alternatives` wird aus `chkconfig` gebaut.

## Akzeptanzkriterien

- [ ] Referenzierte Source-RPM-Dateien werden auf Existenz geprüft.
- [ ] Die Lesbarkeit der Dateien wird überprüft.
- [ ] Es wird überprüft, ob die Datei ein gültiges Source RPM ist.
- [ ] Der erwartete Source-RPM-Name wird aus der SBOM ermittelt.
- [ ] RPM-Metadaten werden ausgelesen.
- [ ] Name, Version und Release werden abgeglichen.
- [ ] Abweichende Binär- und Source-Paketnamen werden korrekt behandelt.
- [ ] Fehlende oder nicht passende Source RPMs erzeugen Fehler.
- [ ] Die Ergebnisse erscheinen im HTML-Compliance-Report.
- [ ] Erfolgreich validierte Source RPMs werden in das Compliance-Paket übernommen.
- [ ] Die Validierung kann unabhängig von der automatischen Source-RPM-Beschaffung verwendet werden.
