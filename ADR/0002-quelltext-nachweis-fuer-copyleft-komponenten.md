# 2. Quelltext-Nachweis für Copyleft-Komponenten im Compliance-Paket

Datum: 2026-12-07

## Status

Akzeptiert

## Kontext

Copyleft-Lizenzen wie GPL-2.0-only erlauben die kommerzielle Nutzung,
verlangen bei Weitergabe aber die Erfüllung der Copyleft-Pflichten für die
betroffene Komponente: Lizenztext und Copyright-Hinweise mitführen sowie den
Quelltext **exakt der ausgelieferten Binärversion** anbieten (GPL-2.0 §3).
Das Weiterreichen des Quelltext-Angebots des Upstream-Distributors ist nur
für nicht-kommerzielle Distribution erlaubt (§3c) — wer kommerziell
ausliefert, muss selbst ein Angebot bereithalten.

In der Praxis treten solche Komponenten in Container-Images typischerweise
als eigenständige OS-Utilities auf (Beispiel: `alternatives` aus dem Paket
`chkconfig` im Red-Hat-Basis-Image). Sie werden nicht in den eigenen Code
gelinkt; die Auslieferung im selben Image ist eine bloße Zusammenstellung
("mere aggregation"), sodass das eigene Werk nicht unter die Copyleft-Klausel
fällt. Die Pflichten für die Komponente selbst bleiben aber bestehen.

Damit ergibt sich ein dreiteiliger Arbeitsablauf pro betroffener Komponente:
(1) die Komponente trotz Lizenzbefund mit rechtlicher Begründung freistellen,
(2) den Lizenztext im Compliance-Paket ablegen, (3) das exakt passende
Quelltext-Artefakt (z. B. `chkconfig-1.33-6.1.hum1.src.rpm`) beschaffen und
im Paket mitführen.

Bereits vorhanden waren die komponentenbezogene Freistellung
(`allowed_components` in der Policy) und die Lizenztext-Sammlung
(`--license-texts`). Es fehlte die Verknüpfung zwischen Komponente und
Quelltext-Artefakt sowie dessen Aufnahme ins Paket.

## Entscheidung

**Deklaration an der Ausnahme.** `allowed_components`-Einträge erhalten ein
optionales Feld `sources` mit den Dateinamen der erforderlichen
Quelltext-Artefakte. Freistellung, rechtliche Begründung (`note`) und
Quelltext-Pflicht stehen damit in einer zusammenhängenden Einheit in der
Policy: Wer die Ausnahme löscht, löscht die Pflicht mit — und ein Reviewer
sieht in einem Diff alles Zusammengehörige.

```yaml
allowed_components:
  - match: pkg:rpm/redhat/alternatives@1.33-6.1.hum1*
    note: "Eigenständiges OS-Utility, mere aggregation, keine Verlinkung."
    sources: [chkconfig-1.33-6.1.hum1.src.rpm]
```

**Kopieren statt Referenzieren.** `lcg build` kopiert deklarierte Artefakte
aus dem per `--source-code-dir` benannten Verzeichnis in `sources/` im Paket.
Das Paket ist dadurch in sich geschlossen und auditfest; das Manifest hasht
die Artefakte wie alle anderen Paketdateien. Geliefert wird nur für
Komponenten, die tatsächlich in der SBOM vorkommen — eine
projektübergreifend geteilte Policy schlägt nicht wegen Artefakten fremder
Projekte fehl.

**Fehlende Artefakte sind Fehler.** Fehlt ein deklariertes Artefakt oder das
Verzeichnis, entsteht der Error-Finding `source_missing` (Exit-Code 1): Eine
Compliance-Behauptung ohne beigelegten Nachweis wäre haltlos, deshalb ist der
Default streng und nicht warnend.

## Alternativen

* **Eigene Mapping-Datei (JSON/YAML) für Komponente ↔ Artefakt:** Trennt
  Projektdaten sauberer von der Policy, entkoppelt aber Ausnahme und
  Erfüllungsbedingung — beide können dann unabhängig voneinander veralten.
  Verworfen zugunsten der Kohäsion an der Ausnahme.
* **Quelltext-Angebot nur als Verweis dokumentieren:** Spart Speicher und
  Bandbreite im Paket, verlagert die Pflicht aber auf die dauerhafte
  Verfügbarkeit einer externen Quelle. Da ein src.rpm typischerweise klein
  ist (im Beispiel ca. 250 KB), überwiegt die Beweissicherheit der Kopie.
  Für sehr große Artefakte (z. B. Kernel) kann später eine Referenzierungs-
  option ergänzt werden.
* **Lizenz global whitelisten statt komponentenbezogener Ausnahme:** Würde
  GPL-2.0-only auch in gelinktem Anwendungscode erlauben — genau der Fall,
  der unbedingt verhindert werden muss. Die Whitelist-Ausnahme bleibt daher
  bewusst komponentenscharf.

## Konsequenzen

* Der projektseitige Arbeitsablauf für eine Copyleft-Komponente ist:
  Quelltext-Artefakt der exakt ausgelieferten Version beschaffen (für
  Red-Hat-Hummingbird-Pakete z. B. aus dem offiziellen Source-Repository),
  im `--source-code-dir` ablegen, Ausnahme mit `note` (rechtliche Einordnung)
  und `sources` in der Projekt-Policy dokumentieren, Lizenztext im
  `--license-texts`-Verzeichnis ablegen, Copyright-Hinweise über das
  `--notices`-Verzeichnis nachführen.
* Der Umkehrschluss ist bewusst **nicht** implementiert: Komponenten mit
  Copyleft-Lizenz ohne deklarierte Quellen werden nicht automatisch
  angemahnt. Das ist als eigenes Feature vorgemerkt
  (`features/copyleft-quelltext-erzwingen.md`), weil es eine kuratierte
  Copyleft-Lizenzliste und Ausnahmen für Daten- oder Dokumentationspakete
  braucht.
* Das reibungslose Wiederholen eines Builds in dasselbe Zielverzeichnis
  erforderte eine präzise Aufräumlogik: Entfernt wird nur, was ein früherer
  Build laut seinem `manifest.json` erzeugt hat; Benutzerdateien werden nie
  gelöscht, und Inputs werden vor jeder Mutation des Ausgabeverzeichnisses
  in ein Staging-Verzeichnis kopiert, damit ein abgebrochener Build kein
  zuvor gültiges Paket zerstört.
* Diese Entscheidung dokumentiert den technischen Umgang und ersetzt keine
  Rechtsberatung; die Freigabe copyleft-behafteter Distribution bleibt eine
  Unternehmensentscheidung.
