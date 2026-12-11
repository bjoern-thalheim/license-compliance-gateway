# Feature: Automatische Beschaffung von Source RPMs

**Priorität:** P2

## Hintergrund

Bei der Weitergabe von Container-Images mit GPL- oder LGPL-lizenzierten
Betriebssystemkomponenten kann die Bereitstellung des korrespondierenden
Quellcodes erforderlich sein.

Das LCG unterstützt bereits die Referenzierung lokaler Source RPMs über
`allowed_components.sources`.

Die Dateien müssen jedoch manuell beschafft und im Projektverzeichnis
`sources/` abgelegt werden.

Für Red Hat Hardened Images stehen Source RPMs über das
Hummingbird-Repository zur Verfügung.

Die benötigten Source-RPM-Dateinamen sind häufig bereits in den
Package-URLs der SBOM enthalten.

Beispiel:

`pkg:rpm/redhat/bash@5.3.20-2.hum1?arch=x86_64&upstream=bash-5.3.20-2.hum1.src.rpm`

## Ziel

Das LCG soll Source RPMs anhand der SBOM-Metadaten automatisch aus
konfigurierten RPM-Repositories beschaffen können.

Die Beschaffung soll optional erfolgen. Ein Offline-Betrieb mit bereits
vorhandenen Source RPMs muss weiterhin möglich sein.

## Lösungsansatz

1. RPM-Komponenten aus der SBOM identifizieren.
2. Den Source-RPM-Dateinamen aus dem PURL-Parameter `upstream` ermitteln.
3. Bereits vorhandene Dateien im lokalen `sources/`-Verzeichnis erkennen.
4. Fehlende Source RPMs aus einem konfigurierten Repository herunterladen.
5. Paketname, Version und Release überprüfen.
6. SHA-256-Prüfsummen dokumentieren.
7. Heruntergeladene Dateien im lokalen `sources/`-Verzeichnis ablegen.

Die Beschaffung soll als expliziter Vorbereitungsschritt ausführbar sein.

Es soll keine automatische Beschaffung sämtlicher RPM-Quellen erfolgen,
sondern nur für die entsprechend konfigurierten oder angeforderten
Komponenten.

## Akzeptanzkriterien

- [ ] Source-RPM-Dateinamen werden aus dem PURL-Parameter `upstream` ermittelt.
- [ ] RPM-Repositories können konfiguriert werden.
- [ ] Red Hat Hummingbird Source RPMs werden unterstützt.
- [ ] Exakte Paketversionen werden angefordert.
- [ ] Bereits vorhandene Dateien werden nicht erneut heruntergeladen.
- [ ] SHA-256-Prüfsummen werden ermittelt und dokumentiert.
- [ ] Die Authentizität heruntergeladener Pakete kann überprüft werden.
- [ ] Fehlende Pakete erzeugen nachvollziehbare Fehlermeldungen.
- [ ] Ein Download einer abweichenden Version erfolgt nicht automatisch.
- [ ] Der bisherige Offline-Betrieb bleibt unverändert möglich.
- [ ] Die Source-RPM-Beschaffung kann unabhängig von der Compliance-Prüfung ausgeführt werden.
