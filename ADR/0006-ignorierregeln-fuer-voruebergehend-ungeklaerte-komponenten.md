# 6. Ignorierregeln für vorübergehend ungeklärte Komponenten

Datum: 2026-12-10

## Status

Akzeptiert

## Kontext

Bei der Lizenzprüfung können Komponenten auftreten, deren Lizenzierung oder
Compliance-Anforderungen nur mit erheblichem Aufwand geklärt werden können.

Diese Fälle sollen die Bearbeitung anderer Komponenten nicht blockieren.

Beispiel: RPM-Betriebssystemkomponenten mit GPL-Lizenztypen erfordern
Einzelfallentscheidungen wegen der Copyright-Attributionen, die nicht
effizient neben der übrigen Abarbeitung getroffen werden können.

## Entscheidung

Das LCG unterstützt explizite Ignorierregeln (`ignored_components` in der
Policy), um solche Komponenten vorübergehend aus der Compliance-Bewertung
auszuschließen.

Die Regeln matchen über zwei frei kombinierbare Kriterien (UND-verknüpft,
mindestens eines Pflicht): `match` auf Name/PURL/`name@version` mit
Trailing-`*`-Prefix und `license` als Glob über die Lizenz-IDs der
Komponente (`*` matcht beliebige Teilstrings, Groß-/Kleinschreibung
irrelevant — `GPL-*` erfasst die ganze GPL-Familie, `*GPL*` auch LGPL).
Lizenz-Kriterien wirken auf die normalisierten SPDX-IDs; ein
unparsebarer Ausdruck liefert keine Lizenz-Kandidaten und kann daher
nur über `match` ignoriert werden.

Die Regeln müssen begründet (`justification` ist Pflicht) und im Report
transparent dargestellt werden: Der HTML-Report erhält einen eigenen
Abschnitt „Ignorierte Libraries", der pro Regel den `match`-Ausdruck, die
Begründung und alle durch die Regel ausgeschlossenen Libraries mit Name,
Version und PURL aufführt — auch Regeln ohne Treffer.

Eine Ignorierregel stellt ausdrücklich keine Lizenzfreigabe dar.

### Vorrang der Regelarten

Trifft mehr als eine Regelart auf eine Komponente zu, gilt:

1. `denied_components` schlägt alles — das explizite Veto bleibt ein Fehler.
2. `allowed_components` schlägt `ignored_components` — eine dokumentierte,
   gegebenenfalls mit Quelltext-Nachweis versehene Freigabe wird nicht
   versehentlich durch eine grobe Ignorierregel (z. B. `pkg:rpm/redhat/*`)
   ausgehebelt.
3. Erst dann greift `ignored_components`.

Ignorierte Komponenten erzeugen keine Befunde, und für sie werden weder
Lizenztexte noch Attributionen eingesammelt — sie sind vollständig aus der
Bewertung ausgeschlossen, bleiben aber im Komponentenbestand und werden in
der angereicherten SBOM mit `lcg:ignored` und `lcg:ignore-justification`
gekennzeichnet.

## Konsequenzen

- Ungeklärte Komponenten können zurückgestellt werden.
- Die übrige Compliance-Prüfung kann fortgesetzt werden.
- Ignorierte Komponenten bleiben nachvollziehbar.
- Die Verantwortung für die spätere Klärung liegt außerhalb des LCG.
- Die Copyleft-Pflichten ignorierte Komponenten betreffend bestehen rechtlich
  fort — die Ignorierregel dokumentiert lediglich die Zurückstellung, sie
  erfüllt keine Lizenzpflicht. Dies ist eine organisatorische Entscheidung
  des jeweiligen Projekts (siehe ADR 0007).
