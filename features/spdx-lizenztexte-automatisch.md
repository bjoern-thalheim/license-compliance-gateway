# Feature: Automatische Bereitstellung von SPDX-Lizenztexten

**Priorität:** P1

## Hintergrund

Das License-Compliance-Gateway (LCG) benötigt für die Erstellung der
Third-Party-Notices die vollständigen Lizenztexte der verwendeten
Open-Source-Komponenten.

Derzeit müssen diese Texte manuell im Verzeichnis `license-texts/`
hinterlegt werden. Die Dateinamen müssen dabei den SPDX-Identifiern
entsprechen.

Das führt zu redundanten Dateien, beispielsweise bei `GPL-3.0-only` und
`GPL-3.0-or-later`, die denselben Lizenztext verwenden.

Außerdem müssen Standardlizenztexte wie MIT, Apache-2.0 oder GPL manuell
beschafft werden.

## Ziel

Das LCG soll Standardlizenztexte automatisch anhand ihrer SPDX-Identifier
auflösen und bereitstellen.

Dazu soll eine versionierte SPDX-Lizenztextsammlung verwendet werden.

Projektbezogene Lizenztexte im Verzeichnis `license-texts/` sollen
weiterhin unterstützt werden und Vorrang vor den Standardtexten haben.

## Lösungsansatz

1. SPDX-Identifier aus den effektiven Lizenzinformationen ermitteln.
2. Prüfen, ob ein projektspezifischer Lizenztext vorhanden ist.
3. Andernfalls den Lizenztext aus dem SPDX-Katalog beziehen.
4. Lizenztexte und gegebenenfalls erforderliche Ausnahmetexte bereitstellen.
5. Identische Lizenztexte in der Ausgabe nicht unnötig duplizieren.
6. Die verwendete SPDX-Katalogversion dokumentieren.

Die Verarbeitung muss reproduzierbar und ohne Internetzugriff zur Laufzeit
möglich sein.

## Akzeptanzkriterien

- [ ] Standardlizenztexte werden automatisch anhand des SPDX-Identifiers aufgelöst.
- [ ] Die SPDX-Lizenztextsammlung ist versioniert.
- [ ] Die Verarbeitung funktioniert vollständig offline.
- [ ] Benutzerdefinierte Lizenztexte haben Vorrang.
- [ ] Unterschiedliche SPDX-Identifier können denselben Lizenztext referenzieren.
- [ ] Lizenztexte für `WITH`-Ausnahmen werden berücksichtigt.
- [ ] Bei LGPL-3.0 wird zusätzlich der erforderliche GPL-3.0-Lizenztext berücksichtigt.
- [ ] Fehlende Lizenztexte erzeugen weiterhin einen Fehler.
- [ ] Die verwendete SPDX-Katalogversion wird im Compliance-Report dokumentiert.
- [ ] Bestehende Konfigurationen bleiben kompatibel.
