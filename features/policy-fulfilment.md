# Feature: Dokumentation zusätzlicher Lizenzpflichten

**Priorität:** P3

## Hintergrund

Das LCG kann bereits Lizenzfreigaben, komponentenspezifische Ausnahmen,
Lizenztexte, Copyright-Hinweise und Source-RPM-Referenzen verwalten.

Bestimmte Open-Source-Lizenzen verlangen jedoch zusätzliche Maßnahmen,
die nicht unmittelbar durch diese Mechanismen dokumentiert werden können.

Beispiele:

- Austauschbarkeit von LGPL-Bibliotheken
- Besondere Werbehinweise bei BSD-4-Clause
- Zusätzliche Hinweise zur Weitergabe
- Dokumentation technischer Maßnahmen zur Erfüllung von Lizenzpflichten

Diese Informationen sollen nicht in der bestehenden Policy-Datei gepflegt
werden, da diese primär der Lizenzfreigabe dient.

## Ziel

Das LCG soll eine optionale Konfigurationsdatei `policy-fulfilment.yaml`
unterstützen.

Darin können komponentenspezifische Maßnahmen zur Erfüllung von
Lizenzpflichten dokumentiert werden.

Die Informationen sollen automatisch in die generierten
Third-Party-Notices und den Compliance-Report übernommen werden.

## Lösungsansatz

Die Konfiguration erfolgt unabhängig von der bestehenden Lizenzpolicy.

Beispiel:

```yaml
- match: "pkg:rpm/redhat/audit-libs@4.2.1-2.1.hum1*"

  obligations:
    - type: library_replacement
      description: >
        Die Bibliothek wird dynamisch eingebunden.
        Eine kompatible modifizierte Version kann
        durch Erstellung eines abgeleiteten
        OCI-Container-Images eingebracht werden.
      status: documented
```

Die Konfiguration soll ausschließlich zusätzliche Erfüllungsmaßnahmen
dokumentieren.

Bereits vorhandene Informationen zu Lizenztexten, Source RPMs und
Copyright-Hinweisen sollen nicht erneut gepflegt werden müssen.

Eine dokumentierte Maßnahme stellt keine automatische rechtliche
Freigabe dar.

## Akzeptanzkriterien

- [ ] Eine optionale `policy-fulfilment.yaml` wird unterstützt.
- [ ] Die Datei kann über einen CLI-Parameter angegeben werden.
- [ ] Komponenten werden anhand der bestehenden PURL-Matching-Logik zugeordnet.
- [ ] Mehrere Verpflichtungen pro Komponente werden unterstützt.
- [ ] Verpflichtungstypen können strukturiert angegeben werden.
- [ ] Beschreibungen und Nachweise können dokumentiert werden.
- [ ] Ein Prüfstatus kann angegeben werden.
- [ ] Die Informationen erscheinen in den Third-Party-Notices.
- [ ] Die Informationen erscheinen im HTML-Compliance-Report.
- [ ] Bestehende Lizenzfreigaben werden dadurch nicht verändert.
- [ ] Ungültige Konfigurationen erzeugen nachvollziehbare Fehler.
- [ ] Ohne `policy-fulfilment.yaml` bleibt das bisherige Verhalten unverändert.
