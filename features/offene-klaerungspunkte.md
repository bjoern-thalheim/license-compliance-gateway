# Feature: Strukturierte Erfassung offener Klärungspunkte pro Komponente

**Priorität:** P1 — **Status: umgesetzt**

## Hintergrund

Die Compliance-Klärung einzelner Komponenten ist oft ein Prozess über
mehrere Teilschritte: Die Lizenz ist recherchiert und kuratiert, die
Copyright-Attribution ist hinterlegt — aber das Quelltext-Angebot fehlt
noch, oder eine rechtliche Einzelfallentscheidung steht aus.

Heute bildet das LCG diesen Zwischenstand nicht ab: Eine Komponente ist
entweder fehlerfrei bewertet, bemängelt oder vollständig ignoriert. Die
Ignorierregeln (ADR 0006) dokumentieren zwar eine Begründung, erfassen
aber nicht strukturiert, *was bereits geklärt ist* und *welche Punkte
noch offen sind*. Dieses Wissen liegt derzeit außerhalb des Werkzeugs
und geht bei der nächsten Bewertung verloren.

Konkrete Beispiele:

- **jrt-fs**: Lizenz kuratiert (`GPL-2.0-only WITH Classpath-exception-2.0`),
  Lizenztext hinterlegt, Copyright-Notices hinterlegt — offen ist noch das
  korrespondierende Quelltext-Angebot (OpenJDK-SRPM) und die finale
  rechtliche Bewertung.
- **Ignorierte GPL-lizenzierte OS-Dependencies**: Pauschal zurückgestellt,
  aber ohne Aufstellung, welche Einzelprüfungen (Attribution, Quelltext,
  Verlinkungsanalyse) pro Komponente noch ausstehen.

## Ziel

Das LCG soll offene Klärungspunkte pro Komponente **strukturiert**
erfassen und im Compliance-Report darstellen, sodass:

- jederzeit nachvollziehbar ist, was zu einer Komponente bereits entschieden
  und geleistet wurde;
- jederzeit nachvollziehbar ist, welche Punkte noch ungeklärt sind;
- nichts implizit „vergessen" wird — offene Punkte sind Teil des
  Compliance-Berichts und damit des prüfbaren Artefakts.

## Lösungsansatz

1. Neue Konfiguration (z. B. `open_items` in der Policy oder eigene
   YAML-Datei analog zu den Curations) mit Einträgen pro Komponente:
   - `match` (bestehende Matching-Logik mit Wildcards),
   - `done`: Liste der bereits erledigten Klärungsschritte (Freitext,
     z. B. „Lizenz kuratiert", „Attribution hinterlegt"),
   - `open`: Liste der offenen Punkte (Freitext, z. B. „Quelltext-Angebot
     beschaffen", „Einzelfallentscheidung Attribution"),
   - optional `note` für Kontext/Verweise (z. B. Ticket- oder ADR-Verweis).
2. Die Einträge werden beim Build ausgewertet und den Komponenten
   zugeordnet.
3. Der HTML-Report erhält einen eigenen Abschnitt „Offene Klärungspunkte"
   mit einer Zeile je Komponente: erledigte und offene Punkte
   gegenübergestellt.
4. Der maschinenlesbare JSON-Report und die angereicherte SBOM enthalten
   dieselbe Information (nachvollziehbar und weiterverarbeitbar).
5. Offene Punkte verändern die Bewertung nicht — sie sind Dokumentation,
   keine neue Befund-Kategorie. Komponenten mit offenen Punkten dürfen
   nicht als vollständig geklärt *wirken*; die Darstellung im Report muss
   das unübersehbar machen.
6. Offene Punkte sollen auch an Ignorierregeln hängen können, damit für
   pauschal zurückgestellte Gruppen (z. B. GPL-OS-Dependencies) die
   ausstehenden Einzelprüfungen festgehalten werden.

## Akzeptanzkriterien

- [x] Offene und erledigte Klärungspunkte können strukturiert pro Komponente erfasst werden.
- [x] Das Matching nutzt die bestehende PURL-/Namenslogik einschließlich Wildcards.
- [x] Der HTML-Report zeigt pro Komponente erledigte und offene Punkte.
- [x] Der JSON-Report enthält die Klärungspunkte maschinenlesbar.
- [x] Die angereicherte SBOM dokumentiert die Klärungspunkte als Properties.
- [x] Einträge ohne Treffer in der SBOM werden im Report sichtbar gemacht (veraltete Einträge fallen auf).
- [x] Komponenten mit offenen Punkten sind im Report eindeutig als „nicht vollständig geklärt" erkennbar.
- [x] Klärungspunkte können auch für durch Ignorierregeln ausgenommene Komponenten erfasst werden.
- [x] Bestehende Konfigurationen bleiben kompatibel.
