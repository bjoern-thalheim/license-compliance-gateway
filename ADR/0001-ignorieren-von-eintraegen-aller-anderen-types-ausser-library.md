# 1. Ignorieren von Einträgen aller anderen types außer "library"

Datum: 2026-12-01

## Status

Akzeptiert

## Kontext

CycloneDX-SBOMs enthalten Einträge unterschiedlicher Typen (`type`), z. B.
`library`, `file`, `operating-system` oder `application`. Werkzeuge wie Syft
schreiben zusätzlich zu den eigentlichen Bibliotheken jede beobachtete Datei
als eigenen Eintrag mit `type: file` in die SBOM — inklusive der JAR-Dateien,
die bereits als `library`-Eintrag mit Lizenz erfasst sind. Diese `file`-Einträge
deklarieren in der Regel keine Lizenz, weil es sich um einzelne Dateien
(Konfigurationsdateien, Shared Objects, Zertifikate, Kopien der JARs) handelt
und nicht um distributionsrelevante Pakete.

In einer realen Image-SBOM führte das zu 2787 Komponenten mit 2816
`license_missing`-Fehlern, von denen rund 2400 reines Rauschen aus
`file`-Einträgen waren. Die eigentliche Abarbeitungsliste sind die Einträge vom
Typ `library` — sie reichen für die Lizenzprüfung aus.

## Entscheidung

Beim Einlesen der SBOM werden Einträge über eine Positivliste gefiltert:
Nur Einträge, deren `type` in `INCLUDED_COMPONENT_TYPES` (`src/lcg/sbom.py`)
enthalten ist — aktuell ausschließlich `library` —, gelangen in die Pipeline.
Alle anderen Einträge sowie Einträge ohne `type`-Feld werden nicht beachtet.
Die Positivliste ist bewusst als Liste angelegt, damit weitere Typen bei Bedarf
leicht ergänzt werden können.

Der Abgleich ist case-sensitiv, da die CycloneDX-Spezifikation die Werte des
`type`-Feldes als feste, durchgängig kleingeschriebene Enumeration definiert
(u. a. `library`, `file`, `operating-system`).

Es wird bewusst kein Schalter auf Kommandozeilenebene angeboten, um die
Filterung abzuschalten oder zu konfigurieren.

## Alternativen

* **Einträge ohne Lizenzangabe ignorieren:** Statt nach Typ könnte man alle
  Einträge ohne deklarierte Lizenz überspringen. Das verwässert jedoch die
  Prüfung: Eine Bibliothek ohne Lizenz ist kein Freifahrtschein, sondern ein
  rechtliches Risiko, das sichtbar bleiben und bearbeitet werden muss
  (Whitelist-Ausnahme oder Klärung). Zudem blieben lizenzierte
  `file`-Duplikate weiterhin als Doppelzählung im Report.
* **Filterung in der Evaluierung statt beim Einlesen:** Die Typprüfung könnte
  auch erst in `evaluate.py` erfolgen. Dann würden die irrelevanten Einträge
  aber weiterhin in Komponentenzählung, HTML-Report und Compliance-Paket
  auftauchen. Die Filterung am Eingang (`sbom.py`) sorgt dafür, dass alle
  nachgelagerten Schritte konsistent nur echte Pakete sehen.

## Konsequenzen

* Reports, Findings und Zählungen enthalten nur noch Einträge vom Typ
  `library`; die abarbeitbare Liste schrumpft auf die tatsächlich relevanten
  Pakete (im genannten Beispiel von 2816 auf 330 Fehler bei 301 Komponenten).
* Sollen künftig andere Typen bewertet werden (z. B. `framework` oder
  `application`), müssen Anpassungen am Code vorgenommen werden: Die Positivliste
  `INCLUDED_COMPONENT_TYPES` in `src/lcg/sbom.py` ist um den gewünschten Typ zu
  ergänzen. Ein Konfigurations- oder Kommandozeilenschalter existiert nicht.
* `file`-Einträge gehen auch nicht in das Compliance-Paket ein; wer ein
  forensisches Vollinventar benötigt, muss auf die rohe SBOM zurückgreifen.
