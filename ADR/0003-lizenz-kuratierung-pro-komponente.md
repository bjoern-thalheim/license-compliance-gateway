# 3. Lizenz-Kuratierung pro Komponente

Datum: 2026-12-07

## Status

Akzeptiert

## Kontext

SBOM-Erzeuger wie Syft lesen Lizenzinformationen aus den Metadaten der
gefundenen Artefakte. Gerade ältere Maven-Artefakte deklarieren in ihrem POM
keine Lizenz — in der SBOM fehlt das `licenses`-Feld dann komplett, und die
Prüfung meldet `license_missing`. Beispiele aus einer realen Image-SBOM:
`antlr:antlr:2.7.7` und `org.antlr:antlr-runtime:3.5.3`, deren Lizenzen sich
aber zuverlässig recherchieren lassen (beide BSD).

Die vorhandenen Mechanismen decken das nicht ab: Aliase wirken nur innerhalb
eines vorhandenen Lizenzstrings, Decisions lösen nur `OR`-Wahlen auf, und
eine `allowed_components`-Ausnahme würde die Lizenzprüfung der Komponente
vollständig abschalten, statt die recherchierte Lizenz zu dokumentieren —
Lizenztext und Whitelist-Prüfung blieben dann falsch.

## Entscheidung

Eine projektseitige **Kuratierungsdatei** deklariert Lizenzen pro Komponente:

```yaml
- match: pkg:maven/antlr/antlr@2.7.7
  license: BSD-3-Clause
  justification: "Das Maven-POM deklariert BSD; geprüft am 2026-12-07."
```

Übergeben wird sie per `--curations` (Datei oder Verzeichnis mit YAML/JSON,
analog zu `--decisions`); der HTTP-Service nimmt sie als `curations`-Liste im
Request entgegen. In `resolve_one` wird die passendste Kuratierung vor jeder
weiteren Verarbeitung so eingesetzt, **als stünde sie in der SBOM**:
Normalisierung, Aliase, Mehrfachlizenz-Entscheidungen, Whitelist-Prüfung,
Lizenztext-Einsammlung und Notices laufen unverändert. Das Matching nutzt
dieselbe Spezifitätslogik wie Decisions (purl > `name@version` > name >
`*`-Präfix), damit Kuratierungen versionsgenau erfolgen können.

Die Kuratierung ist im Ergebnis sichtbar: Die angereicherte SBOM des Pakets
trägt die Properties `lcg:curation` und `lcg:curation-justification` —
welche Lizenz gilt und auf welcher Evidenz das beruht.

Jeder Eintrag muss eine nicht-leere `justification` tragen (im Modell
erzwungen), weil die Kuratierung die SBOM-Angabe **überschreibt** — siehe
ADR 0004.

## Alternativen

* **Nur Lücken füllen, vorhandene Angaben unangetastet lassen:** Verworfen,
  siehe ADR 0004.
* **Missbrauch der vorhandenen Mechanismen:** `allowed_components` schaltet
  die Lizenzprüfung ganz ab; eine Decision für eine Wahl zu nutzen, die es
  gar nicht gibt, erzeugt falsche Dokumentation. Beides verworfen.
* **Kuratierung als Teil der Policy:** Die Policy beschreibt Regeln des
  Unternehmens; die Kuratierung ist projektbezogene Recherche über konkrete
  Artefakte. Wie Decisions gehört sie deshalb in eigene Projektdaten, nicht
  in die Policy.

## Konsequenzen

* `license_missing` und falsche SBOM-Lizenzen werden ohne Tool-Auskunft
  abgearbeitet: Recherche einmal dokumentieren, danach läuft die normale
  Pipeline inklusive Whitelist und Lizenztext-Pflicht.
* Die Kuratierungsdatei ist Projektdokumentation und unterliegt wie die
  Decisions der Review-Pflicht des Projekts; die Pflicht-`justification`
  macht die Evidenzlage prüfbar.
* Eine versionsunscharfe Kuratierung (nur `name`) ist möglich, aber riskant:
  Lizenzen können sich zwischen Versionen ändern. Die Spezifitätsordnung
  stellt sicher, dass eine genauere Angabe eine grobe überstimmt.
