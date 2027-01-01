@README.md

# Zusätzliche Regeln für Agents

Bedienung, Aufbau, Grundsätze, Grenzen und nächste Schritte stehen in der README. Neues Wissen, das auch Menschen brauchen,
gehört dorthin, Begründungen für einzelne Codestellen als Kommentar in den Code. Hier stehen nur Arbeitsregeln.

- Committen und pushen nur auf ausdrücklichen Wunsch. Commit-Texte auf Deutsch.
- Vor jedem Push den Diff auf Schlüssel und interne Namen prüfen. Die echten Namen stehen in `inventar-arcane.json` und `.env`,
  beide lokal. Nie `git add -f` für ignorierte Dateien verwenden.
- Den Inhalt von `.env` nie ausgeben, auch nicht in Fehlermeldungen oder Logs.
- `produkte.json`, `inventar-arcane.json` und `bewertungen.json` sind von Hand ergänzt und nirgends gesichert: vor Änderungen kopieren, nie neu anlegen.
  Fehlen sie auf einem neuen Gerät, den Nutzer danach fragen.
- Nach Codeänderungen die Tests ausführen (`-t .` nicht weglassen, sonst schlägt ein Import fehl) und mit `bericht --offline`
  gegen die echten Daten prüfen, sofern vorhanden. Auffällige Treffer an den Quellen nachprüfen, bevor du sie als sicher meldest.
- `aktualisieren` und der erste `bericht` können länger als 2 Minuten dauern: im Hintergrund starten.
- Das Verhalten des Arcane-Auto-Updates ist nur im Quellcode von 3.5 nachgelesen, nicht ausprobiert. Nicht als getestet darstellen.
