# cvecontrol

Zeigt je Server und Anwendung, welches Upgrade wie viele CVEs **der Anwendung selbst** behebt,
sortiert nach Dringlichkeit. Paket-CVEs innerhalb der Images sind nicht enthalten.

Benötigt nur Python ab 3.9 und Git, keine weiteren Pakete.

Lege zuerst deine eigene Produktzuordnung an. Sie bleibt lokal, ebenso Inventar und Berichte:

```bash
cp produkte.beispiel.json produkte.json
```

## Benutzung

```bash
python3 -m cveabgleich aktualisieren
```

Lädt die öffentliche OpenCVE-Datenbasis nach `~/.cache/cve-abgleich`. Der erste Lauf dauert länger,
danach werden nur Änderungen geholt.

```bash
python3 -m cveabgleich arcane
```

Liest die laufenden Container aller Agents aus Arcane und schreibt `inventar-arcane.json`
(Einrichtung siehe unten). Ohne Arcane pflegst du `inventar.json` von Hand,
Vorlage ist `inventar.beispiel.json`.

```bash
python3 -m cveabgleich zuordnen
```

Schlägt für noch unbekannte Images passende OpenCVE-Produkte vor. Die richtigen trägst du in
`produkte.json` ein. Oft gehören mehrere Namen zu einer Anwendung.

```bash
python3 -m cveabgleich bericht --html bericht.html
```

Gibt die Rangliste aus. Weitere Optionen: `--json DATEI`, `--offline`.

```bash
python3 -m cveabgleich tags
```

Empfiehlt je Container einen Tag für das Compose, unter dem nur Fehlerkorrekturen ankommen (siehe unten).

## Arcane einrichten

Gebaut nach dem Quellcode von Arcane 3.5 und getestet gegen eine nachgestellte API; Version 3 ist Voraussetzung.

1. In Arcane **System → API Keys → Create API Key** öffnen und ein Ablaufdatum setzen.
2. Nur diese drei Berechtigungen wählen: `environments:list`, `containers:list` und `images:read`.
   Keinen persönlichen Schlüssel unter **Account → API keys** verwenden, der hat alle Rechte deines Kontos.
3. Vorlage kopieren, dann Adresse und Schlüssel in `.env` eintragen:

```bash
(umask 077; cp .env.example .env)
```

`.env` ist von Git ausgeschlossen und muss nur für dich lesbar sein, sonst bricht das Programm ab.
Bereits gesetzte Umgebungsvariablen haben Vorrang.

Das Programm stellt nur GET-Anfragen, folgt keinen Weiterleitungen und verlangt außerhalb privater IP-Adressen https.
Umgebungsvariablen von Containern werden nicht abgerufen, nur die in den Images hinterlegten.

Die Version wird in dieser Reihenfolge bestimmt: genauer Tag, Versionsvariable des Images
(z. B. `REDIS_VERSION`), Versions-Label. Bleibt sie unbekannt, trage `version` in `inventar-arcane.json` ein.
Die Angabe gilt, bis sich das Image ändert.

Ist ein Agent nicht erreichbar, bleibt sein letzter Stand erhalten und wird im Bericht gekennzeichnet.

## Dateien

`inventar-arcane.json` wird bevorzugt, sonst gilt `inventar.json`. Eine andere Datei wählst du mit `--inventar DATEI`
vor dem Befehl. Felder:

| Feld | Bedeutung |
|---|---|
| `image` | Image mit Tag, Pflichtfeld |
| `server`, `name` | frei wählbar |
| `version` | nötig, wenn der Tag keine genaue Version enthält (`latest`, `8.2`) |
| `neueste` | optional: verfügbare Version, deren Wirkung geprüft werden soll |

`produkte.json`: Zuordnung von Image zu OpenCVE-Produkten.

- `produkte`: eindeutige Produktnamen im Format `hersteller/produkt`
- `name`: Anzeigename; Images mit denselben Produkten und derselben Version stehen in einer Zeile
- `ignorieren`: `true` blendet ein Image aus, z. B. eigene Images; `grund` erscheint am Ende des Berichts
- `pruefen`: Text, der statt eines Abgleichs unter „Prüfen“ erscheint, z. B. wenn ein Image anders zählt als das Produkt
- `sammel`: Sammelnamen eines Herstellers für mehrere Komponenten; Treffer gelten als „unklar“

## Stacks

Container desselben Compose-Projekts gehören zu einem Stack (aus Arcane, von Hand: Feld `stack`). Es gibt drei Fälle:

- **komplett**: Der Hersteller pflegt alle Container gemeinsam, z. B. Sentry, Harbor und OpenCVE. Der Stack steht als
  ein Eintrag im Bericht. Die Dringlichkeit richtet sich danach, was das aktuelle Release des Herstellers behebt.
  Behebt es nichts, steht der Stack unter „Wartet auf Hersteller“.
- **vorlage**: Der Hersteller veröffentlicht ein Compose-Beispiel, z. B. Zammad oder Cal.com. Datenbank und Cache
  bleiben eigene Einträge, mit dem Hinweis, welche Version die aktuelle Vorlage nutzt.
- **ohne Regel**: Jeder Container ist ein eigener Eintrag.

Zu einzelnen Containern steht dabei, ob es genügt, das Image neu zu ziehen (beweglicher Tag wie `postgres:16`), oder ob
der Tag im Compose geändert werden muss (`postgres:16.3`).

Die mitgelieferten Regeln stehen in [cveabgleich/stacks.json](cveabgleich/stacks.json). Eigene Regeln im selben Format
in `stacks.json` haben Vorrang; diese Datei bleibt lokal.

## Tags für automatische Patches

Der Befehl `tags` liest die Tags aus der Registry und empfiehlt den Versionszweig, z. B. `traefik:v3.7` oder `postgres:16`.
Bei PostgreSQL ist die zweite Stelle die Patch-Version, daher genügt dort die Hauptversion.

- Die Variante (`-alpine`) bleibt erhalten.
- Ein Tag wird nur empfohlen, wenn er in der Registry auf die neueste Version seines Zweigs zeigt.
- Behebt ein anderer Zweig mehr Lücken, wird dieser vorgeschlagen. Ein Wechsel der Hauptversion steht getrennt dabei.
- Gibt es keinen solchen Tag, nennt der Befehl Arcane-Labels. Arcane sucht dann selbst nach neuen Patch-Versionen
  und ändert den Tag im Compose. Das setzt voraus, dass Arcane das Projekt verwaltet.

Abgefragt werden nur öffentliche Registries (Docker Hub, GHCR, Quay, GitLab, n8n), ohne Anmeldung. Für Images aus einem
eigenen Proxy trägst du in `produkte.json` das Original ein: `"quelle": "docker.io/library/postgres"`.

In Arcane empfiehlt sich dazu der Auto-Update-Modus `include`. Dann werden nur Container aktualisiert, die dieses Label tragen:

```yaml
labels:
  com.getarcaneapp.arcane.updater: "true"
```

Im Modus `exclude` (Vorgabe) aktualisiert Arcane alle Container, auch einzelne Bestandteile von Stacks wie Sentry.

## So wird entschieden

Der Eintrag des Melders (MITRE) und NVD werden getrennt ausgewertet. Die Versionsbereiche von OpenCVE
zählen nur, wenn der Eintrag des Melders nicht auswertbar ist: Sie sind davon abgeleitet und teils zu weit gefasst.

- **betroffen**: mindestens eine Quelle sagt ja, keine widerspricht
- **nicht betroffen**: mindestens eine Quelle sagt nein, keine widerspricht
- **unklar**: Widerspruch, unlesbare Angaben, ungenaue Version oder nur unter Windows o. Ä.

| Stufe | Regel |
|---|---|
| Sofort | laut KEV oder CISA aktiv ausgenutzt |
| Diese Woche | CVSS ab 9, EPSS ab 10 %, oder CVSS ab 7 und ohne Login über das Netz angreifbar |
| Regulär | übrige Upgrades mit Fix |
| Wartet auf Hersteller | komplett gepflegter Stack, dessen aktuelles Release keine der Lücken behebt |
| Kein Fix bekannt | betroffen, aber keine behobene Version in den Daten |
| Prüfen | nur unklare Treffer, fehlende Zuordnung oder Version |

## Grenzen

- Ob eine Lücke im konkreten Einsatz ausnutzbar ist, wird noch nicht bewertet.
- „nach 1.4“ heißt: Die Quelle nennt nur die letzte betroffene Version, nicht die behobene.
- Zielversionen stammen aus den CVE-Daten. Ob dazu ein Image existiert, wird nicht geprüft.
  Bei Nextcloud nennen die Daten zum Beispiel auch vierstellige Versionen, die es nur in der Enterprise-Ausgabe gibt.
- Lokale Abweichungen vom Compose des Herstellers (Override-Dateien) werden nicht berücksichtigt.
- Übertragen werden nur Produktnamen (an NVD) und CVE-Nummern (an MITRE), von GitHub werden die Compose-Dateien
  der erkannten Stacks geladen; keine Server- oder Versionsdaten.
- NVD drosselt Anfragen. Ein kostenloser Schlüssel in `NVD_API_KEY` beschleunigt den Lauf.

## Tests

```bash
python3 -m unittest discover -s tests -t .
```

## Lizenz

MIT, siehe [LICENSE](LICENSE).
