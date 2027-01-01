<h1><img src="logo/logo-schriftzug.svg" alt="cvecontrol" width="400"></h1>

Zeigt je Server und Anwendung, welches Upgrade wie viele CVEs **der Anwendung selbst** behebt,
sortiert nach Dringlichkeit. Paket-CVEs innerhalb der Images sind nicht enthalten.

Benötigt nur Python ab 3.9 und Git, keine weiteren Pakete.

Läuft unter Linux, macOS und Windows. Unter Windows heißt der Befehl `python` statt `python3`, und `chmod` entfällt
(siehe [Windows](#windows)).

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
`produkte.json` ein. Oft gehören mehrere Namen zu einer Anwendung, z. B. `mariadb/mariadb`, `mariadb/server` und
`mariadb_foundation/mariadb_server`. Fehlt einer, fehlen dessen CVEs ohne Warnung.

```bash
python3 -m cveabgleich bericht --html bericht.html
```

Gibt die Rangliste aus. Weitere Optionen: `--json DATEI`, `--offline`. Der erste Lauf dauert einige Minuten, weil NVD
Anfragen drosselt.

Der Bericht zeigt, wo eure Server angreifbar sind. Schütze die Dateien vor anderen Benutzern des Rechners:

```bash
chmod 600 bericht.*
```

```bash
python3 -m cveabgleich tags
```

Empfiehlt je Container einen Tag für das Compose, unter dem nur Fehlerkorrekturen ankommen (siehe unten).

```bash
python3 -m cveabgleich web
```

Zeigt den Bericht unter `http://127.0.0.1:8080` an. Über „Aktualisieren“ laufen dort `arcane`, `aktualisieren` und `bericht`
nacheinander. Danach führt ein Knopf zum nächsten Schritt: offene Angaben ergänzen oder Lücken bewerten. Unter „Angaben“ trägst du nach, was das Programm nicht selbst ermitteln kann:

- **Versionen**, die ein Image nicht nennt. Die Angabe gilt für alle Container mit genau diesem Image. Ändert es sich, erscheint
  der Eintrag wieder, mit der letzten Version als Erinnerung.
- **Zuordnungen** neuer Images zu OpenCVE-Produkten, mit Vorschlägen und Suche, oder das Ausblenden von Images.
- **Stacks oder einzelne Images darin ignorieren**, deren Lücken dich nicht interessieren (siehe [Stacks](#stacks)).
- **Ganze Stacks** statt einzelner Images, wenn du sie ohnehin nur als Ganzes aktualisierst (siehe [Stacks](#stacks)).

Viele Zuordnungen auf einmal erledigt eine KI deiner Wahl, auf einem von zwei Wegen unter „Angaben“:

- **Link:** für KIs, die selbst HTTP-Anfragen senden können, auch POST, z. B. Claude Code. Sie holt sich darüber die Anleitung und die
  Liste, sucht in den Produkten und legt Vorschläge ab. Der Link gilt eine Stunde oder bis du ihn sperrst, ein neuer ersetzt den alten.
- **Datei:** herunterladen, der KI mit der Bitte „Bearbeite die Datei nach der Anleitung darin“ geben und das Ergebnis hochladen.

Das Programm prüft, ob es die Produkte in OpenCVE gibt, und zeigt alle Änderungen zum Abwählen, bevor es speichert. Ob ein Produkt
inhaltlich passt, musst du selbst ansehen. Die KI erfährt die Namen von Stacks und Images, auch von eigenen, aber keine Server und keine
Versionen. Nicht übernommene Vorschläge gehen bei einem Neustart verloren.

Unter „Lücken bewerten“ kann eine KI prüfen, ob Lücken in Abhängigkeiten überhaupt ausnutzbar sind, etwa in ClickHouse oder nginx
innerhalb von Sentry. Dafür gibt es einen eigenen Link. Die KI holt sich darüber die offenen Lücken mit Einzelheiten, recherchiert beim
Hersteller und schlägt mit Begründung vor, was du ignorieren kannst. Du prüfst und speicherst, aktiv ausgenutzte Lücken sind dabei nicht
vorausgewählt.

- Ignorierte Lücken zählen im Bericht nicht mit, stehen dort aber weiter mit ihrer Begründung.
- Eine Bewertung gilt nur für diese Komponente in diesem Stack, und nur bis sich die Version der Komponente oder der Anwendung ändert.
  Danach zählt die Lücke wieder, und der Bericht weist darauf hin.
- Die KI kennt deine Konfiguration nicht und kann sich irren. Die Entscheidung bleibt bei dir.
- Dieser Link zeigt auch Versionen und offene Lücken, aber keine Server. Gib ihn nur einer KI, der du das anvertraust.

Gespeichert wird in `inventar-arcane.json`, `produkte.json` und `bewertungen.json`, der vorige Stand bleibt jeweils als `.alt` liegen. Während einer
Aktualisierung ist das Speichern gesperrt. Seltene Felder wie `zaehlt_als` oder `behoben`
pflegst du in der Datei oder übernimmst sie beim Hochladen und über den KI-Link.

## Zentral als Docker-Stack

So liegen Zuordnung, Inventar und Bericht nur an einer Stelle. Der Webserver hat **keine eigene Anmeldung**. Die mitgelieferte
[compose.yml](compose.yml) gibt deshalb keinen Port frei und setzt in Traefik eine Anmelde-Middleware davor, Vorgabe ist
`authentik@docker`.

Einzige Ausnahme von der Anmeldung ist der Router `cvecontrol-ki` für `/ki/`, den Link für die KI. Ohne gültiges Token antwortet er
nur mit „Nicht gefunden“. Das Token steht in der Adresse und damit auch im Zugriffsprotokoll von Traefik, falls eines geführt wird.
Brauchst du den Link nicht, lösche die beiden Labels.

1. `compose.yml` auf den Server legen und daneben `.env` anlegen (siehe unten). Nötig ist `CVECONTROL_HOST`, bei Bedarf
   `AUTH_MIDDLEWARE` und `TRAEFIK_NETZ`. Einstiegspunkt und TLS legt die Compose-Datei nicht fest, es gelten die Vorgaben von
   Traefik; sonst die Labels `entrypoints` und `tls` bei beiden Routern ergänzen.
   Prüfe nach dem Start in einem privaten Fenster, ob die Anmeldung wirklich erscheint.
2. Starten:

```bash
docker compose up -d
```

3. Vorhandene Dateien einmalig in das Volume übernehmen:

```bash
docker compose exec -T cvecontrol sh -c 'umask 077; cat > produkte.json' < produkte.json
```

```bash
docker compose exec -T cvecontrol sh -c 'umask 077; cat > inventar-arcane.json' < inventar-arcane.json
```

   Ohne Arcane nimmst du statt der zweiten Datei deine `inventar.json`. `ARCANE_URL` und `ARCANE_API_KEY` bleiben dann leer, und
   die Aktualisierung überspringt den Abruf.
4. Die Seite öffnen und **Jetzt aktualisieren** wählen. Der erste Lauf lädt die CVE-Daten (rund 850 MB).

Schlägt ein Schritt fehl, läuft der Rest mit den vorhandenen Daten weiter, und die Seite weist darauf hin. Scheitert der
Bericht selbst, bleibt der bisherige stehen. Die übrigen Befehle gehen auch im Container:

```bash
docker compose exec cvecontrol python -m cveabgleich --daten /daten/cve zuordnen
```

Aktualisieren auf das neueste Image:

```bash
docker compose pull && docker compose up -d
```

Im Volume `daten` liegen auch die von Hand gepflegten Dateien `produkte.json`, `inventar-arcane.json` und `bewertungen.json`. Nimm es in die
Datensicherung auf.

## Arcane einrichten

Gebaut nach dem Quellcode von Arcane 3.5 und mit einer echten Installation im Einsatz; Version 3 ist Voraussetzung.

1. In Arcane **System → API Keys → Create API Key** öffnen und ein Ablaufdatum setzen.
2. Nur diese drei Berechtigungen wählen: `environments:list`, `containers:list` und `images:read`.
   Keinen persönlichen Schlüssel unter **Account → API keys** verwenden, der hat alle Rechte deines Kontos.
3. Vorlage kopieren, dann Adresse und Schlüssel in `.env` eintragen:

```bash
(umask 077; cp .env.example .env)
```

`.env` ist von Git ausgeschlossen und darf nur für dich lesbar sein, sonst bricht das Programm ab (unter Windows ungeprüft).
Bereits gesetzte Umgebungsvariablen haben Vorrang.

Das Programm stellt nur GET-Anfragen, folgt keinen Weiterleitungen und verlangt außerhalb privater IP-Adressen https.
Umgebungsvariablen von Containern werden nicht abgerufen, nur die in den Images hinterlegten.

Die Version wird in dieser Reihenfolge bestimmt: genauer Tag, Versionsvariable des Images
(z. B. `REDIS_VERSION`), Versions-Label. Fehlt alles, etwa bei `latest`, sucht das Programm in der öffentlichen Registry den
Versions-Tag mit demselben Inhalt (gleiche Prüfsumme). Das geht nicht bei selbst gebauten Images und bei privaten Registries nur,
wenn sie das Original unverändert spiegeln und `quelle` gesetzt ist (siehe [Tags](#tags-für-automatische-patches)).
Verglichen werden je Image höchstens 200 Tags. Bleibt die Version unbekannt, trage sie im Web unter „Angaben“ oder als `version` in
`inventar-arcane.json` ein.
Die Angabe gilt, bis sich das Image ändert.

Ist ein Agent nicht erreichbar, bleibt sein letzter Stand erhalten und wird im Bericht gekennzeichnet.

## Windows

Die Beispiele mit `cp` funktionieren auch in PowerShell. Statt `(umask 077; cp .env.example .env)` genügt
`cp .env.example .env`.

Das Programm prüft und setzt unter Windows keine Dateirechte. Außerhalb des Benutzerprofils sind neue Dateien oft für alle
Konten des Rechners lesbar. So beschränkst du `.env` auf dein Konto, ebenso Inventar und Berichte:

```powershell
icacls .env /inheritance:r /grant:r "${env:USERNAME}:F"
```

`arcane` und `bericht` schreiben ihre Dateien neu. Prüfe die Rechte danach mit `icacls DATEI`.

## Dateien

`inventar-arcane.json` wird bevorzugt, sonst gilt `inventar.json`. Eine andere Datei wählst du mit `--inventar DATEI`
vor dem Befehl. Felder:

| Feld | Bedeutung |
|---|---|
| `image` | Image mit Tag, Pflichtfeld |
| `server`, `name` | frei wählbar |
| `version` | nötig, wenn der Tag keine genaue Version enthält (`latest`, `8.2`) |
| `basis` | optional, nur bei eigenen Images: Software, auf der sie aufbauen (siehe [Eigene Images](#eigene-images)) |
| `neueste` | optional: verfügbare Version, deren Wirkung geprüft werden soll |

`produkte.json`: Zuordnung von Image zu OpenCVE-Produkten.

- `produkte`: eindeutige Produktnamen im Format `hersteller/produkt`
- `name`: Anzeigename; Images mit denselben Produkten und derselben Version stehen in einer Zeile
- `ignorieren`: `true` blendet ein Image aus, z. B. eigene Images (deren Basis bleibt sichtbar); `grund` erscheint am Ende des Berichts
- `pruefen`: Text, der statt eines Abgleichs unter „Prüfen“ erscheint, z. B. wenn ein Image anders zählt als das Produkt
- `sammel`: Sammelnamen eines Herstellers für mehrere Komponenten; Treffer gelten als „unklar“
- `zaehlt_als`: rechnet die Image-Version in die Zählung des Produkts um, z. B. `{"7.6": "3.6"}` für Confluent Kafka.
  Es gilt der längste passende Anfang, `"*"` für alle übrigen. Fehlt die Umrechnung, erscheint das Image unter „Prüfen“.
- `vorbehalt`: Begründung, warum ein Treffer beim Image nicht sicher zutrifft, z. B. bei Abspaltungen; Treffer gelten als „unklar“
- `stack:NAME` als Schlüssel statt eines Images: Regel für den ganzen Stack. `version_von` nennt dann das Image, dessen Version gilt.
- `behoben`: CVEs, die das Image selbst behebt, mit der ersten reparierten Image-Version: `{"CVE-2026-1": "7.6.2"}`.
  Nur mit Beleg eintragen, etwa aus den Release Notes: Diese CVEs erscheinen danach nicht mehr.

## Stacks

Container desselben Compose-Projekts gehören zu einem Stack (aus Arcane, von Hand: Feld `stack`). Es gibt drei Fälle:

- **komplett**: Der Hersteller pflegt alle Container gemeinsam, z. B. Sentry, Harbor und OpenCVE. Der Stack steht als
  ein Eintrag im Bericht. Die Dringlichkeit richtet sich danach, was das aktuelle Release des Herstellers behebt.
  Behebt es nichts, steht der Stack unter „Wartet auf Hersteller“.
- **vorlage**: Der Hersteller veröffentlicht ein Compose-Beispiel, z. B. Zammad oder Cal.com. Datenbank und Cache
  bleiben eigene Einträge, mit dem Hinweis, welche Version die aktuelle Vorlage nutzt.
- **ohne Regel**: Jeder Container ist ein eigener Eintrag.

Unabhängig davon kannst du im Web einen ganzen Stack einem Produkt zuordnen, z. B. Sentry. Er steht dann als ein Eintrag im
Bericht, und nur die Anwendung selbst wird abgeglichen. **Lücken in den übrigen Containern, etwa der Datenbank, fehlen dann, auch
aktiv ausgenutzte.** Welche das betrifft, steht am Ende des Berichts. Die Zuordnung gilt für gleichnamige Stacks auf allen Servern.
Sollen die Lücken sichtbar bleiben, ordne die Images einzeln zu: Bei „komplett“ steht der Stack trotzdem als ein Eintrag da.

**Ignorieren:** Unter „Angaben“ nimmst du ganze Stacks oder einzelne Images darin mit einem Grund dauerhaft aus dem Bericht, z. B. interne Anwendungen hinter
einer vorgeschalteten Anmeldung. Dort holst du sie auch zurück, eine frühere Zuordnung bleibt erhalten. Ignoriertes steht nur noch
am Ende des Berichts, **auch aktiv ausgenutzte Lücken werden dann nicht gemeldet**. Das gilt für gleichnamige Stacks auf allen Servern und
auch nach Updates. In `produkte.json` sieht es so aus: `"stack:beispiel": {"ignorieren": true, "grund": "nur nach Anmeldung erreichbar"}`,
für ein einzelnes Image mit dem Schlüssel `"stack:beispiel/phpmyadmin"`. In anderen Stacks wird dieses Image weiter gemeldet.

Zu einzelnen Containern steht dabei, ob es genügt, das Image neu zu ziehen (beweglicher Tag wie `postgres:16`), oder ob
der Tag im Compose geändert werden muss (`postgres:16.3`).

Die mitgelieferten Regeln stehen in [cveabgleich/stacks.json](cveabgleich/stacks.json). Eigene Regeln im selben Format
in `stacks.json` haben Vorrang; diese Datei bleibt lokal.

## Eigene Images

Eigene Images (`ignorieren` mit `grund` „eigene Images“) erben von ihrem Grundimage Variablen wie `PHP_VERSION`. Der Befehl `arcane` liest
daraus die Basis, und der Bericht zeigt deren Lücken samt der Version, mit der ihr neu bauen solltet, z. B. „PHP 8.3.37 (Basis von
firma/web)“. Erkannt werden PHP, nginx, Node.js, Python, Apache httpd, Ruby, Tomcat und Caddy.

- Vorgeschlagen werden nur Versionen, zu denen es auf Docker Hub ein offizielles Image gibt. Ob du deren Variante (`-alpine`) nutzt,
  prüft das Programm nicht.
- Lücken im eigenen Code und in nachinstallierten Paketen fehlen weiterhin.
- Nennt das Image nur `8.4` oder gar nichts, weil die Software als Paket installiert ist, setze beim Bauen ein Label mit der wirklich
  installierten Version. Mehrere trennst du mit Komma:

```bash
docker build --label cvecontrol.basis="php:8.4.29" .
```

- Ein genauer Tag in `org.opencontainers.image.base.name` wird ebenfalls gelesen, z. B. `docker.io/library/php:8.4.29-fpm`.
- In „komplett“ gepflegten Stacks wie Sentry entfällt das: Dort bestimmt der Hersteller die Basis.
- Ohne Arcane trägst du die Basis im Inventar ein: `"basis": [{"name": "php", "version": "8.4.29"}]`.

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

**Vorsicht bei Datenbanken:** Unter demselben Tag kann das Betriebssystem wechseln. `postgres:16` ist inzwischen Debian 13,
ältere Container laufen auf Debian 12 (`pgdg120` in der Version). Die andere Sortierung (Collation) kann Textindizes
beschädigen. Nutze dann `postgres:16-bookworm` oder indiziere nach dem Wechsel neu. Die Empfehlung berücksichtigt das noch nicht.

In Arcane empfiehlt sich dazu der Auto-Update-Modus `include`. Dann werden nur Container aktualisiert, die dieses Label tragen:

```yaml
labels:
  com.getarcaneapp.arcane.updater: "true"
```

Im Modus `exclude` (Vorgabe) aktualisiert Arcane alle Container, auch einzelne Bestandteile von Stacks wie Sentry.

## Auf ein anderes Gerät umziehen

Diese Dateien liegen nicht im Repo und müssen auf einem geschützten Weg mitgenommen werden:

- `produkte.json` und, falls vorhanden, die eigene `stacks.json`
- `bewertungen.json`, falls du Lücken bewertet hast
- `inventar-arcane.json`: enthält von Hand eingetragene Versionen, die ein neuer Abruf sonst nicht kennt.
  Ein von Hand gepflegtes `inventar.json` ebenso.
- `.env`: besser auf dem neuen Gerät neu anlegen, mit eigenem Arcane-Schlüssel, danach `chmod 600 .env`

Die CVE-Daten lädt `aktualisieren` neu.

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

- Ob eine Lücke im konkreten Einsatz ausnutzbar ist, berücksichtigt der Bericht nur, soweit du sie bewertet hast.
- „nach 1.4“ heißt: Die Quelle nennt nur die letzte betroffene Version, nicht die behobene.
- Zielversionen stammen aus den CVE-Daten. Ob dazu ein Image existiert, prüfen nur die Tag-Empfehlungen.
  Bei Nextcloud nennen die Daten zum Beispiel auch vierstellige Versionen, die es nur in der Enterprise-Ausgabe gibt.
- Lokale Abweichungen vom Compose des Herstellers (Override-Dateien) werden nicht berücksichtigt.
- Übertragen werden nur Produktnamen (an NVD) und CVE-Nummern (an MITRE), von GitHub werden die Compose-Dateien
  der erkannten Stacks geladen, bei öffentlichen Registries die Tags und Prüfsummen der genutzten Images abgefragt; keine Servernamen.
- Discourse und der OpenCVE-Webserver nennen ihre Version nicht im Image, sie muss von Hand ins Inventar. Nach jedem Neubau
  des Images neu eintragen. Bei Discourse steht sie im Container in `/var/www/discourse/lib/version.rb`; `-latest` ist ein
  Entwicklungsstand vor dem Release, der genaue Commit wird nicht berücksichtigt.
- Kafka von Confluent wird nur ohne Patch-Version abgeglichen, Silo mit dem letzten MinIO-Release vor der
  Abspaltung. Treffer sind dort immer „unklar“. Bei Redis Stack fehlen die Lücken der mitgelieferten Module.
- Mit Vorsicht zu lesen: Redis 7.4 (vermutlich zu viele Treffer) und Hermes Agent (Hersteller mischt zwei Versionszählungen).
- ClickHouse 26.8.36.3 wird für CVE-2026-111497 als betroffen gemeldet, enthält den Fix laut Quellcode aber: Der mitgelieferte
  Brotli-Decoder ist gleich dem aus Brotli 1.2.1.
- nginx: F5 nennt neben den reparierten Zweigen einen Bereich ohne Ende (`0.7.44 bis *`). Das Programm liest ihn als „ältere Zweige ohne
  Fix“: Ab dem Fix gilt ein Zweig als repariert, für neuere Zweige macht F5 dann keine Aussage. Maßgeblich ist
  https://nginx.org/en/security_advisories.html.
- Laufende CI-Jobs landen als Container ohne Stack im Inventar.
- NVD drosselt Anfragen. Ein kostenloser Schlüssel in `NVD_API_KEY` beschleunigt den Lauf.

## Entwicklung

| Datei in `cveabgleich/` | Aufgabe |
|---|---|
| `cli.py` | Befehle; `evaluate()` führt alles zusammen |
| `arcane.py` | Inventar aus Arcane, Versionserkennung |
| `basis.py` | Basis eigener Images erkennen, Hinweis zum Neubau |
| `sources.py` | OpenCVE-Daten, MITRE, NVD, Index und Cache |
| `versions.py` | Versionen und Bereiche lesen und vergleichen |
| `match.py` | Urteil je CVE und Quelle, Stufe, Zielversionen |
| `stacks.py`, `stacks.json` | Stack-Regeln, Vergleich mit dem Compose des Herstellers |
| `tags.py` | Registries: Tag-Empfehlungen, Version zu einem Tag wie `latest` |
| `report.py` | Text-, JSON- und HTML-Bericht |
| `web.py` | Webserver: Seiten, startet die Befehle als eigene Prozesse |
| `logo.svg` | Zeichen für Favicon und Kopf der Webseite; mit Schriftzug in `logo/` |
| `angaben.py` | Fehlende Versionen und Zuordnungen finden und speichern |
| `austausch.py` | Zuordnungen als Datei für eine KI ausgeben, geprüft wieder einlesen |
| `ki.py` | Kurzlebige Links für eine KI: Anleitungen, Listen, Suche, Vorschläge |
| `bewertung.py` | Als nicht relevant bewertete Lücken prüfen, speichern und anwenden |

Grundsätze:

- Nur Python-Standardbibliothek, lauffähig ab Python 3.9. Ausgaben, Doku und Kommentare auf Deutsch.
- Was sich nicht sicher lesen lässt, gilt als „unklar“, nie still als „nicht betroffen“. Ausgelassenes erscheint als Hinweis.
- Bei „komplett“ gepflegten Stacks wird nie das Upgrade eines einzelnen Containers empfohlen.
- Arcane wird nur gelesen.
- Dieses Repo ist öffentlich: keine echten Server-, Firmen- oder Registry-Namen und keine Angaben, welche Version wo läuft,
  auch nicht in Tests und Commit-Texten.

Tests (wenige Sekunden, ohne Internet):

```bash
python3 -m unittest discover -s tests -t .
```

Image bauen: Auf GitHub unter **Actions → Image bauen → Run workflow**. Der Workflow
([image.yml](.github/workflows/image.yml)) startet nur von Hand. Er führt die Tests aus, baut das Image für `linux/amd64`, startet es zur
Probe und legt es unter `ghcr.io` mit den Tags `latest` (nur vom Branch `main`) und `sha-…` ab. Lokal geht es so, dazu
`CVECONTROL_IMAGE=cvecontrol` in `.env` eintragen:

```bash
docker build -t cvecontrol .
```

```bash
sh tests/probelauf.sh cvecontrol
```

Nächste Schritte:

1. Bei PostgreSQL die Debian-Basis des laufenden Containers in der Tag-Empfehlung beachten.
2. CI-Container erkennen und mit Hinweis auslassen.
3. Berichtsdateien gleich nur für den eigenen Benutzer lesbar schreiben, wie `arcane.write_private`. Unter Windows wirkt das nicht.
4. Compose-Vorschläge je Stack ausgeben.
5. Lücken im Web auch ohne KI als nicht relevant markieren.

## Lizenz

MIT, siehe [LICENSE](LICENSE).
