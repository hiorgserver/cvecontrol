"""Liest laufende Container und verfuegbare Versionen aus Arcane (nur GET-Anfragen)."""
import ipaddress
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from . import basis, match
from . import versions as V
from .env import others_can_read
from .images import split_image
from .sources import NET_ERRORS, SourceError

KEY_FILE = "~/.config/cve-abgleich/arcane.key"
OCI = "org.opencontainers.image."
PAGE = 100
# Diese Grundimages vererben ihr Versions-Label an darauf gebaute Images.
_BASES = {"ubuntu", "debian", "alpine", "fedora", "ubi", "ubi8", "ubi9", "rockylinux", "almalinux"}
# Laufzeiten, auf denen Anwendungen aufbauen; deren Version ist nur beim gleichnamigen Image die gesuchte.
_RUNTIMES = {"nginx", "httpd", "caddy", "node", "python", "php", "ruby", "golang", "tomcat", "openjdk", "temurin"}
_ENV_NAMES = {"postgres": "PG_VERSION"}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Weiterleitungen wuerden den Schluessel an einen fremden Server mitschicken."""

    def redirect_request(self, *args):
        return None


def read_key():
    key = os.environ.get("ARCANE_API_KEY", "").strip()
    if key:
        return key
    path = os.path.expanduser(KEY_FILE)
    if not os.path.exists(path):
        raise SourceError("Kein Arcane-Schlüssel: ARCANE_API_KEY in .env eintragen (oder in %s ablegen)" % KEY_FILE)
    if others_can_read(path):
        raise SourceError("%s ist für andere Benutzer zugänglich, bitte 'chmod 600' ausführen" % KEY_FILE)
    with open(path, encoding="utf-8") as f:
        key = f.read().strip()
    if not key:
        raise SourceError("%s ist leer" % KEY_FILE)
    return key


def check_url(url):
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username:
        raise SourceError("Arcane-Adresse ungültig, erwartet wird z. B. https://arcane.example.com")
    if parts.scheme == "http":
        host = parts.hostname
        try:
            private = ipaddress.ip_address(host).is_private
        except ValueError:
            private = host == "localhost"
        if not private:
            raise SourceError("Der Schlüssel würde unverschlüsselt übertragen, bitte https verwenden")
    base = url.rstrip("/")
    return base[:-4] if base.endswith("/api") else base


class Client:
    def __init__(self, url, key):
        self.base, self._key = check_url(url) + "/api", key
        self._opener = urllib.request.build_opener(_NoRedirect)

    def get(self, path, **query):
        url = self.base + path + ("?" + urllib.parse.urlencode(query) if query else "")
        req = urllib.request.Request(url, headers={"X-Api-Key": self._key, "Accept": "application/json",
                                                   "User-Agent": "cve-abgleich"})
        try:
            with self._opener.open(req, timeout=60) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as exc:
            hints = {401: "Schlüssel ungültig oder abgelaufen", 403: "dem Schlüssel fehlt eine Berechtigung",
                     404: "nicht gefunden (Adresse richtig? Arcane ab Version 3 nötig)"}
            hint = hints.get(exc.code, "Weiterleitung, bitte endgültige Adresse angeben" if 300 <= exc.code < 400 else "")
            raise SourceError("Arcane %s: HTTP %d %s" % (path, exc.code, hint))
        except ValueError:
            raise SourceError("Arcane %s: Antwort ist kein JSON (Adresse richtig?)" % path)
        except NET_ERRORS as exc:
            raise SourceError("Arcane nicht erreichbar: %s" % getattr(exc, "reason", exc))

    def pages(self, path, **query):
        start = 0
        while True:
            body = self.get(path, start=start, limit=PAGE, **query)
            rows = body.get("data") or []
            yield from rows
            start += len(rows)
            if not rows or start >= (body.get("pagination") or {}).get("totalItems", 0):
                return


def _fits(tag, version):
    """Passt die gefundene Version zum Tag? 7.2-alpine und 7.2.5 ja, 7.2 und 8.0 nein."""
    t, v = V.parse(tag, True), V.parse(version, True)
    if v is None:
        return False
    if t is None:
        return True
    n = V.precision(tag)
    pad = lambda k: (k[0] + (0,) * n)[:n]
    return pad(t) == pad(v)


def _own_label(repo, labels, env=()):
    """Versions-Label des Images, sofern es nicht vom Grundimage geerbt ist."""
    names = {str(labels.get(OCI + n) or "").lower().split(":")[0] for n in ("ref.name", "title")}
    version = str(labels.get("com.clickhouse.build.version") or labels.get(OCI + "version")
                  or labels.get("org.label-schema.version") or "")
    foreign = {r for r in _RUNTIMES if r not in repo.lower()}
    if foreign & set(re.split(r"[^a-z0-9]+", str(labels.get(OCI + "title") or "").lower())):
        return None
    for item in env or ():
        key, _, value = item.partition("=")
        if key.lower() in {r + "_version" for r in foreign} and value and V.parse(value, True) == V.parse(version, True):
            return None
    # 22.04 und 24.04 stammen fast immer von Ubuntu, auch wenn der Name ueberschrieben wurde
    return None if names & _BASES or re.match(r"^\d\d\.(04|10)$", version) else version or None


def _env_version(repo, env):
    name = repo.rsplit("/", 1)[-1]
    wanted = {match.norm(name) + "version", match.norm(repo.split("/")[0]) + "version",
              match.norm(_ENV_NAMES.get(name, ""))} - {"", "version"}
    for item in env or []:
        key, _, value = item.partition("=")
        if match.norm(key) in wanted:
            return re.sub(r"^\d+:", "", value.strip())  # Debian-Epoche
    return None


def find_version(repo, tag, labels, detail):
    """(Version, Quelle). detail() holt die Image-Details nur bei Bedarf."""
    dated = re.match(r"^20\d\d\.\d\d\.\d\d$", tag)  # evtl. nur das Baudatum
    if V.parse(tag, True) and V.precision(tag) >= 3 and not dated:
        return tag, "Tag"
    config = (detail() or {}).get("config") or {}
    for value, source in ((_env_version(repo, config.get("env")), "Image-Variable"),
                          (_own_label(repo, {**labels, **(config.get("labels") or {})}, config.get("env")), "Image-Label")):
        if value and (dated or _fits(tag, value)) and V.parse(value, True) and V.precision(value) >= max(2, V.precision(tag)):
            return value, source
    return (tag, "Tag") if V.parse(tag, True) else (None, None)


def update_state(info, version, labels, repo=""):
    """Aussage von Arcane zu Updates: Status und, falls bekannt, die neue Version."""
    if not info or str(info.get("checkTime") or "").startswith("0001"):
        return {"status": "ungeprüft"}
    if info.get("error"):
        return {"status": "fehler", "text": str(info["error"])[:200]}
    if not info.get("hasUpdate"):
        return {"status": "aktuell"}
    out = {"status": "update"}
    latest = info.get("latestVersion")
    now, new = V.parse(version, True), V.parse(latest, True)
    trusted = info.get("updateType") == "tag" or _own_label(repo, labels)
    if trusted and new and (now is None or new >= now) and V.precision(latest) >= 2:
        out["neueste"] = latest
    if info.get("blocked"):
        out["text"] = "Arcane blockiert dieses Update: " + str(info.get("blockedReason") or "")[:200]
    return out


def collect(client, log=print, stopped=False, own=lambda repo: False):
    """Liefert (Eintraege, Hinweise, nicht abgefragte Server). own(Image): Soll die Basis ermittelt werden?"""
    entries, notes, missing = [], [], []
    agents = list(client.pages("/agents"))
    if not agents:
        raise SourceError("Arcane zeigt dem Schlüssel keine Server, bitte Berechtigung environments:list prüfen")
    skipped = 0
    for agent in agents:
        server = agent.get("name") or agent["id"]
        if not agent.get("enabled", True) or agent.get("localDockerEnabled") is False:
            continue
        log("Lese %s ..." % server)
        path = "/agents/" + urllib.parse.quote(agent["id"], safe="")
        try:
            containers = list(client.pages(path + "/containers", includeInternal="true", includeHidden="true"))
        except SourceError as exc:
            missing.append(server)
            notes.append("%s nicht abgefragt: %s" % (server, exc))
            continue
        details, denied = {}, []

        def detail(image_id):
            if image_id not in details:
                try:
                    details[image_id] = client.get(path + "/images/" + urllib.parse.quote(image_id, safe="")).get("data")
                except SourceError as exc:
                    details[image_id] = None
                    denied.append(str(exc))
            return details[image_id]

        found = {}
        for c in containers:
            if c.get("state") != "running" and not stopped:
                skipped += 1
                continue
            image, image_id, labels = c.get("image") or "", c.get("imageId") or "", c.get("labels") or {}
            if not image or image.startswith("sha256:"):
                d = detail(image_id) or {}
                image = ((d.get("repoTags") or []) + (d.get("repoDigests") or []) + [image])[0]
            name = ((c.get("names") or [""])[0]).lstrip("/")
            stack, service = labels.get("com.docker.compose.project"), labels.get("com.docker.compose.service")
            same = found.get((image, image_id, stack))
            if same:
                same["container"].append(name)
                if service and service not in same["dienste"]:
                    same["dienste"].append(service)
                continue
            repo, tag = split_image(image)
            version, source = find_version(repo, tag, labels, lambda i=image_id: detail(i))
            state = update_state(c.get("updateInfo"), version, labels, repo)
            entry = {"server": server, "name": repo.rsplit("/", 1)[-1], "stack": stack,
                     "dienste": [service] if service else [], "container": [name], "image": image,
                     "imageId": image_id, "version": version, "versionsquelle": source, "arcane": state}
            if (c.get("image") or "sha256:").startswith("sha256:") and not tag:
                entry["tag_unbekannt"] = True
            if version is None or (source == "Tag" and V.precision(version) < 3):
                # Im containerd-Speicher von Docker ist die imageId selbst die Pruefsumme aus der Registry
                found_in = [d.rpartition("@")[2] for d in (detail(image_id) or {}).get("repoDigests") or []]
                entry["pruefsummen"] = sorted({d for d in found_in + [image_id] if d.startswith("sha256:")})
            based = basis.find((detail(image_id) or {}).get("config")) if own(repo) else []
            if based:
                entry["basis"] = based
            if state.get("neueste"):
                entry["neueste"] = state["neueste"]
            found[(image, image_id, stack)] = entry
        entries += found.values()
        if denied:
            notes.append("%s: %d Image-Details nicht lesbar (%s)" % (server, len(denied), denied[0]))
    if skipped:
        notes.append("%d gestoppte Container ausgelassen" % skipped)
    return entries, notes, missing


def merge(old, entries, notes, missing):
    """Uebernimmt von Hand eingetragene Versionen und den letzten Stand nicht erreichbarer Server."""
    known = {(e.get("server"), e.get("image"), e.get("imageId")): e for e in old.get("eintraege", [])}
    manual = [e for e in old.get("eintraege", []) if e.get("versionsquelle") == "von Hand" and e.get("version")]
    # Gleiche Pruefsumme heisst gleicher Inhalt: gilt auch auf einem Server, der erst jetzt dazukommt
    same = {(e.get("image"), e.get("imageId")): e for e in manual}
    last = {(e.get("server"), e.get("image")): e["version"] for e in manual}
    for e in entries:
        before = known.get((e["server"], e["image"], e["imageId"])) or {}
        if before.get("versionsquelle") == "Registry" and "pruefsummen" in e:
            e["version"], e["versionsquelle"] = before["version"], "Registry"  # gleicher Inhalt, keine neue Suche noetig
        if e["version"] is not None:
            continue
        found = before if before.get("version") else same.get((e["image"], e["imageId"]))
        if found:
            e["version"], e["versionsquelle"] = found["version"], "von Hand"
            continue
        # nur als Gedaechtnisstuetze beim Eintragen, gerechnet wird damit nicht
        hint = last.get((e["server"], e["image"])) or before.get("zuletzt")
        if hint:
            e["zuletzt"] = hint
    kept = [dict(e, veraltet=True) for e in old.get("eintraege", []) if e.get("server") in missing]
    return {"stand": time.strftime("%Y-%m-%d %H:%M"), "hinweise": notes, "eintraege": entries + kept}


def write_private(path, data):
    """Das Inventar zeigt Schwachstellen, daher nur fuer den eigenen Benutzer lesbar (unter Windows wirkungslos)."""
    tmp = path + ".neu"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)
