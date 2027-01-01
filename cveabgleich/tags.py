"""Empfiehlt je Container einen Tag, unter dem nur noch Fehlerkorrekturen ankommen (z. B. postgres:16 oder traefik:v3.7).

Empfohlen wird nur, was die Registry wirklich anbietet und was dort auf die neueste Version des Zweigs zeigt.
"""
import concurrent.futures
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from . import match, stacks
from . import versions as V
from .images import split_image
from .sources import NET_ERRORS, SourceError, retry

HOSTS = {"docker.io": "registry-1.docker.io", "ghcr.io": "ghcr.io", "quay.io": "quay.io",
         "registry.gitlab.com": "registry.gitlab.com", "docker.n8n.io": "docker.n8n.io"}
MAX_AGE = 6 * 3600
MAX_PAGES = 30
MAX_CHECKS = 200  # Tags je Image, deren Pruefsumme verglichen wird
_ACCEPT = ", ".join("application/vnd." + t for t in (
    "oci.image.index.v1+json", "docker.distribution.manifest.list.v2+json", "oci.image.manifest.v1+json",
    "docker.distribution.manifest.v2+json"))
_TAG = re.compile(r"^(v?)(\d+(?:\.\d+)*)(-[a-z][\w.-]*)?$")
_DATED = re.compile(r"^20\d\d\.\d\d\.\d\d$")
_CHANNEL = re.compile(r"^(latest|stable|lts|main|master|edge)$")


def locate(image, rule=None):
    """(Registry, Pfad) eines Images; None bei nicht oeffentlichen Registries, die werden nie angefragt."""
    ref = (rule or {}).get("quelle") or image
    ref = ref.split("@")[0]
    head, _, tail = ref.rpartition("/")
    parts = [p for p in head.split("/") if p] + [tail.split(":")[0]]
    host = "docker.io"
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        host = parts.pop(0)
    if host not in HOSTS:
        return None
    if host == "docker.io" and len(parts) == 1:
        parts.insert(0, "library")
    return host, "/".join(parts)


class Registry:
    """Liest Tags und Pruefsummen ohne Anmeldung."""

    def __init__(self):
        self.tokens = {}

    def _open(self, host, path, method="GET"):
        url = path if path.startswith("https://") else "https://%s%s" % (HOSTS[host], path)
        if urllib.parse.urlsplit(url).hostname != HOSTS[host]:
            raise SourceError("%s verweist auf einen fremden Server" % host)
        repo = re.sub(r"/(tags|manifests)/.*$", "", urllib.parse.urlsplit(url).path[4:])
        for attempt in (0, 1):
            headers = {"User-Agent": "cve-abgleich", "Accept": _ACCEPT if method == "HEAD" else "application/json"}
            if (host, repo) in self.tokens:
                headers["Authorization"] = "Bearer " + self.tokens[host, repo]
            try:
                return urllib.request.urlopen(urllib.request.Request(url, headers=headers, method=method), timeout=30)
            except urllib.error.HTTPError as exc:
                if exc.code != 401 or attempt:
                    raise SourceError("%s/%s: HTTP %d" % (host, repo, exc.code))
                self.tokens[host, repo] = self._token(exc.headers.get("WWW-Authenticate") or "", repo)

    def _token(self, challenge, repo):
        want = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
        if not want.get("realm", "").startswith("https://"):
            raise SourceError("Anmeldung an der Registry nicht möglich")
        query = {"scope": "repository:%s:pull" % repo}
        if want.get("service"):
            query["service"] = want["service"]
        try:
            with urllib.request.urlopen(want["realm"] + "?" + urllib.parse.urlencode(query), timeout=30) as resp:
                body = json.load(resp)
        except (urllib.error.HTTPError, ValueError) as exc:
            raise SourceError("%s: Anmeldung fehlgeschlagen (%s)" % (repo, exc))
        return body.get("token") or body.get("access_token") or ""

    def tags(self, host, repo):
        out, path = [], "/v2/%s/tags/list?n=1000" % repo
        for _ in range(MAX_PAGES):
            with self._open(host, path) as resp:
                out += json.load(resp).get("tags") or []
                link = re.search(r'<([^>]+)>\s*;\s*rel="?next', resp.headers.get("Link") or "")
            if not link:
                return out
            path = link.group(1)
        raise SourceError("%s/%s: zu viele Tags" % (host, repo))

    def digest(self, host, repo, tag):
        with self._open(host, "/v2/%s/manifests/%s" % (repo, tag), "HEAD") as resp:
            return resp.headers.get("Docker-Content-Digest")


def split_tag(tag):
    """'v3.7.16-alpine' -> ('v', (3, 7, 16), '-alpine')"""
    m = _TAG.match(tag or "")
    return (m.group(1), tuple(int(x) for x in m.group(2).split(".")), m.group(3) or "") if m else None


def _nums(version):
    return tuple(int(x) for x in re.match(r"v?(\d+(?:\.\d+)*)", version).group(1).split("."))


def branches(tags, tag, version):
    """{Zweig: (beweglicher Tag oder None, neueste Version, deren Tag)} in der Variante des bisherigen Tags."""
    now, own = split_tag(tag), re.match(r"v?(\d+(?:\.\d+)*)", version or "")
    if not own or V.parse(version, True) is None:
        return {}
    prefix = now[0] if now else None
    suffix = now[2] if now else "" if not tag or _CHANNEL.match(tag) else "-" + tag
    nums = _nums(version)
    # v1.10 kann selbst schon ein Zweig sein: massgeblich ist, wie viele Stellen die Registry dazu fuehrt
    size = max([len(nums)] + [len(g[1]) for g in map(split_tag, tags) if g and g[2] == suffix and g[1][:len(nums)] == nums])
    if size < 2:
        return {}
    full, short = {}, {}
    for t in tags:
        got = split_tag(t)
        if not got or got[2] != suffix or (prefix is not None and got[0] != prefix):
            continue
        if len(got[1]) == size:
            branch = got[1][:-1]
            if branch not in full or got[1] > full[branch][0]:
                full[branch] = (got[1], t)
        elif len(got[1]) == size - 1:
            short[got[1]] = t
    # Ohne Zweig-Tag hilft nur eine Regel fuer x.y.z; zwei- und vierstellige Zaehlungen kennen keine Patch-Stelle
    return {b: (short.get(b), V.key(n), t) for b, (n, t) in full.items() if short.get(b) or size == 3}


def choose(found, version, hits=(), cands=()):
    """(bisheriger Zweig, wirksamster derselben Hauptversion, besserer in neuer Hauptversion); jeweils evtl. None"""
    key, size = V.parse(version, True), len(next(iter(found)))
    nums = (_nums(version) + (0,) * size)[:size]
    known = {c.id for c in hits}

    def value(branch):
        at = found[branch][1]
        fresh = [c for c in cands if c.id not in known and c.status(key) == match.NO and c.status(at) == match.YES]
        return sum(c.status(at) == match.NO for c in hits) - len(fresh)

    usable = sorted(b for b in found if b >= nums and found[b][1] >= key)
    if not usable:
        return None, None, None
    # gleiche Wirkung: kleinster Schritt, denn dort aendert sich am wenigsten
    near = max((b for b in usable if b[0] == nums[0]), key=lambda b: (value(b), [-x for x in b]), default=None)
    far = max(usable, key=lambda b: (value(b), [-x for x in b]))
    if near is not None and value(far) <= value(near):
        far = None
    elif far is not None:
        # Hauptversion wechselt ohnehin: dann deren neuester Zweig, sofern der Hersteller ihn als Tag fuehrt
        far = max((b for b in usable if b[0] == far[0] and found[b][0] and value(b) >= value(far)), default=far)
    return (nums if nums in usable else None), near, far


def _fetch(store, offline, jobs, load, slot):
    """Netzabrufe parallel, Datenbank nur im Hauptthread."""
    def cached(slot):
        body = json.loads(store.meta(slot) or "null")
        return body and body["wert"] if body and (offline or time.time() - body["abruf"] < MAX_AGE) else None

    out = {j: cached(slot(j)) for j in jobs}
    todo = [j for j, v in out.items() if v is None and not offline]

    def one(job):
        try:
            return retry(lambda: load(job), NET_ERRORS)
        except (SourceError, ValueError) as exc:
            return exc
        except NET_ERRORS as exc:
            host, repo = job if isinstance(job[0], str) else job[0]
            return SourceError("%s/%s: %s" % (host, repo, getattr(exc, "reason", exc)))

    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        for job, value in zip(todo, pool.map(one, todo)):
            if isinstance(value, Exception):
                store.problems.append("Tags nicht abrufbar: %s" % value)
            elif value:
                out[job] = value
                store.meta(slot(job), json.dumps({"abruf": time.time(), "wert": value}))
    store.db.commit()
    return out


def published(store, names, log=print, offline=False, registry=None):
    """{Name: [Versionen]} der offiziellen Images, aufsteigend und ohne Vorabversionen; nicht abrufbare fehlen."""
    registry = registry or Registry()
    places = {("docker.io", "library/" + n): n for n in names}
    if places:
        log("Lese Versionen von %s ..." % ", ".join(sorted(names)))
    lists = _fetch(store, offline, list(places), lambda p: registry.tags(*p), lambda p: "tags:%s/%s" % p)
    return {places[p]: sorted({V.key(g[1]) for g in map(split_tag, found) if g and len(g[1]) == 3
                               and not re.match(r"-(rc|alpha|beta|dev|preview)", g[2])})
            for p, found in lists.items() if found}


def advise(store, rows, log=print, offline=False, registry=None):
    """Ergaenzt jede Zeile um row['tagrat']; None, wenn die Registry nicht oeffentlich ist."""
    registry = registry or Registry()
    wanted = {}
    for row in rows:
        row["tagrat"] = None
        place = locate(row["image"], row.get("rule"))
        if place:
            wanted.setdefault(place, []).append(row)
    if wanted:
        log("Lese Tags von %d Images ..." % len(wanted))

    fetch = lambda *args: _fetch(store, offline, *args)
    lists = fetch(list(wanted), lambda p: registry.tags(*p), lambda p: "tags:%s/%s" % p)
    picks, checks = [], set()
    for place, members in wanted.items():
        for row in members:
            if lists[place] is None:
                continue
            found = branches(lists[place], row.get("tag"), row["version"])
            here, near, far = choose(found, row["version"], row["hit"], row.get("cands") or ()) if found else (None,) * 3
            lts = "lts" if "lts" in lists[place] and _CHANNEL.match(row.get("tag") or "latest") else None
            for branch in (near, far):
                if branch is not None and (found[branch][0] or lts):
                    checks |= {(place, found[branch][0] or lts), (place, found[branch][2])}
            picks.append((place, row, found, here, near, far, lts))
    digests = fetch(sorted(checks), lambda c: registry.digest(*c[0], c[1]), lambda c: "digest:%s/%s:" % c[0] + c[1])

    for place, row, found, here, near, far, lts in picks:
        def option(branch):
            if branch is None:
                return None
            short, at, full = found[branch]
            short = short or lts
            a, b = digests.get((place, short)), digests.get((place, full))
            return {"tag": short if short and a and a == b else None, "voll": full, "zweig": branch,
                    "wechsel": here if branch != here else None,
                    "veraltet": bool(found[branch][0] and a and b and a != b),
                    "behebt": sum(c.status(at) == match.NO for c in row["hit"])}
        row["tagrat"] = {"nah": option(near), "fern": option(far), "gefunden": bool(found)}
    return rows


def _candidates(tags, tag):
    """Versions-Tags, die zum laufenden Tag passen: gleiche Variante zuerst, darin die neuesten zuerst."""
    now = split_tag(tag)
    suffix = now[2] if now else "" if not tag or _CHANNEL.match(tag) else "-" + tag
    got = [(t, split_tag(t)) for t in tags]
    got = [(t, g) for t, g in got if g and len(g[1]) > 1 and (not now or g[1][:len(now[1])] == now[1])]
    return [t for t, _ in sorted(got, key=lambda x: (x[1][2] == suffix, x[1][1], -len(x[1][2])), reverse=True)][:MAX_CHECKS]


def _best(hits):
    """Genaueste Version unter Tags mit demselben Inhalt; None, wenn sie sich widersprechen."""
    def rank(t):
        k = V.parse(t, True)
        return not _DATED.match(t), V.precision(t), k[1] >= 0  # 2024.07.01 ist evtl. nur das Baudatum
    hits = [t for t in hits if V.parse(t, True)]
    if not hits:
        return None
    top = max(map(rank, hits))
    hits = [t for t in hits if rank(t) == top]
    return min(hits, key=len) if len({V.parse(t, True) for t in hits}) == 1 else None


def version_by_digest(registry, place, tag, digests):
    """Version eines beweglichen Tags (latest): der Versions-Tag, der in der Registry auf denselben Inhalt zeigt."""
    def check(t):
        try:
            return retry(lambda: registry.digest(*place, t), NET_ERRORS)
        except SourceError as exc:
            if str(exc).endswith("HTTP 404"):
                return None  # Tag wurde inzwischen geloescht
            raise

    todo = _candidates(retry(lambda: registry.tags(*place), NET_ERRORS), tag)
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for i in range(0, len(todo), 32):
            part = todo[i:i + 32]
            hits = [t for t, d in zip(part, pool.map(check, part)) if d in digests]
            if hits:
                return _best(hits)
    return None


def find_versions(entries, rules, log=print, registry=None):
    """Ergaenzt fehlende und ungenaue Versionen im Arcane-Inventar; liefert Hinweise."""
    registry, jobs, notes = registry or Registry(), {}, []
    for e in entries:
        digests = e.pop("pruefsummen", None)
        repo, tag = split_image(e["image"])
        rule, role = stacks.rule_of(e, rules)
        place = locate(e["image"], rule)
        vague = e["version"] is None or (e.get("versionsquelle") == "Tag" and V.precision(e["version"]) < 3)
        if digests and place and vague and role != "teil" and not rule.get("ignorieren") and not rule.get("pruefen"):
            jobs.setdefault((place, tag, tuple(sorted(digests))), []).append(e)
    if jobs:
        log("Suche Versionen von %d Images in den Registries ..." % len(jobs))

    def search(job):
        try:
            return version_by_digest(registry, *job)
        except (SourceError, ValueError) + NET_ERRORS as exc:
            return exc

    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        found = list(pool.map(search, jobs))
    for version, members in zip(found, jobs.values()):
        if isinstance(version, Exception):
            # 401 und 404: lokal gebautes Image, das es in der Registry nicht gibt
            if not re.search(r"HTTP 40[14]$", str(version)):
                notes.append("Version von %s nicht in der Registry gesucht: %s" % (
                    members[0]["image"], getattr(version, "reason", version)))
            continue
        for e in members if version else ():
            e["version"], e["versionsquelle"] = version, "Registry"
            e.pop("zuletzt", None)
    return notes


def name_of(row, tag):
    return row["image"].split("@")[0].rsplit("/", 1)[-1].split(":")[0] + ":" + tag


def labels(option):
    """Arcane-Labels, wenn es keinen beweglichen Tag gibt: Arcane aendert dann den genauen Tag im Compose."""
    prefix, nums, suffix = split_tag(option["voll"])
    out = {"com.getarcaneapp.arcane.updater.strategy": "tag",
           "com.getarcaneapp.arcane.updater.constraint": ".".join(map(str, option["zweig"])) + ".x"}
    if suffix:
        out["com.getarcaneapp.arcane.updater.tag-pattern"] = "%s(?P<version>%s)%s" % (
            prefix, r"\.".join([r"\d+"] * len(nums)), re.escape(suffix))
    return out


def sentence(row):
    """Ein Satz fuer den Bericht."""
    rat = row.get("tagrat")
    if not rat or not (rat["nah"] or rat["fern"]):
        return None

    def text(o):
        effect = ", behebt %d von %d" % (o["behebt"], len(row["hit"])) if row["hit"] else ""
        if o["tag"]:
            kept = " (bleibt)" if o["tag"] == row.get("tag") else ""
            step = " (Wechsel von %s, Hinweise des Herstellers lesen)" % ".".join(map(str, o["wechsel"])) \
                if o["wechsel"] and o["wechsel"][0] == o["zweig"][0] else ""
            return "%s%s%s, derzeit %s%s" % (name_of(row, o["tag"]), kept, step, o["voll"], effect)
        why = "der Tag für den Zweig ist in der Registry veraltet" if o["veraltet"] else "die Registry bietet keinen Tag für %s.x" % ".".join(map(str, o["zweig"]))
        return "%s%s (%s, Patches nur über Arcane-Labels)" % (name_of(row, o["voll"]), effect, why)

    first = rat["nah"] or rat["fern"]
    out = "Empfohlener Tag: " + text(first)
    if rat["nah"] and rat["fern"]:
        out += ". Mit Wechsel der Hauptversion: " + text(rat["fern"])
    if row.get("tag_unbekannt"):
        out += ". Variante (z. B. -alpine) wie bisher im Compose beibehalten"
    return out


def as_text(rows):
    out, last = [], None
    for row in sorted(rows, key=lambda r: (r["server"], r.get("stack") or "", r["image"])):
        place = "%s / %s" % (row["server"], row.get("stack") or "ohne Stack")
        if place != last:
            out += ["", "== %s ==" % place]
            last = place
        out.append("%s, läuft mit %s" % (row["image"].split("@")[0].rsplit("/", 1)[-1], row["version"] or "unbekannter Version"))
        line = sentence(row)
        if line is None:
            line = "Registry nicht öffentlich, nicht geprüft" if row["tagrat"] is None and not locate(row["image"], row.get("rule")) \
                else "Kein Tag für einen Versionszweig gefunden, nichts zu ändern"
        out.append("  => " + line)
        first = row["tagrat"] and (row["tagrat"]["nah"] or row["tagrat"]["fern"])
        if first and not first["tag"]:
            out += ["     %s: '%s'" % kv for kv in labels(first).items()]
    return "\n".join(out).lstrip()
