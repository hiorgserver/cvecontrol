"""Datenquellen: OpenCVE-Datenbasis (Git), MITRE-Originaleintraege und NVD."""
import concurrent.futures
import http.client
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

KB_URL = "https://github.com/opencve/opencve-kb.git"
MITRE_URL = "https://cveawg.mitre.org/api/cve/"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?"
NVD_MAX_AGE = 20 * 3600
_CVE_PATH = re.compile(r"^\d{4}/(CVE-\d{4}-\d+)\.json$")


# Bricht die Verbindung mitten in der Antwort ab, meldet http.client das nicht als OSError
NET_ERRORS = (OSError, http.client.HTTPException)


class SourceError(Exception):
    pass


def retry(action, errors, tries=3):
    """Wiederholt bei voruebergehenden Fehlern; der letzte wird weitergegeben."""
    for attempt in range(tries):
        try:
            return action()
        except errors:
            if attempt == tries - 1:
                raise
            time.sleep(3 * (attempt + 1))


def fetch_json(url, headers=None, tries=3, read=json.load):
    for attempt in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "cve-abgleich", **(headers or {})})
            with urllib.request.urlopen(req, timeout=40) as resp:
                return read(resp)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            error = exc
        except NET_ERRORS + (ValueError,) as exc:
            error = exc
        if attempt < tries - 1:
            time.sleep(3 * (attempt + 1))
    raise SourceError("%s: %s" % (urllib.parse.urlsplit(url).netloc, error))


def fetch_text(url):
    return fetch_json(url, read=lambda resp: resp.read().decode("utf-8"))


def _remove_tree(path):
    """Git legt Objekte schreibgeschuetzt an; Windows loescht sie erst, wenn der Schutz entfernt ist."""
    if not os.path.exists(path):
        return
    if os.name == "nt":
        for folder, _, files in os.walk(path):
            for name in files:
                os.chmod(os.path.join(folder, name), stat.S_IWRITE)
    shutil.rmtree(path)


def _git(repo, *args, **kw):
    proc = subprocess.run(["git", "-C", repo, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)
    if proc.returncode:
        raise SourceError("git %s: %s" % (args[0], proc.stderr.decode(errors="replace").strip()))
    return proc.stdout


def _read_blobs(repo, names):
    """Liest viele Git-Objekte in einem Aufruf; fehlende ergeben None."""
    if not names:
        return
    data = _git(repo, "cat-file", "--batch", input=("\n".join(names) + "\n").encode())
    pos = 0
    for _ in names:
        end = data.index(b"\n", pos)
        head = data[pos:end].split()
        if head[-1] == b"missing":
            yield None
            pos = end + 1
            continue
        size = int(head[2])
        yield data[end + 1:end + 1 + size]
        pos = end + size + 2


def _index_chunk(args):
    repo, entries = args
    rows, bad = [], []
    for (path, oid), blob in zip(entries, _read_blobs(repo, [o for _, o in entries])):
        cve = _CVE_PATH.match(path).group(1)
        try:
            names = ((json.loads(blob).get("opencve") or {}).get("vendors") or {}).get("data") or []
        except (TypeError, ValueError, AttributeError):
            bad.append(cve)
            continue
        for name in names:
            vendor, sep, product = name.partition("$PRODUCT$")
            if sep:
                rows.append((vendor, product, cve))
    return rows, bad


class Store:
    def __init__(self, root):
        os.makedirs(root, exist_ok=True)
        self.repo = os.path.join(root, "opencve-kb.git")
        self.db = sqlite3.connect(os.path.join(root, "index.sqlite"))
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
            CREATE TABLE IF NOT EXISTS pc(vendor TEXT, product TEXT, cve TEXT, PRIMARY KEY(vendor, product, cve)) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS pc_cve ON pc(cve);
            CREATE INDEX IF NOT EXISTS pc_product ON pc(product);
            CREATE TABLE IF NOT EXISTS mitre(cve TEXT PRIMARY KEY, stamp TEXT, body TEXT);
            CREATE TABLE IF NOT EXISTS nvd(cpe TEXT PRIMARY KEY, fetched REAL, body TEXT);
        """)
        self.problems = []
        self._products = self._starts = None

    def meta(self, k, v=None):
        if v is not None:
            self.db.execute("REPLACE INTO meta VALUES(?,?)", (k, str(v)))
        row = self.db.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        return row and row[0]

    # --- OpenCVE -----------------------------------------------------------
    def update_kb(self, log=print, url=KB_URL):
        if not os.path.exists(os.path.join(self.repo, "HEAD")):
            log("Lade OpenCVE-Datenbasis zum ersten Mal, das dauert laenger ...")
            tmp = self.repo + ".neu"

            def clone():
                _remove_tree(tmp)
                if subprocess.run(["git", "clone", "-q", "--bare", "--depth", "1", url, tmp]).returncode:
                    raise SourceError("Download der OpenCVE-Datenbasis fehlgeschlagen")

            retry(clone, SourceError)
            os.rename(tmp, self.repo)
        elif url:
            log("Hole Aenderungen der OpenCVE-Datenbasis ...")
            retry(lambda: _git(self.repo, "fetch", "-q", "--depth", "1", url, "+HEAD:refs/heads/abgleich"), SourceError)
            _git(self.repo, "symbolic-ref", "HEAD", "refs/heads/abgleich")
        self.index(log)

    def index(self, log=print):
        head = _git(self.repo, "rev-parse", "HEAD").decode().strip()
        old = self.meta("commit")
        if old == head:
            log("Index ist aktuell.")
        else:
            gone, entries = [], []
            if old:
                raw = _git(self.repo, "diff-tree", "-r", "--no-renames", old, head).decode()
                for line in raw.splitlines():
                    info, path = line.split("\t", 1)
                    if _CVE_PATH.match(path):
                        gone.append(_CVE_PATH.match(path).group(1))
                        if info.split()[4] != "D":
                            entries.append((path, info.split()[3]))
            else:
                for line in _git(self.repo, "ls-tree", "-r", head).decode().splitlines():
                    info, path = line.split("\t", 1)
                    if _CVE_PATH.match(path):
                        entries.append((path, info.split()[2]))
            log("Indiziere %d CVE-Dateien ..." % len(entries))
            chunks = [(self.repo, entries[i:i + 1000]) for i in range(0, len(entries), 1000)]
            bad = []
            with self.db:  # eine Transaktion: bei Abbruch bleibt der alte Index gueltig
                if not old:
                    self.db.execute("DELETE FROM pc")
                self.db.executemany("DELETE FROM pc WHERE cve=?", ((c,) for c in gone))
                if len(chunks) > 1:
                    # bricht bei einem abgestuerzten Teilprozess ab, statt ihn endlos neu zu starten
                    with concurrent.futures.ProcessPoolExecutor(min(4, os.cpu_count() or 1)) as pool:
                        for rows, b in pool.map(_index_chunk, chunks):
                            self.db.executemany("INSERT OR IGNORE INTO pc VALUES(?,?,?)", rows)
                            bad += b
                else:
                    for rows, b in map(_index_chunk, chunks):
                        self.db.executemany("INSERT OR IGNORE INTO pc VALUES(?,?,?)", rows)
                        bad += b
                self.meta("commit", head)
            if bad:
                log("Warnung: %d Dateien nicht lesbar, z. B. %s" % (len(bad), bad[0]))
        self.meta("stand", _git(self.repo, "log", "-1", "--format=%cI", head).decode().strip())
        self.meta("geprueft", int(time.time()))
        self.db.commit()

    def cves_for(self, products):
        found = set()
        for name in products:
            vendor, _, product = name.partition("/")
            found.update(r[0] for r in self.db.execute(
                "SELECT cve FROM pc WHERE vendor=? AND product=?", (vendor, product)))
        return found

    def products(self):
        """Alle Produkte mit CVE-Anzahl und vereinfachten Namen (Hersteller, Produkt)."""
        if self._products is None:
            simple = lambda t: re.sub(r"[^a-z0-9]", "", t.lower())
            self._products = [(v, p, n, simple(v), simple(p)) for v, p, n in self.db.execute(
                "SELECT vendor, product, count(*) FROM pc GROUP BY vendor, product")]
        return self._products

    def keep_products(self, rows):
        """Uebernimmt die Liste aus einer frueheren Verbindung mit demselben Datenstand."""
        self._products = rows

    def products_like(self, words):
        """Vorauswahl fuer Vorschlaege: Produktname beginnt aehnlich oder Hersteller heisst so."""
        if any(len(w) < 3 for w in words):
            return self.products()
        if self._starts is None:
            self._starts = {}
            for row in self.products():
                for slot in {row[4][:3], "v:" + row[3]}:
                    self._starts.setdefault(slot, []).append(row)
        slots = {w[:3] for w in words} | {"v:" + w for w in words}
        return list(dict.fromkeys(row for slot in slots for row in self._starts.get(slot, ())))

    def kb_records(self, cves):
        cves = sorted(cves)
        names = ["HEAD:%s/%s.json" % (c.split("-")[1], c) for c in cves]
        return {c: json.loads(b) for c, b in zip(cves, _read_blobs(self.repo, names)) if b}

    # --- MITRE -------------------------------------------------------------
    def mitre_records(self, stamps):
        """stamps: {CVE: Aenderungsstand}; nur neue oder geaenderte werden geladen."""
        cached = {}
        for cve in stamps:
            row = self.db.execute("SELECT stamp, body FROM mitre WHERE cve=?", (cve,)).fetchone()
            if row:
                cached[cve] = row
        out = {c: json.loads(b) for c, (_, b) in cached.items()}
        todo = [c for c, s in stamps.items() if c not in cached or cached[c][0] != s]

        def load(cve):
            try:
                return cve, fetch_json(MITRE_URL + cve), None
            except SourceError as exc:
                return cve, None, exc

        failed = 0
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            for cve, body, err in pool.map(load, todo):
                if err or body is None:
                    failed += 1
                    continue
                slim = {"cna": (body.get("containers") or {}).get("cna") or {}}
                slim["cna"] = {k: slim["cna"][k] for k in ("affected", "descriptions") if k in slim["cna"]}
                self.db.execute("REPLACE INTO mitre VALUES(?,?,?)", (cve, stamps[cve], json.dumps(slim)))
                out[cve] = slim
        self.db.commit()
        if failed:
            self.problems.append("MITRE: %d Eintraege nicht (neu) geladen" % failed)
        return out

    # --- NVD ---------------------------------------------------------------
    def nvd_configs(self, products, offline=False):
        """{CVE: configurations} fuer alle Produkte; NVD erlaubt ohne Schluessel 5 Anfragen je 30 s."""
        out, api_key = {}, os.environ.get("NVD_API_KEY")
        for name in sorted(products):
            row = self.db.execute("SELECT fetched, body FROM nvd WHERE cpe=?", (name,)).fetchone()
            if not offline and (not row or time.time() - row[0] > NVD_MAX_AGE):
                try:
                    body = json.dumps(self._load_nvd(name, api_key))
                    row = (time.time(), body)
                    self.db.execute("REPLACE INTO nvd VALUES(?,?,?)", (name, *row))
                    self.db.commit()
                except SourceError as exc:
                    self.problems.append("NVD fuer %s nicht geladen (%s)%s" % (
                        name, exc, ", nutze aelteren Stand" if row else ""))
            if row:
                for cve, conf in json.loads(row[1]).items():
                    out[cve] = conf
        return out

    @staticmethod
    def _load_nvd(name, api_key):
        vendor, _, product = name.partition("/")
        esc = lambda s: re.sub(r"([^\w\-.])", r"\\\1", s)
        result, start = {}, 0
        while True:
            query = urllib.parse.urlencode({"virtualMatchString": "cpe:2.3:a:%s:%s" % (esc(vendor), esc(product)),
                                            "resultsPerPage": 2000, "startIndex": start})
            page = fetch_json(NVD_URL + query, {"apiKey": api_key} if api_key else None)
            time.sleep(1 if api_key else 6.5)
            if page is None:
                return result
            for item in page["vulnerabilities"]:
                cve = item["cve"]
                if cve.get("vulnStatus") != "Rejected":
                    result[cve["id"]] = cve.get("configurations") or []
            start += page["resultsPerPage"]
            if start >= page["totalResults"] or not page["resultsPerPage"]:
                return result
