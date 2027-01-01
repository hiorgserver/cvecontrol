"""Entscheidet je CVE und Version: betroffen, unklar oder nicht betroffen."""
import re

from . import versions as V

YES, NO, UNKNOWN = "betroffen", "nicht betroffen", "unklar"
_PACKAGE_TYPES = {"rpm", "deb", "dpkg", "apk"}
_VAGUE = re.compile(r"\b(?:and|or) (?:earlier|prior|below|older|lower|previous)|\b(?:through|before|prior to|up to)\b", re.I)


def norm(s):
    return re.sub(r"[^a-z0-9]", "", str(s or "").lower())


class Statement:
    """Aussage einer Quelle: betroffene und nicht betroffene Bereiche."""

    def __init__(self):
        self.affected, self.unaffected = [], []
        self.complete = True      # alles gelesen?
        self.default = None       # Standardstatus laut Melder
        self.condition = None     # z. B. nur unter Windows

    def verdict(self, k):
        if any(V.contains(r, k) for r in self.unaffected):
            return NO
        if any(V.contains(r, k) for r in self.affected):
            return UNKNOWN if self.condition else YES
        if not self.complete or not (self.affected or self.unaffected):
            return UNKNOWN
        if self.default == "affected":
            return YES
        return UNKNOWN if self.default == "unknown" else NO


def _close_open_ranges(st, ranges):
    """F5 nennt '1.31.0 bis <1.31.11', '1.30.0 bis <1.30.9' und dazu '0.7.44 bis *'.

    Der offene Bereich meint die aelteren Zweige ohne Fix, schliesst woertlich aber auch die reparierten Versionen ein. Deshalb gilt ein
    Zweig ab seinem Fix als nicht betroffen, und oberhalb des letzten Fix macht diese Quelle keine Aussage.
    """
    out = []
    for r in ranges:
        fixed = [f for f in ranges if r.hi is None and f.hi is not None and not f.hi_inc and f.lo is not None
                 and (r.lo is None or f.lo > r.lo)]
        if fixed:
            r = r._replace(hi=max(f.hi for f in fixed), hi_inc=False)
            st.default = st.default or "unknown"
        for f in fixed:
            branch = f.hi[0][:-1]
            top = V.top_of(V.key(branch)) if branch and (f.lo[0] + (0,) * len(branch))[:len(branch)] == branch else None
            if top and not any(o is not f and o.hi is not None and o.hi > f.hi and (o.lo is None or o.lo < top) for o in ranges
                               if o.lo is None or o.lo >= f.hi):
                st.unaffected.append(V.Range(f.hi, True, top, True))
        out.append(r)
    return out


def from_opencve(record, products):
    st, aliases = Statement(), set()
    for item in (record.get("enrichment") or {}).get("affected") or []:
        if "%s/%s" % (item.get("vendor"), item.get("product")) not in products:
            continue
        aliases.add(norm((item.get("original") or {}).get("product")))
        affected = []
        for conf in item.get("configurations") or []:
            ranges, ok = V.parse_interval((conf.get("versions") or {}).get("value"))
            st.complete &= ok
            (affected if conf.get("status") == "affected" else st.unaffected).extend(ranges)
        st.affected += _close_open_ranges(st, affected)
    return st, aliases - {"", "na"}


def from_mitre(record, products, aliases=()):
    st = Statement()
    names = {norm(p.partition("/")[2]) for p in products} | set(aliases)
    vendors = {norm(p.partition("/")[0]) for p in products}
    cna = (record or {}).get("cna") or {}
    for item in cna.get("affected") or []:
        own = {norm(item.get("product")), norm(str(item.get("packageName") or "").split("/")[-1])} - {""}
        full = {v + n for v in vendors for n in names}
        if not own & (names | full):
            continue
        default = item.get("defaultStatus")
        versions = item.get("versions") or []
        if not versions:
            st.complete = False
        used, affected = 0, []
        for v in versions:
            kind = str(v.get("versionType") or "").lower()
            # 'rpm' steht auch bei normalen Versionen (PostgreSQL); nur echte Paketversionen auslassen
            if kind == "git" or (kind in _PACKAGE_TYPES and _mitre_segments(v) is None):
                continue
            used += 1
            if v.get("status") not in ("affected", "unaffected"):
                st.complete = False
                continue
            segments = _mitre_segments(v)
            if segments is None:
                st.complete = False
                continue
            for status, r in segments:
                (affected if status == "affected" else st.unaffected).append(r)
        st.affected += _close_open_ranges(st, affected)
        if default == "affected" and used:
            # Wer nur betroffene Bereiche nennt, meint mit dem Standard nicht "alles andere auch":
            # sonst waere selbst die reparierte Version betroffen. Dann entscheiden die uebrigen Quellen.
            limits = any(v.get("status") == "unaffected" or v.get("changes") for v in versions)
            st.default = "affected" if limits or st.default == "affected" else "unknown"
        elif default == "unknown" and st.default is None:
            st.default = "unknown"
    # 'Version 1.2.3' ohne Bereich, obwohl der Text 'und aelter' sagt: nicht als Entwarnung werten.
    if st.affected and all(r.lo == r.hi and r.lo is not None for r in st.affected):
        text = " ".join(d.get("value") or "" for d in cna.get("descriptions") or [])
        if _VAGUE.search(text):
            st.complete = False
    return st


def _mitre_segments(v):
    status, start = v["status"], v.get("version")
    end = v.get("lessThan") or v.get("lessThanOrEqual")
    if end is None and not v.get("changes"):
        ranges, ok = V.parse_expr(start)
        return [(status, r) for r in ranges] if ok and ranges else None
    if end is None:
        end = "*"
    ok1, lo = V.lower(start)
    ok2, hi, inc = V.upper(end, "lessThan" not in v)
    if not ok1 or not ok2:
        return None
    out = []
    changes = []
    for c in v.get("changes") or []:
        k = V.parse(c.get("at"))
        if k is None or c.get("status") not in ("affected", "unaffected"):
            return None
        changes.append((k, c["status"]))
    for k, new in sorted(changes):
        if hi is not None and k > hi:
            break
        out.append((status, V.Range(lo, True, k, False)))
        lo, status = k, new
    out.append((status, V.Range(lo, True, hi, inc)))
    return out


_OTHER_OS = {"windows": "Windows", "macos": "macOS", "mac_os_x": "macOS", "iphone_os": "iOS", "android": "Android"}


def _cpe(criteria):
    parts = [re.sub(r"\\(.)", r"\1", p) for p in re.split(r"(?<!\\):", criteria)]
    return parts + ["*"] * (13 - len(parts))


def from_nvd(configs, products):
    st, free, bound = Statement(), [], []
    for conf in configs or []:
        nodes = conf.get("nodes") or []
        own, platforms = [], set()
        for node in nodes:
            for m in node.get("cpeMatch") or []:
                p = _cpe(m["criteria"])
                if m.get("vulnerable") and "%s/%s" % (p[3], p[4]) in products:
                    own.append((m, p))
                elif not m.get("vulnerable"):
                    platforms.add(p[4])
        # UND-Verknuepfung mit fremdem Betriebssystem
        foreign = {_OTHER_OS.get(p) or ("Windows" if p.startswith("windows") else None) for p in platforms}
        limited = conf.get("operator") == "AND" and platforms and None not in foreign
        for m, p in own:
            only = limited and ", ".join(sorted(foreign))
            tsw = p[10]
            if tsw in _OTHER_OS:
                only = _OTHER_OS[tsw]
            r = _nvd_range(m, p)
            if r is None:
                st.complete = False
            elif only:
                bound.append((r, only))
            else:
                free.append(r)
    if free or not bound:
        st.affected = free + [r for r, _ in bound if not free]
    else:
        st.affected = [r for r, _ in bound]
        st.condition = "laut NVD nur mit " + ", ".join(sorted({c for _, c in bound}))
    return st


def _nvd_range(m, p):
    lo, lo_inc = m.get("versionStartIncluding"), True
    if lo is None and m.get("versionStartExcluding") is not None:
        lo, lo_inc = m["versionStartExcluding"], False
    hi, hi_inc = m.get("versionEndIncluding"), True
    if hi is None and m.get("versionEndExcluding") is not None:
        hi, hi_inc = m["versionEndExcluding"], False
    if lo is None and hi is None:
        if p[5] == "*":
            return V.EVERYTHING
        k = V.parse(p[5] + ("" if p[6] in "*-" else "-" + p[6]))
        return V.Range(k, True, k, True) if k else None
    return V._range(lo, lo_inc, hi, hi_inc)


class Candidate:
    """Eine CVE mit den Aussagen aller Quellen."""

    def __init__(self, cve, kb, mitre, nvd, products, vague=(), caveat=None):
        self.id, self.kb = cve, kb
        self.caveat = caveat  # Grund, warum ein Treffer beim Image nicht sicher zutrifft
        opencve, aliases = from_opencve(kb, products)
        self.statements = {"MITRE": from_mitre(mitre, products, aliases),
                           "NVD": from_nvd(nvd, products),
                           "OpenCVE": opencve}
        tagged = {n.replace("$PRODUCT$", "/") for n in
                  ((kb.get("opencve") or {}).get("vendors") or {}).get("data") or []}
        # Sammelprodukt des Herstellers: welche Komponente gemeint ist, steht nur im Text
        self.vague = bool(vague) and not (tagged & (set(products) - set(vague)))

    def points(self, k, exact):
        """Bei unvollstaendiger Version (8.2) alle Stellen pruefen, an denen sich das Ergebnis aendern kann."""
        if exact:
            return [k]
        top = V.top_of(k)
        pts = {k, top}
        for st in self.statements.values():
            for r in st.affected + st.unaffected:
                pts.update(b for b in (r.lo, r.hi) if b is not None and k < b < top)
        return sorted(pts)

    def verdicts(self, k):
        got = {name: st.verdict(k) for name, st in self.statements.items()}
        # OpenCVE leitet seine Bereiche vom Melder ab und verliert dabei teils Untergrenzen.
        # Ist das Original lesbar, zaehlt nur dieses.
        if got["MITRE"] != UNKNOWN:
            del got["OpenCVE"]
        return got

    def _at(self, k):
        known = {v for v in self.verdicts(k).values() if v != UNKNOWN}
        if known == {YES}:
            return UNKNOWN if self.vague or self.caveat else YES
        return NO if known == {NO} else UNKNOWN

    def status(self, k, exact=True):
        got = {self._at(p) for p in self.points(k, exact)}
        return got.pop() if len(got) == 1 else UNKNOWN

    def reason(self, k, exact=True):
        if not exact and len({self._at(p) for p in self.points(k, exact)}) > 1:
            return "installierte Version zu ungenau angegeben"
        v = self.verdicts(k)
        for st in self.statements.values():
            if st.condition and any(V.contains(r, k) for r in st.affected):
                return st.condition
        yes, no = [n for n in v if v[n] == YES], [n for n in v if v[n] == NO]
        if yes and no:
            return "%s: betroffen, %s: nicht betroffen" % ("/".join(yes), "/".join(no))
        if yes and self.caveat:
            return self.caveat
        if yes and self.vague:
            return "Sammelmeldung des Herstellers, Komponente im Text pruefen"
        return "keine auswertbare Versionsangabe"

    def fixes(self, k):
        """Versionen oberhalb von k, ab denen ein betroffener Bereich endet."""
        out = set()
        used = self.verdicts(k)
        for name, st in self.statements.items():
            for r in st.affected if name in used else ():
                if r.hi is not None and r.hi >= k:
                    if V.INF in r.hi[0]:
                        nums = list(r.hi[0][:-1])
                        nums[-1] += 1
                        out.add(V.key(nums))
                    else:
                        out.add(V.after(r.hi) if r.hi_inc else r.hi)
        return out

    # --- Bewertung ---------------------------------------------------------
    def _metric(self, name):
        return (((self.kb.get("opencve") or {}).get("metrics") or {}).get(name) or {}).get("data") or {}

    @property
    def cvss(self):
        for m in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
            if self._metric(m).get("score") is not None:
                return float(self._metric(m)["score"]), self._metric(m).get("vector") or ""
        return None, ""

    @property
    def epss(self):
        return float(self._metric("epss").get("score") or 0)

    @property
    def exploited(self):
        return bool(self._metric("kev")) or (self._metric("ssvc").get("options") or {}).get("Exploitation") == "active"

    @property
    def open_remote(self):
        return "AV:N" in self.cvss[1] and "PR:N" in self.cvss[1]

    @property
    def level(self):
        """0 sofort, 1 diese Woche, 2 regulaer"""
        score = self.cvss[0] or 0
        if self.exploited:
            return 0
        if score >= 9 or self.epss >= 0.1 or (score >= 7 and self.open_remote):
            return 1
        return 2

    @property
    def points_score(self):
        base = 5.0 if self.cvss[0] is None else self.cvss[0]
        return round(100.0 if self.exploited else 10 * base * (0.7 + 0.3 * self.epss ** 0.5), 1)

    def _text(self, name):
        return (((self.kb.get("opencve") or {}).get(name) or {}).get("data")) or ""

    @property
    def title(self):
        text = self._text("title") or self._text("description")
        text = " ".join(str(text).split())
        return text if len(text) < 140 else text[:137] + "..."

    @property
    def rejected(self):
        d = str(self._text("description")).lower()
        return d.startswith(("rejected reason", "** reject **"))


def recommend(cands, k, exact, latest=None, depth=1):
    """depth: So viele Stellen muessen fuer denselben Zweig gleich sein. Sinnvolle Zielversionen: kleinstes Upgrade im selben Hauptzweig und das insgesamt wirksamste."""
    hit = [c for c in cands if c.status(k, exact) == YES]
    # auch Grenzen anderer Zweige: 2.0 kann eine Luecke wieder enthalten, die 1.5 behebt
    targets = {t for c in cands for t in c.fixes(k) if t > k} if hit else set()
    scored = []
    for t in sorted(targets | ({latest} if latest and latest > k else set())):
        left = {c.id for c in hit if c.status(t) != NO}
        fresh = {c.id for c in cands if c not in hit and c.status(t) == YES and c.status(k, exact) == NO}
        scored.append({"version": t, "fixed": {c.id for c in hit} - left, "left": left, "new": fresh})
    out = {}
    best = lambda rows: min(rows, key=lambda s: (len(s["left"]) + len(s["new"]), s["version"]))
    same = [s for s in scored if s["version"][0][:depth] == k[0][:depth]]
    if same and best(same)["fixed"]:
        out["zweig"] = best(same)
    if scored and best(scored)["fixed"] and best(scored) is not out.get("zweig"):
        out["gesamt"] = best(scored)
    if latest and latest > k:
        out["verfuegbar"] = next(s for s in scored if s["version"] == latest)
    return hit, out
