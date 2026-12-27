"""Versionen und Versionsbereiche.

Grundregel: Was sich nicht sicher lesen laesst, wird als unlesbar gemeldet und
nie stillschweigend als "nicht betroffen" gewertet.
"""
import re
from collections import namedtuple

INF = float("inf")
_PRE = {"dev": -5, "nightly": -5, "canary": -5, "next": -5, "pre": -4, "preview": -4,
        "alpha": -4, "a": -4, "beta": -3, "b": -3, "m": -3, "milestone": -3, "rc": -2, "cr": -2}
_VERSION = re.compile(r"^(?:version\s*|release[-/]|v\.?\s*)?(\d+(?:\.\d+)*)(.*)$", re.I)
_PRE_RE = re.compile(r"^[-_.]?(nightly|canary|next|preview|alpha|beta|milestone|dev|pre|rc|cr|a|b|m)"
                     r"[-_.]?(\d*)(?![a-z])", re.I)
# Discourse: 2030.1.0-latest(.N) ist der Entwicklungsstand vor 2030.1.0. Nur dreistellig, 8.2-latest ist ein Image-Tag.
_LATEST_RE = re.compile(r"^-latest(?:\.(\d+))?$", re.I)
_POST_RE = re.compile(r"^[-_.]?(?:p|pl|patch|sp)(\d+)(?![a-z])", re.I)
_NEUTRAL = re.compile(r"^(?:[-_.]?(?:final|release|stable|ga|lts|ce|ee))?(?:\+.*)?$", re.I)

# MinIO: RELEASE.2025-04-22T22-12-26Z
_STAMP = re.compile(r"^(?:release\.)?(20\d\d)-(\d\d)-(\d\d)t(\d\d)-(\d\d)-(\d\d)z$", re.I)

Range = namedtuple("Range", "lo lo_inc hi hi_inc")  # None = offen
EVERYTHING = Range(None, True, None, True)


def key(nums, stage=0, n=0):
    nums = list(nums)
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    return (tuple(nums), stage, n)


def parse(text, lenient=False):
    """Vergleichsschluessel oder None. lenient ignoriert Image-Varianten wie -alpine."""
    stamp = _STAMP.match(str(text or "").strip())
    if stamp:
        return key(int(x) for x in stamp.groups())
    m = _VERSION.match(str(text or "").strip())
    if not m:
        return None
    if len(m.group(1)) >= 12 and "." not in m.group(1):
        return None  # Build-Nummer oder Hash, keine Version
    nums = [int(x) for x in m.group(1).split(".")]
    rest = m.group(2).strip()
    latest = _LATEST_RE.match(rest)
    if latest and len(nums) >= 3:
        return key(nums, -6, int(latest.group(1) or 0))
    pre = _PRE_RE.match(rest)
    if pre:
        tail = rest[pre.end():]
        if lenient or not tail or tail[0] in ".-+":
            return key(nums, _PRE[pre.group(1).lower()], int(pre.group(2) or 0))
        return None
    post = _POST_RE.match(rest)
    if post:
        return key(nums, 1, int(post.group(1)))
    if _NEUTRAL.match(rest) or (lenient and rest[0] in "-_+."):
        return key(nums)
    return None


def precision(text):
    if _STAMP.match(str(text or "").strip()):
        return 6
    m = _VERSION.match(str(text or "").strip())
    return len(m.group(1).split(".")) if m else 0


def convert(version, table):
    """Image-Version in die Zaehlung des Produkts umrechnen; der laengste passende Anfang gilt, '*' fuer alle uebrigen."""
    fits = [p for p in table if version == p or (version.startswith(p) and version[len(p)] in ".-+_")]
    return table[max(fits, key=len)] if fits else table.get("*")


def top_of(k):
    """Obergrenze einer unvollstaendigen Version: 8.2 -> 8.2.unendlich."""
    return (k[0] + (INF,), 0, 0)


def after(k):
    """Kleinster Wert direkt nach k, fuer 'behoben erst nach X'."""
    return (k[0], k[1], k[2] + 0.5)


def contains(r, k):
    if r.lo is not None and (k < r.lo or (k == r.lo and not r.lo_inc)):
        return False
    if r.hi is not None and (k > r.hi or (k == r.hi and not r.hi_inc)):
        return False
    return True


_OPEN = {"", "0", "*", "-", "unspecified", "any", "all", "all versions"}


def lower(text):
    """(ok, Schluessel oder None)"""
    t = str(text or "").strip().lower()
    if t in _OPEN:
        return True, None
    k = parse(re.sub(r"\.[*x]$", "", t))
    return k is not None, k


def upper(text, inclusive):
    """(ok, Schluessel, inklusive); 8.1.* wird als Ende des Zweigs 8.1 gelesen."""
    t = str(text or "").strip().lower()
    if t == "*":
        return True, None, True
    if re.search(r"\.[*x]$", t):
        k = parse(t[:-2])
        return k is not None, k and top_of(k), True
    k = parse(t)
    return k is not None, k, inclusive


def _range(lo, lo_inc, hi, hi_inc):
    ok1, l = lower(lo)
    ok2, h, inc = upper(hi, hi_inc) if hi is not None else (True, None, True)
    return Range(l, lo_inc, h, inc) if ok1 and ok2 else None


_V = r"(?:release\.|v)?\d[\w.*+-]*"
_CMP = re.compile(r"(<=|>=|<|>|==?|\u2264|\u2265)\s*(%s)" % _V)


def parse_expr(text):
    """Freitext wie '>= 1.2, < 1.4'. Liefert (Bereiche, vollstaendig gelesen)."""
    out, ok = [], True
    for part in re.split(r"\s*(?:\|\||;)\s*", str(text or "").strip().lower()):
        got = _expr_part(part)
        if got is None:
            ok = False
        else:
            out.extend(got)
    return out, ok


def _expr_part(t):
    if t in ("*", "all", "all versions", "any"):
        return [EVERYTHING]
    comps = _CMP.findall(t)
    if comps:
        if re.sub(r"[\s,&]|and", "", _CMP.sub("", t)):
            return None
        ranges, lo, lo_inc, hi, hi_inc = [], None, True, None, True
        for op, v in comps:
            op = {"\u2264": "<=", "\u2265": ">=", "==": "="}.get(op, op)
            if op == "=":
                r = _range(v, True, v, True)
                if r is None:
                    return None
                ranges.append(r)
            elif op[0] == ">":
                if lo is not None or hi is not None:  # neuer Abschnitt: '>= 1, < 2, >= 3, < 4'
                    r = _range(lo, lo_inc, hi, hi_inc)
                    if r is None:
                        return None
                    ranges.append(r)
                    hi = None
                lo, lo_inc = v, op == ">="
            else:
                if hi is not None:
                    return None
                hi, hi_inc = v, op == "<="
        if lo is not None or hi is not None:
            r = _range(lo, lo_inc, hi, hi_inc)
            if r is None:
                return None
            ranges.append(r)
        return ranges
    for pat, build in (
        (r"^(?:from )?(%s)\s*(?:-|\u2013|through|to|up to)\s+(%s)$", lambda a, b: _range(a, True, b, True)),
        (r"^(?:from )?(%s)\s+(?:before|prior to)\s+(%s)$", lambda a, b: _range(a, True, b, False)),
        (r"^(?:versions? )?(?:before|prior to)\s+(%s)$", lambda b: _range(None, True, b, False)),
        (r"^(?:up to|through)\s+(?:and including\s+)?(%s)$", lambda b: _range(None, True, b, True)),
        (r"^(%s)\s+(?:and|or)\s+(?:earlier|below|prior|older|lower)(?: versions)?$",
         lambda b: _range(None, True, b, True)),
    ):
        m = re.match(pat % ((_V,) * pat.count("%s")), t)
        if m:
            r = build(*m.groups())
            return [r] if r else None
    if re.search(r"\.[*x]$", t):
        r = _range(t, True, t, True)
        return [r] if r else None
    k = parse(t)
    return [Range(k, True, k, True)] if k else None


def parse_interval(text):
    """OpenCVE-Schreibweise '[1.0,2.0)'; mehrere Intervalle sind moeglich."""
    t = str(text or "").strip()
    pat = re.compile(r"([\[(])\s*([^,\[\]()]*)\s*,\s*([^,\[\]()]*)\s*([\])])")
    out, ok = [], True
    for a, lo, hi, b in pat.findall(t):
        r = _range(lo, a == "[", hi.strip() or None, b == "]")
        if r:
            out.append(r)
        else:
            ok = False
    rest = pat.sub("", t).strip(" ,|;")
    if rest:
        more, ok2 = parse_expr(rest.strip("[]"))
        out += more
        ok = ok and ok2
    return out, ok


def show(k):
    if k is None:
        return "?"
    names = {-6: "latest", -5: "dev", -4: "alpha", -3: "beta", -2: "rc"}
    nums, stage, n = k
    if INF in nums:
        return ".".join(str(x) for x in nums[:-1]) + ".*"
    if len(nums) >= 3 and nums[0] >= 2000 and len(nums) > 4:  # Zeitstempel
        return "RELEASE.%04d-%02d-%02dT%02d-%02d-%02dZ" % (nums + (0,) * (6 - len(nums)))
    s = ".".join(str(x) for x in (nums if len(nums) > 1 else nums + (0,)))
    whole = int(n)
    if stage < 0:
        s += "-%s%s%s" % (names[stage], "." if stage == -6 and whole else "", whole or "")
    elif stage > 0:
        s += "p%d" % whole
    return ("nach " + s) if n != whole else s
