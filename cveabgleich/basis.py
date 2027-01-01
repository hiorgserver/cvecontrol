"""Basis eigener Images: Sie erben von ihrem Grundimage Variablen wie PHP_VERSION. Daraus wird ein eigener Berichtseintrag.

Abgeglichen wird nur diese Software, nicht der eigene Code und keine nachinstallierten Pakete.
"""
import re

from . import match
from . import versions as V
from .images import split_image

OWN = "eigene Images"   # Grund in produkte.json, an dem eigene Images erkannt werden
LABEL = "cvecontrol.basis"  # z. B. "php:8.4.29", mehrere mit Komma; fuer Images, deren Variablen nicht genuegen
OCI_BASE = "org.opencontainers.image.base.name"
# Name: (Anzeigename, Variable, Produkte, so viele Stellen bilden einen Zweig, in dem ein Upgrade gefahrlos sein sollte)
KNOWN = {
    "php": ("PHP", "PHP_VERSION", ["php/php", "php_group/php"], 2),
    "nginx": ("nginx", "NGINX_VERSION", ["f5/nginx", "f5/nginx_open_source", "nginx/nginx"], 2),
    "node": ("Node.js", "NODE_VERSION", ["nodejs/node.js", "nodejs/nodejs"], 1),
    "python": ("Python", "PYTHON_VERSION", ["python/python", "python/cpython", "python_software_foundation/cpython",
                                            "python_software_foundation/python"], 2),
    "httpd": ("Apache httpd", "HTTPD_VERSION", ["apache/http_server", "apache/apache_http_server",
                                                "apache_software_foundation/apache_http_server"], 2),
    "ruby": ("Ruby", "RUBY_VERSION", ["ruby-lang/ruby", "yukihiro_matsumoto/ruby"], 2),
    "tomcat": ("Tomcat", "TOMCAT_VERSION", ["apache/tomcat", "apache/apache_tomcat", "apache_software_foundation/tomcat",
                                            "apache_tomcat/apache_tomcat"], 2),
    "caddy": ("Caddy", "CADDY_VERSION", ["caddyserver/caddy", "caddy_project/caddy"], 1),
}


def is_own(rule):
    return bool((rule or {}).get("ignorieren") and rule.get("grund") == OWN)


def find(config):
    """[{"name", "version"}] aus der Konfiguration eines Images."""
    found, labels = {}, (config or {}).get("labels") or {}
    env = dict(i.split("=", 1) for i in (config or {}).get("env") or [] if "=" in i)
    given = [(name, env.get(var, "")) for name, (_, var, _, _) in KNOWN.items()]
    for ref in str(labels.get(OCI_BASE) or "").split(",") + str(labels.get(LABEL) or "").split(","):
        repo, tag = split_image(ref.strip())
        # nur das offizielle Image; firma/php zaehlt womoeglich anders
        given.append((repo, re.sub(r"^(v?\d[\d.]*).*", r"\1", tag)))
    for name, version in given:
        version = version.strip()
        # Das Label steht hinten und gewinnt, sofern es nicht ungenauer ist
        if name in KNOWN and V.parse(version, True) and V.precision(version) >= V.precision(found.get(name, "0")):
            found[name] = version
    return [{"name": n, "version": v} for n, v in found.items()]


def expand(entries):
    """Ersetzt eigene Images mit bekannter Basis durch je einen Eintrag fuer diese. entries: aus stacks.assign()"""
    out = []
    for e in entries:
        known = [b for b in e.get("basis") or [] if b.get("name") in KNOWN] if is_own(e["regel"]) else []
        for b in known:
            title, _, products, _ = KNOWN[b["name"]]
            out.append(dict(e, regel={"name": title, "produkte": products}, version=str(b["version"]), versionsquelle=None, arcane=None,
                            neueste=None, basis_name=b["name"]))
        out += [] if known else [e]
    return out


def _option(row, at):
    cands, hits = row["cands"], {c.id for c in row["hit"]}
    fixed = {c.id for c in row["hit"] if c.status(at) == match.NO}
    fresh = {c.id for c in cands if c.id not in hits and c.status(row["key"]) == match.NO and c.status(at) == match.YES}
    return {"version": at, "fixed": fixed, "left": hits - fixed, "new": fresh}


def advise(row, versions):
    """Setzt row["targets"] und row["ways"]: womit neu gebaut werden sollte. versions: aus tags.published() oder None."""
    _, _, _, size = KNOWN[row["basis_name"]]
    k, known = row["key"], row["targets"]
    branch = lambda v: v[0][:size]
    stable = lambda t: t and t["version"][1] >= 0  # CVE-Daten nennen auch Vorabversionen wie 3.15-rc3
    planned = [t for t in (known.get("zweig"), known.get("gesamt")) if stable(t)]
    if versions is None:
        options = planned
    else:
        newest = {}
        for v in versions:
            if v > k:
                newest[branch(v)] = v
        options = [_option(row, v) for v in newest.values()]
    value = lambda t: len(t["fixed"]) - len(t["new"])
    options = sorted((t for t in options if t["fixed"]), key=lambda t: t["version"])
    near = next((t for t in options if branch(t["version"]) == branch(k)), None)
    far = max((t for t in options if t is not near), key=value, default=None)  # bei gleicher Wirkung der kleinste Sprung
    if near and far and value(far) <= value(near):
        far = None
    text = lambda t: "%s %s" % (row["name"], V.show(t["version"]))
    count = lambda t: "behebt %d von %d%s" % (len(t["fixed"]), len(row["hit"]), ", neu dazu %d" % len(t["new"]) if t["new"] else "")
    row["targets"] = {name: t for name, t in (("zweig", near), ("gesamt", far)) if t}
    row["ways"] = []
    if near:
        row["ways"].append("Image neu bauen mit %s oder neuer (%s)" % (text(near), count(near)))
        if far:
            row["ways"].append("Mit größerem Versionssprung: %s (%s)" % (text(far), count(far)))
    elif far:
        row["ways"].append("Image neu bauen und dabei auf %s wechseln (%s), im bisherigen Zweig hilft keine neuere Version" % (text(far), count(far)))
    elif row["hit"]:
        row["ways"].append("Neu bauen hilft noch nicht, es ist keine reparierte Version bekannt")
    if versions is None and options:
        row["ways"].append("Ob es dazu ein Image gibt, ließ sich nicht prüfen")
    elif versions is not None:
        soon = next((t for t in planned if branch(t["version"]) == branch(k) and t["version"] not in versions), None)
        more = soon and soon["fixed"] - (near["fixed"] if near else set())
        if more:
            pending = "%d %sbehebt erst %s, dazu gibt es noch kein offizielles Image" % (len(more), "weitere " if options else "", text(soon))
            row["ways"] = row["ways"] + [pending] if options else ["Neu bauen hilft noch nicht: " + pending]


def covered(rows):
    """{Image: Basis} der eigenen Images, deren Basis im Bericht steht."""
    out = {}
    for r in rows:
        for repo in r.get("basis_von") or []:
            out.setdefault(repo, []).append("%s %s" % (r["name"], r["version"]))
    return out
