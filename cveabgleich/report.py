"""Rangliste: eine Zeile je Upgrade, nicht je CVE."""
import html

from . import versions as V

LEVELS = ["Sofort", "Diese Woche", "Regulär", "Kein Fix bekannt", "Prüfen", "Unauffällig"]


ORDER = ("verfuegbar", "zweig", "gesamt")


def upgrades(row):
    return [(k, row["targets"][k]) for k in ORDER if k in row["targets"]]


def grade(row):
    if row.get("error"):
        return 4
    if row["hit"]:
        # nach der dringendsten behebbaren Luecke, auch wenn das verfuegbare Image sie noch nicht behebt
        fixable = set().union(*(t["fixed"] for t in row["targets"].values()))
        return min((c.level for c in row["hit"] if c.id in fixable), default=3)
    return 4 if row["unclear"] else 5


def sort_key(row):
    worst = max((c.points_score for c in row["hit"]), default=0)
    return (grade(row), -worst, -len(row["hit"]), row["name"], row["server"])


def describe(target):
    text = "%s: behebt %d" % (V.show(target["version"]), len(target["fixed"]))
    if target["left"]:
        text += ", offen/unklar bleiben %d" % len(target["left"])
    if target["new"]:
        text += ", neu dazu %d" % len(target["new"])
    return text


LABEL = {"zweig": "im selben Hauptzweig", "gesamt": "größtmögliche Wirkung", "verfuegbar": "laut Arcane bzw. Inventar verfügbar"}


def as_text(rows, problems, stand, limit=5):
    out = ["Stand der OpenCVE-Daten: %s" % stand, ""]
    last = None
    for row in rows:
        g = grade(row)
        if g != last:
            out += ["== %s ==" % LEVELS[g]]
            last = g
        out.append("%s %s (%s)" % (row["name"], row["version"] or "?", row["server"]))
        if row.get("error"):
            out += ["  ! " + row["error"], ""]
            continue
        out.append("  %d betroffen, %d unklar, %d geprüft" % (len(row["hit"]), len(row["unclear"]), row["total"]))
        for note in row.get("notes", []):
            out.append("  * " + note)
        for kind, t in upgrades(row):
            out.append("  -> %s (%s)" % (describe(t), LABEL[kind]))
        for c in row["hit"][:limit]:
            score = c.cvss[0]
            out.append("  - %s CVSS %s%s  %s" % (c.id, "?" if score is None else score,
                                                 " AUSGENUTZT" if c.exploited else "", c.title))
        if len(row["hit"]) > limit:
            out.append("  ... und %d weitere" % (len(row["hit"]) - limit))
        out.append("")
    out += ["Hinweis: " + p for p in problems]
    return "\n".join(out)


def as_dict(rows, problems, stand):
    def cve(c, row, unclear=False):
        d = {"id": c.id, "titel": c.title, "cvss": c.cvss[0], "epss": c.epss, "ausgenutzt": c.exploited,
             "punkte": c.points_score}
        if unclear:
            d["grund"] = c.reason(row["key"], row["exact"])
        return d
    return {"stand": stand, "hinweise": problems, "eintraege": [{
        "name": r["name"], "server": r["server"], "version": r["version"], "stufe": LEVELS[grade(r)],
        "fehler": r.get("error"), "hinweise": r.get("notes", []), "geprueft": r["total"],
        "upgrades": {k: {"version": V.show(t["version"]), "behebt": sorted(t["fixed"]),
                         "bleibt": sorted(t["left"]), "neu": sorted(t["new"])} for k, t in r["targets"].items()},
        "betroffen": [cve(c, r) for c in r["hit"]],
        "unklar": [cve(c, r, True) for c in r["unclear"]]} for r in rows]}


CSS = """:root{color-scheme:light dark;--line:#8884;--dim:#777}
body{font:15px/1.5 system-ui,sans-serif;max-width:1000px;margin:2rem auto;padding:0 1rem}
h1{font-size:1.5rem}h2{font-size:1.1rem;margin:2rem 0 .5rem}.dim{color:var(--dim)}
.app{border:1px solid var(--line);border-radius:8px;padding:.8rem 1rem;margin:.6rem 0}
.app>b{font-size:1.05rem}ul{margin:.4rem 0;padding-left:1.2rem}summary{cursor:pointer}
.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;margin-top:.5rem}
td,th{text-align:left;border-top:1px solid var(--line);padding:.3rem .5rem;vertical-align:top}
td:first-child{white-space:nowrap}.hot{color:#c62828;font-weight:600}"""


def as_html(rows, problems, stand):
    e = lambda s: html.escape(str(s))

    def table(cves, row, unclear):
        head = "<tr><th>CVE</th><th>CVSS</th><th>EPSS</th><th>%s</th></tr>" % ("Grund" if unclear else "Titel")
        body = []
        for c in cves:
            text = e(c.title)
            if unclear:
                text = e(c.reason(row["key"], row["exact"])) + "<br><span class=dim>" + text + "</span>"
            body.append("<tr><td><a href='https://app.opencve.io/cve/%s'>%s</a>%s</td><td>%s</td><td>%.1f %%</td><td>%s</td></tr>" % (
                e(c.id), e(c.id), " <span class=hot>ausgenutzt</span>" if c.exploited else "",
                "?" if c.cvss[0] is None else c.cvss[0], 100 * c.epss, text))
        return "<div class=wrap><table>%s%s</table></div>" % (head, "".join(body))

    parts, last = [], None
    for row in rows:
        g = grade(row)
        if g != last:
            parts.append("<h2>%s</h2>" % e(LEVELS[g]))
            last = g
        parts.append("<div class=app><b>%s %s</b> <span class=dim>%s</span>" % (
            e(row["name"]), e(row["version"] or "?"), e(row["server"])))
        if row.get("error"):
            parts.append("<div class=hot>%s</div></div>" % e(row["error"]))
            continue
        if row.get("notes"):
            parts.append("<div class=dim>%s</div>" % e("; ".join(row["notes"])))
        if row["targets"]:
            parts.append("<ul>%s</ul>" % "".join("<li>Upgrade auf <b>%s</b> <span class=dim>(%s)</span></li>" % (
                e(describe(t)), e(LABEL[k])) for k, t in upgrades(row)))
        if row["hit"]:
            parts.append("<details><summary>%d betroffen</summary>%s</details>" % (len(row["hit"]), table(row["hit"], row, False)))
        if row["unclear"]:
            parts.append("<details><summary>%d unklar</summary>%s</details>" % (len(row["unclear"]), table(row["unclear"], row, True)))
        parts.append("<div class=dim>%d CVEs geprüft</div></div>" % row["total"])
    notes = "".join("<p class=hot>%s</p>" % e(p) for p in problems)
    return ("<!doctype html><html lang=de><meta charset=utf-8><meta name=viewport content='width=device-width'>"
            "<title>Upgrade-Rangliste</title><style>%s</style><h1>Upgrade-Rangliste</h1>"
            "<p class=dim>Stand der OpenCVE-Daten: %s. Ob eine Lücke im konkreten Einsatz ausnutzbar ist, "
            "wird hier noch nicht bewertet.</p>%s%s</html>" % (CSS, e(stand), notes, "".join(parts)))
