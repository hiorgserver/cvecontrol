"""Rangliste: eine Zeile je Upgrade, nicht je CVE."""
import html

from . import versions as V

LEVELS = ["Sofort", "Diese Woche", "Regulär", "Wartet auf Hersteller", "Kein Fix bekannt", "Prüfen", "Unauffällig"]


ORDER = ("verfuegbar", "zweig", "gesamt")


def upgrades(row):
    """Bei der Basis eigener Images steht das Ziel schon im Rat zum Neubau."""
    return [] if row.get("basis_von") else [(k, row["targets"][k]) for k in ORDER if k in row["targets"]]


def grade(row):
    if row.get("error"):
        return 5
    if row.get("parts"):
        return _grade_stack(row)
    if row["hit"]:
        # nach der dringendsten behebbaren Luecke, auch wenn das verfuegbare Image sie noch nicht behebt
        fixable = set().union(*(t["fixed"] for t in row["targets"].values()))
        return min((c.level for c in row["hit"] if c.id in fixable), default=4)
    return 5 if row["unclear"] else 6


def _grade_stack(row):
    """Bei komplett gepflegten Stacks zaehlt, was das aktuelle Release behebt."""
    if not row["release"]:
        return min(grade(p) for p in row["parts"])
    if row["hit"]:
        return min((c.level for c in row["hit"] if c.id in row["fixed"]), default=3)
    return 5 if row["unclear"] or any(p.get("error") for p in row["parts"]) else 6


def title(row):
    """(Ueberschrift, Ort)"""
    where = row["server"]
    if row.get("stack"):
        where = "Stack %s auf %s" % (row["stack"], where)
    based = " (Basis von %s)" % ", ".join(row["basis_von"]) if row.get("basis_von") else ""
    return "%s %s%s" % (row["name"], row["version"] or "?", based), where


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
        out.append("%s (%s)" % title(row))
        if row.get("error"):
            out += ["  ! " + row["error"], ""]
            continue
        out.append("  %d betroffen, %d unklar, %d geprüft" % (len(row["hit"]), len(row["unclear"]), row["total"]))
        if row.get("ignored"):
            out.append("  %d als nicht relevant bewertet" % len(row["ignored"]))
        if row.get("warning"):
            out.append("  ! " + row["warning"])
        for way in row.get("ways", []):
            out.append("  => " + way)
        for p in row.get("parts", []):
            if p.get("error"):
                out.append("  - %s: nicht abgeglichen, %s" % (p["name"], p["error"]))
            elif p["hit"]:
                out.append("  - %s %s: %d betroffen; Hersteller liefert %s" % (
                    p["name"], p["version"], len(p["hit"]), p.get("ships", "unbekannt")))
        if row.get("parts"):
            out.append("")
            continue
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
    def entry(r):
        d = plain(r)
        if r.get("parts"):
            d.update(release=(r["release"] or {}).get("version"), behebt=sorted(r["fixed"]), kommend=sorted(r["coming"]),
                     warnung=r.get("warning"), komponenten=[dict(plain(p), hersteller=p.get("ships")) for p in r["parts"]])
            del d["betroffen"], d["unklar"]
        return d

    plain = lambda r: {
        "stack": r.get("stack"), "image": r.get("repo"), "images": r.get("images") or [], "dienste": r.get("dienste") or [],
        "stack_version": r.get("stack_version"), "basis_von": r.get("basis_von") or [], "anwendung": r.get("anwendung"), "herkunft": r.get("herkunft"),
        "nicht_relevant": [dict(cve(c, r), begruendung=why) for c, why in r.get("ignored") or []], "empfehlung": r.get("ways", []),
        "name": r["name"], "server": r["server"], "version": r["version"], "stufe": LEVELS[grade(r)],
        "fehler": r.get("error"), "hinweise": r.get("notes", []), "geprueft": r["total"],
        "upgrades": {k: {"version": V.show(t["version"]), "behebt": sorted(t["fixed"]),
                         "bleibt": sorted(t["left"]), "neu": sorted(t["new"])} for k, t in r["targets"].items()},
        "betroffen": [cve(c, r) for c in r["hit"]],
        "unklar": [cve(c, r, True) for c in r["unclear"]] if not r.get("parts") else []}
    return {"stand": stand, "hinweise": problems, "eintraege": [entry(r) for r in rows]}


BAR = "<!-- leiste -->"  # hier setzt der Webserver seine Kopfzeile ein

CSS = """:root{color-scheme:light dark;--line:#8884;--dim:#777}
body{font:15px/1.5 system-ui,sans-serif;max-width:1000px;margin:2rem auto;padding:0 1rem}
h1{font-size:1.5rem}h2{font-size:1.1rem;margin:2rem 0 .5rem}.dim{color:var(--dim)}
.app{border:1px solid var(--line);border-radius:8px;padding:.8rem 1rem;margin:.6rem 0}
.app>b{font-size:1.05rem}ul{margin:.4rem 0;padding-left:1.2rem}summary{cursor:pointer}
.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;margin-top:.5rem}
td,th{text-align:left;border-top:1px solid var(--line);padding:.3rem .5rem;vertical-align:top}
td:first-child{white-space:nowrap}.hot{color:#c62828;font-weight:600}
.way{border-left:3px solid #2e7d32;padding-left:.6rem;margin:.3rem 0}"""


def as_html(rows, problems, stand):
    e = lambda s: html.escape(str(s))

    def table(cves, row, unclear, why=None):
        head = "<tr><th>CVE</th><th>CVSS</th><th>EPSS</th><th>%s</th></tr>" % ("Grund" if unclear else "Begründung" if why else "Titel")
        body = []
        for c in cves:
            text = e(c.title)
            if unclear:
                text = e(c.reason(row["key"], row["exact"])) + "<br><span class=dim>" + text + "</span>"
            if why:
                text = e(why[c.id]) + "<br><span class=dim>" + text + "</span>"
            body.append("<tr><td><a href='https://app.opencve.io/cve/%s'>%s</a>%s</td><td>%s</td><td>%.1f %%</td><td>%s</td></tr>" % (
                e(c.id), e(c.id), " <span class=hot>ausgenutzt</span>" if c.exploited else "",
                "?" if c.cvss[0] is None else c.cvss[0], 100 * c.epss, text))
        return "<div class=wrap><table>%s%s</table></div>" % (head, "".join(body))

    def ways(row):
        out = "<div class=hot>%s</div>" % e(row["warning"]) if row.get("warning") else ""
        return out + "".join("<div class=way>%s</div>" % e(w) for w in row.get("ways") or [])

    def details(row):
        out = ""
        if row["targets"]:
            out += "<ul>%s</ul>" % "".join("<li>Laut CVE-Daten: <b>%s</b> <span class=dim>(%s)</span></li>" % (
                e(describe(t)), e(LABEL[k])) for k, t in upgrades(row))
        if row["hit"]:
            out += "<details><summary>%d betroffen</summary>%s</details>" % (len(row["hit"]), table(row["hit"], row, False))
        if row["unclear"]:
            out += "<details><summary>%d unklar</summary>%s</details>" % (len(row["unclear"]), table(row["unclear"], row, True))
        if row.get("ignored"):
            out += "<details><summary>%d als nicht relevant bewertet</summary>%s</details>" % (
                len(row["ignored"]), table([c for c, _ in row["ignored"]], row, False, dict((c.id, why) for c, why in row["ignored"])))
        return out

    def part(p):
        if p.get("error"):
            return "<tr><td>%s</td><td>%s</td><td class=dim>nicht abgeglichen: %s</td></tr>" % (
                e(p["name"]), e(p["version"] or "?"), e(p["error"]))
        return "<tr><td>%s</td><td>%s</td><td>%s%s</td></tr>" % (
            e(p["name"]), e(p["version"]), "Hersteller liefert " + e(p.get("ships", "unbekannt")),
            details(dict(p, targets={})) or "<div class=dim>keine bekannte Lücke</div>")

    parts, last = [], None
    for row in rows:
        g = grade(row)
        if g != last:
            parts.append("<h2>%s</h2>" % e(LEVELS[g]))
            last = g
        head, where = title(row)
        parts.append("<div class=app><b>%s</b> <span class=dim>%s</span>" % (e(head), e(where)))
        if row.get("error"):
            parts.append("<div class=hot>%s</div></div>" % e(row["error"]))
            continue
        parts.append(ways(row))
        if row.get("parts"):
            parts.append("<details><summary>%d Bestandteile, %d betroffene Lücken%s</summary><div class=wrap><table>"
                         "<tr><th>Container</th><th>Version</th><th>Stand</th></tr>%s</table></div></details>" % (
                             len(row["parts"]), len(row["hit"]), ", %d als nicht relevant bewertet" % len(row["ignored"])
                             if row.get("ignored") else "", "".join(map(part, row["parts"]))))
        else:
            parts.append(details(row))
            if row.get("notes"):
                parts.append("<div class=dim>%s</div>" % e("; ".join(row["notes"])))
        parts.append("<div class=dim>%d CVEs geprüft</div></div>" % row["total"])
    notes = "".join("<p class=dim>%s</p>" % e(p) for p in problems)
    return ("<!doctype html><html lang=de><meta charset=utf-8><meta name=viewport content='width=device-width'>"
            "<title>Upgrade-Rangliste</title><style>%s</style><h1>Upgrade-Rangliste</h1>%s"
            "<p class=dim>Stand der OpenCVE-Daten: %s. Ob eine Lücke im konkreten Einsatz ausnutzbar ist, "
            "berücksichtigt der Bericht nur, soweit sie als nicht relevant bewertet wurde.</p>%s<h2>Hinweise</h2>%s</html>" % (CSS, BAR, e(stand), "".join(parts), notes))
