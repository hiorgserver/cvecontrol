import http.client
import json
import os
import subprocess
import tempfile
import unittest
from unittest import mock

from cveabgleich import cli, match, report, sources, versions as V
from cveabgleich.sources import SourceError, Store

P = V.parse


def kb(cve="CVE-2026-1", product="acme$PRODUCT$app", ranges=None, score=7.5, **metrics):
    r = {"cve": cve, "mitre": {"updated": "1"}, "opencve": {
        "vendors": {"data": ["acme", product]}, "title": {"data": "Titel " + cve}, "description": {"data": "Text"},
        "metrics": {"cvssV3_1": {"data": {"score": score, "vector": "AV:N/PR:L"}},
                    **{k: {"data": v} for k, v in metrics.items()}}}}
    if ranges:
        vendor, name = product.split("$PRODUCT$")
        r["enrichment"] = {"affected": [{"vendor": vendor, "product": name, "original": {"product": name},
                           "configurations": [{"status": "affected", "versions": {"value": x}}]} for x in ranges]}
    return r


def cna(*versions, product="app", text="", **extra):
    return {"cna": {"affected": [{"vendor": "Acme", "product": product, "versions": list(versions), **extra}],
                    "descriptions": [{"value": text}]}}


def aff(version, **kw):
    return {"version": version, "status": "affected", **kw}


def cand(kb_rec=None, mitre=None, nvd=None, products=("acme/app",), vague=()):
    r = kb_rec or kb()
    return match.Candidate(r["cve"], r, mitre, nvd, set(products), vague)


class Versions(unittest.TestCase):
    def test_order(self):
        names = ["1.0-alpha1", "1.0-beta2", "1.0-rc1", "1.0", "1.0.1", "1.2", "1.10", "9.7p1", "9.7p2"]
        self.assertEqual(sorted(names, key=P), names)
        self.assertEqual(P("v1.2.0"), P("1.2"))

    def test_unreadable_is_none(self):
        for t in ("latest", "sha256:ab", "", "0:8.7p1-38.el9", "20251224123456", "1.2.3foo"):
            self.assertIsNone(P(t), t)

    def test_image_variants(self):
        self.assertEqual(P("16.4-alpine3.20", True), P("16.4"))
        self.assertEqual(P("8.2.1-apache", True), P("8.2.1"))
        self.assertEqual(P("1.2.0-rc1-alpine", True), P("1.2.0-rc1"))

    def test_latest_is_before_release(self):
        names = ["2029.12.0", "2030.1.0-latest", "2030.1.0-latest.1", "2030.1.0", "2030.1.1"]
        self.assertEqual(sorted(names, key=P), names)
        self.assertEqual(V.show(P("2030.1.0-latest.1")), "2030.1-latest.1")
        self.assertIsNone(P("8.2-latest"))
        c = cand(mitre=cna(aff(">= 2030.1.0-latest, < 2030.1.0-latest.1"), aff("< 2029.8.0")))
        self.assertEqual([c.status(P(v)) for v in ("2030.1.0-latest", "2030.1.0-latest.1", "2029.12.0")],
                         [match.YES, match.NO, match.NO])

    def test_convert(self):
        table = {"7.6": "3.6", "7.6.1": "3.6.2"}
        self.assertEqual([V.convert(v, table) for v in ("7.6", "7.6.20", "7.6.1-1", "7.60.0", "8.0.0")],
                         ["3.6", "3.6", "3.6.2", None, None])
        self.assertEqual(V.convert("8.0.0", {"7.6": "3.6", "*": "1.0"}), "1.0")

    def test_expressions(self):
        inside = lambda t, v: any(V.contains(r, P(v)) for r in V.parse_expr(t)[0])
        self.assertTrue(inside(">= 1.7.9, < 3.3.2", "3.3.1"))
        self.assertFalse(inside(">= 1.7.9, < 3.3.2", "3.3.2"))
        self.assertTrue(inside(">= 1, < 2, >= 3, < 4", "3.5"))
        self.assertFalse(inside(">= 1, < 2, >= 3, < 4", "2.5"))
        self.assertTrue(inside("1.4 and earlier", "1.2"))
        self.assertTrue(inside("8.1.*", "8.1.99"))
        for t in ("n/a", "commit abc", "< 1.2 (hotfix)", "see advisory"):
            self.assertFalse(V.parse_expr(t)[1], t)

    def test_release_stamps(self):
        r, ok = V.parse_expr("< RELEASE.2025-04-03T14-56-28Z")
        self.assertTrue(ok)
        self.assertEqual([V.contains(r[0], P(v)) for v in ("RELEASE.2025-04-02T00-00-00Z", "2025-04-22t22-12-26z")],
                         [True, False])
        self.assertEqual(V.show(P("RELEASE.2025-04-22T22-12-00Z")), "RELEASE.2025-04-22T22-12-00Z")

    def test_default_affected_with_bounded_ranges(self):
        def verdict(version, *versions):
            item = {"vendor": "v", "product": "p", "defaultStatus": "affected", "versions": list(versions)}
            return match.from_mitre({"cna": {"affected": [item]}}, {"v/p"}).verdict(P(version))
        hit = {"status": "affected", "version": "26.8", "lessThan": "26.8.36.3-lts", "versionType": "custom"}
        self.assertEqual(verdict("26.8.36.2", hit), match.YES)
        self.assertEqual(verdict("26.8.36.3", hit), match.UNKNOWN)
        self.assertEqual(verdict("26.8.36.3", {"status": "unaffected", "version": "27.0"}), match.YES)

    def test_interval(self):
        r, ok = V.parse_interval("[1.0,2.0)|[3.0,3.5]")
        self.assertTrue(ok)
        self.assertEqual([V.contains(x, P("3.5")) for x in r], [False, True])


class Matching(unittest.TestCase):
    def test_backport_branches(self):
        c = cand(mitre=cna(aff("2.36.0", lessThan="2.36.2"), aff("0", lessThan="2.35.4")))
        got = [c.status(P(v)) for v in ("2.35.3", "2.35.4", "2.36.1", "2.36.2")]
        self.assertEqual(got, [match.YES, match.NO, match.YES, match.NO])

    def test_conflict_is_unclear(self):
        nvd = [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:acme:app:*:*:*:*:*:*:*:*",
                                         "versionEndExcluding": "2.36.2"}]}]}]
        c = cand(mitre=cna(aff("2.36.0", lessThan="2.36.2")), nvd=nvd)
        self.assertEqual(c.status(P("2.35.4")), match.UNKNOWN)
        self.assertIn("MITRE: nicht betroffen", c.reason(P("2.35.4")))

    def test_opencve_only_fills_gaps(self):
        wide = kb(ranges=["[0,2.36.2)"])
        self.assertEqual(cand(wide, cna(aff("2.36.0", lessThan="2.36.2"))).status(P("2.35.4")), match.NO)
        self.assertEqual(cand(wide, cna(aff("n/a"))).status(P("2.35.4")), match.YES)

    def test_unreadable_never_clears(self):
        self.assertEqual(cand(mitre=cna(aff("n/a"))).status(P("1.0.0")), match.UNKNOWN)
        self.assertEqual(cand(mitre=cna(aff("< 1.0"), aff("some build"))).status(P("5.0.0")), match.UNKNOWN)
        self.assertEqual(cand(mitre=None).status(P("1.0.0")), match.UNKNOWN)

    def test_single_version_with_vague_text(self):
        self.assertEqual(cand(mitre=cna(aff("1.5"), text="1.5 and earlier")).status(P("1.2.0")), match.UNKNOWN)
        self.assertEqual(cand(mitre=cna(aff("1.5"), text="Fehler in 1.5.")).status(P("1.2.0")), match.NO)

    def test_default_affected_and_changes(self):
        c = cand(mitre=cna({"version": "2.0", "status": "unaffected", "lessThan": "*"}, defaultStatus="affected"))
        self.assertEqual([c.status(P(v)) for v in ("1.9.0", "2.1.0")], [match.YES, match.NO])
        c = cand(mitre=cna(aff("1.0", lessThan="*", changes=[{"at": "1.4", "status": "unaffected"}])))
        self.assertEqual([c.status(P(v)) for v in ("1.3.0", "1.4.0")], [match.YES, match.NO])

    def test_rpm_and_other_products_ignored(self):
        c = cand(mitre=cna(aff("0", lessThan="0:9-1.el9", versionType="rpm")))
        self.assertEqual(c.status(P("1.0.0")), match.UNKNOWN)
        c = cand(mitre=cna(aff("16", lessThan="16.8", versionType="rpm"), defaultStatus="unaffected"))
        self.assertEqual([c.status(P(v)) for v in ("16.4", "16.8")], [match.YES, match.NO])
        self.assertEqual(cand(mitre=cna(aff("< 9"), product="other")).status(P("1.0.0")), match.UNKNOWN)

    def test_imprecise_version(self):
        c = cand(mitre=cna(aff("8.2.0", lessThan="8.2.20")))
        self.assertEqual(c.status(P("8.2"), exact=False), match.UNKNOWN)
        self.assertEqual(c.status(P("8.3"), exact=False), match.NO)
        c = cand(mitre=cna(aff("8.2.5", lessThan="8.2.9")))  # Luecke liegt nur in der Mitte
        self.assertEqual(c.status(P("8.2"), exact=False), match.UNKNOWN)

    def test_nvd_windows_only(self):
        conf = [{"operator": "AND", "nodes": [
            {"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:acme:app:*:*:*:*:*:*:*:*", "versionEndExcluding": "2.0"}]},
            {"cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}]}]}]
        c = cand(nvd=conf)
        self.assertEqual(c.status(P("1.0.0")), match.UNKNOWN)
        self.assertIn("Windows", c.reason(P("1.0.0")))

    def test_vague_vendor_product(self):
        c = cand(mitre=cna(aff("< 2.0")), vague=("acme/app",))
        self.assertEqual(c.status(P("1.0.0")), match.UNKNOWN)

    def test_recommendation(self):
        a = cand(kb("CVE-2026-1"), cna(aff("0", lessThan="1.5"), aff("2.0", lessThan="2.3")))
        b = cand(kb("CVE-2026-2"), cna(aff("0", lessThan="2.1")))
        incl = cand(kb("CVE-2026-3"), cna(aff("0", lessThanOrEqual="1.4")))
        hit, t = match.recommend([a, b, incl], P("1.0.0"), True, latest=P("2.2"))
        self.assertEqual(len(hit), 3)
        self.assertEqual((V.show(t["zweig"]["version"]), len(t["zweig"]["fixed"])), ("1.5", 2))
        self.assertEqual(V.show(t["gesamt"]["version"]), "2.3")
        self.assertEqual(t["verfuegbar"]["left"], {"CVE-2026-1"})
        self.assertEqual({V.show(x) for x in incl.fixes(P("1.0.0"))}, {"nach 1.4"})


class EndToEnd(unittest.TestCase):
    def git(self, *a):
        subprocess.run(["git", "-C", self.src, "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a],
                       check=True, stdout=subprocess.DEVNULL)

    def write(self, rec):
        os.makedirs(self.src + "/2026", exist_ok=True)
        with open("%s/2026/%s.json" % (self.src, rec["cve"]), "w") as f:
            json.dump(rec, f)

    def test_interrupted_downloads_are_repeated(self):
        broken = mock.Mock(side_effect=http.client.IncompleteRead(b""))
        with mock.patch("time.sleep"), mock.patch("urllib.request.urlopen"):
            with self.assertRaises(SourceError):
                sources.fetch_json("https://example.com/", read=broken)
            self.assertEqual(broken.call_count, 3)
        with tempfile.TemporaryDirectory() as tmp, mock.patch("time.sleep"):
            store = Store(tmp)
            runs = [mock.Mock(returncode=128)] * 3
            with mock.patch("subprocess.run", side_effect=runs) as run, self.assertRaises(SourceError):
                store.update_kb(lambda *_: None, "https://example.com/kb.git")
            self.assertEqual(run.call_count, 3)
            store.db.close()

    def test_update_and_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.src = tmp + "/src"
            os.makedirs(self.src)
            self.git("init", "-q")
            self.write(kb("CVE-2026-1", ranges=["[0,1.5)"]))
            self.write(kb("CVE-2026-2", ranges=["[0,1.2)"], kev={"dateAdded": "x"}))
            self.git("add", ".")
            self.git("commit", "-qm", "1")
            store = Store(tmp + "/daten")
            # Rest eines abgebrochenen Downloads, schreibgeschuetzt wie Git-Objekte
            os.makedirs(store.repo + ".neu/objects")
            open(store.repo + ".neu/objects/x", "w").close()
            os.chmod(store.repo + ".neu/objects/x", 0o444)
            quiet = lambda *_: None
            store.update_kb(quiet, "file://" + self.src)
            self.assertEqual(store.cves_for(["acme/app"]), {"CVE-2026-1", "CVE-2026-2"})
            inv = [{"image": "ghcr.io/acme/app:1.4.0", "server": "a"}, {"image": "ghcr.io/acme/app:1.0.0", "server": "b"},
                   {"image": "acme/app:latest", "server": "c"}, {"image": "foo/bar:1.0", "server": "d"}]
            rows = cli.evaluate(store, inv, {"acme/app": {"produkte": ["acme/app"]}}, offline=True, log=quiet)
            self.assertEqual([(r["server"], report.LEVELS[report.grade(r)]) for r in rows],
                             [("b", "Sofort"), ("a", "Regulär"), ("c", "Prüfen"), ("d", "Prüfen")])
            self.assertIn("CVE-2026-2", report.as_text(rows, store.problems, "x"))
            json.dumps(report.as_dict(rows, [], "x"))
            # Folgeaktualisierung: geaendert, neu und geloescht
            self.write(kb("CVE-2026-3", product="acme$PRODUCT$app", ranges=["[0,3)"]))
            self.write(kb("CVE-2026-1", product="acme$PRODUCT$other"))
            os.remove(self.src + "/2026/CVE-2026-2.json")
            self.git("add", "-A")
            self.git("commit", "-qm", "2")
            store.update_kb(quiet, "file://" + self.src)
            self.assertEqual(store.cves_for(["acme/app"]), {"CVE-2026-3"})
            store.db.close()

    def test_open_range_beside_fixed_branches(self):
        open_range, newer, older = aff("0.7.44", lessThan="*"), aff("1.31.0", lessThan="1.31.11"), aff("1.30.0", lessThan="1.30.9")
        st = match.from_mitre(cna(newer, older, open_range, defaultStatus="unknown"), {"acme/app"})
        got = {v: st.verdict(P(v)) for v in ("1.31.10", "1.31.11", "1.31.12", "1.30.8", "1.30.9", "1.29.4", "1.0", "1.32.0", "0.7")}
        self.assertEqual(got, {"1.31.10": match.YES, "1.31.11": match.NO, "1.31.12": match.NO, "1.30.8": match.YES, "1.30.9": match.NO,
                               "1.29.4": match.YES, "1.0": match.YES, "1.32.0": match.UNKNOWN, "0.7": match.UNKNOWN})
        # spaeter im selben Zweig erneut betroffen: dann keine Entwarnung fuer den ganzen Zweig
        again = match.from_mitre(cna(newer, aff("1.31.15", lessThan="1.31.17"), open_range), {"acme/app"})
        self.assertEqual([again.verdict(P(v)) for v in ("1.31.16", "1.31.17")], [match.YES, match.NO])
        # ohne reparierten Zweig bleibt alles ab der Untergrenze betroffen
        self.assertEqual(match.from_mitre(cna(open_range), {"acme/app"}).verdict(P("9.0")), match.YES)

    def test_rated_as_irrelevant(self):
        cves = [cand(kb("CVE-2026-1"), cna(aff("1.0", lessThan="1.5"))), cand(kb("CVE-2026-2"), cna(aff("1.0", lessThan="1.3")))]
        rating = {"stack": "s", "image": "x/app", "version": "1.2.0", "stack_version": None, "cve": "CVE-2026-1", "begruendung": "<Grund>"}

        def run(**change):
            store = mock.Mock(problems=[])
            inv = [{"image": "x/app:1.2.0", "server": "a", "stack": "s"}]
            with mock.patch.object(cli, "candidates", return_value=cves), mock.patch.object(cli.tags, "advise"):
                row = cli.evaluate(store, inv, {"x/app": {"produkte": ["acme/app"]}}, True, lambda *_: None,
                                   ratings=[dict(rating, **change)])[0]
            return row, store.problems
        row, problems = run()
        self.assertEqual(([c.id for c in row["hit"]], [c.id for c, _ in row["ignored"]], row["total"]), (["CVE-2026-2"], ["CVE-2026-1"], 2))
        self.assertEqual((V.show(row["targets"]["zweig"]["version"]), problems), ("1.3", []))
        self.assertIn("&lt;Grund&gt;", report.as_html([row], [], "x"))
        self.assertEqual(report.as_dict([row], [], "x")["eintraege"][0]["nicht_relevant"][0]["begruendung"], "<Grund>")
        # anderer Stand oder anderer Stack: zaehlt wieder, beim anderen Stand mit Hinweis
        for change, noted in (({"version": "1.1.0"}, 1), ({"stack_version": "26.1"}, 1), ({"stack": "anderer"}, 0)):
            row, problems = run(**change)
            self.assertEqual((len(row["hit"]), row["ignored"], len(problems)), (2, [], noted))

    def test_image_counts_differently(self):
        cves = [cand(kb("CVE-2026-1"), cna(aff("3.0", lessThan="3.8"))), cand(kb("CVE-2026-2"), cna(aff("3.0", lessThan="3.6.9"))),
                cand(kb("CVE-2026-3"), cna(aff("0", lessThan="3.0"))), cand(kb("CVE-2026-4"), cna(aff("3.0", lessThan="9")))]
        rule = {"name": "App", "produkte": ["acme/app"], "zaehlt_als": {"7.6": "3.6.5"},
                "behoben": {"CVE-2026-1": "7.6.2", "CVE-2026-2": "7.6.9", "CVE-2026-4": "unlesbar"}}

        def run(version, **extra):
            inv = [{"image": "x/app:" + version, "server": "a"}]
            store = mock.Mock(problems=[])
            with mock.patch.object(cli, "candidates", return_value=cves), mock.patch.object(cli.tags, "advise"):
                return cli.evaluate(store, inv, {"x/app": dict(rule, **extra)}, offline=True, log=lambda *_: None)[0]
        row = run("7.6.4")
        self.assertEqual(([c.id for c in row["hit"]], row["total"]), (["CVE-2026-2", "CVE-2026-4"], 4))
        self.assertIn("des Produkts enthält", row["ways"][0])
        self.assertIn("Abgeglichen als Version 3.6.5", " ".join(row["notes"]))
        self.assertEqual(len(run("7.6.1")["hit"]), 3)
        self.assertIn("zaehlt_als", run("8.0.0")["error"])
        self.assertEqual(run("7.6.4", zaehlt_als={"7.6": "3.6"})["exact"], False)

    def test_caveat_makes_hits_unclear(self):
        c = match.Candidate("CVE-2026-1", kb(), cna(aff("< 2.0")), None, {"acme/app"}, (), "Abspaltung")
        self.assertEqual([c.status(P(v)) for v in ("1.0.0", "2.0.0")], [match.UNKNOWN, match.NO])
        self.assertEqual(c.reason(P("1.0.0")), "Abspaltung")

    def test_html_is_escaped(self):
        rec = kb(ranges=["[0,2)"])
        rec["opencve"]["title"]["data"] = "<script>x</script>"
        c = cand(rec)
        hit, t = match.recommend([c], P("1.0.0"), True)
        row = {"name": "a", "server": "s", "version": "1.0.0", "key": P("1.0.0"), "exact": True, "hit": hit,
               "unclear": [], "targets": t, "total": 1}
        self.assertNotIn("<script>", report.as_html([row], [], "x"))

    def test_image_names(self):
        self.assertEqual(cli.split_image("docker.n8n.io/n8nio/n8n:2.35.1@sha256:aa"), ("n8nio/n8n", "2.35.1"))
        self.assertEqual(cli.split_image("docker.io/library/redis:7.2"), ("redis", "7.2"))
        self.assertEqual(cli.split_image("localhost:5000/x"), ("x", ""))


if __name__ == "__main__":
    unittest.main()
