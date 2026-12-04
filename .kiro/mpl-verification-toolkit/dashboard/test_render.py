"""Unit tests for the HTML renderer: offline guard, escaping, the JSON embedding,
the summary strip, level summaries and coverage wording, the targets tab (ladder,
cards), the Verus tab, the bugs section, the Mermaid pin check and the
generator-side diagram classes. Temp files only.
"""
import hashlib
import json
import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import dash_oracle  # noqa: E402
import dash_render as dr  # noqa: E402
import dash_sources as ds  # noqa: E402

FAKE_JS = "window.mermaid={initialize:function(){},run:function(){return Promise.resolve();}};"
LEVELS = {"in_crate": "1 Proved in the shipped code",
          "in_crate_other_branch": "2 Partly proved elsewhere",
          "model_proved": "3 Model proof, no failing check",
          "model_partly": "4 Model proof, with an intentional failing check",
          "not_started": "5 No proof yet"}
MEANINGS = {k: f"meaning of {k}" for k in LEVELS}


def make_vendor(d, js=FAKE_JS, sha=None):
    with open(os.path.join(d, "mermaid.min.js"), "w", encoding="utf-8") as f:
        f.write(js)
    sha = sha or hashlib.sha256(js.encode("utf-8")).hexdigest()
    with open(os.path.join(d, "VENDOR.md"), "w", encoding="utf-8") as f:
        f.write(f"| Version | 0.0.1 |\n| File sha256 | `{sha}` |\n")
    with open(os.path.join(d, "LICENSE"), "w", encoding="utf-8") as f:
        f.write("MIT -- test licence\n")


def part(level, label=""):
    return {"label": label, "level": level}


def target(tid, level, **kw):
    t = {"id": tid, "title": f"technical {tid}", "origin": "threat", "rank": 1, "score": "9.00",
         "property": f"property {tid}", "agent": "A", "effort": "S", "threats": ["TM-MPL-001"],
         "spec_refs": [], "parts": [dict(part(level), text=f"{tid} part", evidence=[], trusted=[])],
         "findings": [], "mutation_line": None, "components": ["lib-a"], "yaml_status": None,
         "drift": None, "bugs": [], "proof": None, "oracle": None, "oracle_mismatch": [],
         "description": {"title": f"Plain title {tid}", "area": f"area {tid}", "risk": f"risk {tid}",
                         "checks": f"checks {tid}", "not_shown": f"not shown {tid}", "notes": []}}
    t.update(kw)
    return t


def proof(tid, verified=5, errors=0, failing=(), **kw):
    p = {"target": tid, "file": f"verus-proofs/{tid.lower()}_x.rs", "command": f"verus verus-proofs/{tid.lower()}_x.rs",
         "verified": verified, "errors": errors, "exit_code": 1 if errors else 0,
         "result_line": f"verification results:: {verified} verified, {errors} errors",
         "failing": list(failing), "expected_failures": list(failing), "unexpected": [], "missing_expected": [],
         "located_matches_errors": True, "sha256": "ab" * 32, "sha12": "ab" * 6, "stale": False,
         "docs_match": True, "docs_result_line": f"verification results:: {verified} verified, {errors} errors",
         "hypotheses": [{"name": "A_X", "kind": "assumed", "text": "x holds"}],
         "failure_explanation": "The check states a rule the code does not follow." if failing else None,
         "mutation_line": "Mutation checks (x): 10 variants; Verus rejects 9."}
    p.update(kw)
    return p


def base_status(**extra):
    status = {
        "schema_version": 3, "generated": "2026-12-02T10:00:00", "toolkit_version": "1", "profile": "LIB",
        "repo_sha": "abc", "snapshot_note": "snapshot.",
        "scope_statement": "Every proof checks a hand-written model of the code. None checks the shipped code.",
        "counts": [], "verus": {"version": "9.9", "platform": "p"},
        "models": {"available": True, "files": 2, "verified": 9, "errors": 1, "cmd": "verus <file>"},
        "levels": dict(LEVELS), "level_colors": dict(dash_oracle.LEVEL_COLORS), "level_meanings": dict(MEANINGS),
        "level_counts": {"in_crate": 0, "in_crate_other_branch": 0, "model_proved": 1, "model_partly": 1,
                         "not_started": 1},
        "summary": {"targets": {"total": 3, "threat": 2, "capability": 1, "retired": ["T08"]},
                    "threats": {"total": 2, "by_risk": {"High": 1, "Low": 1},
                                "coverage": {"covered": 1, "partly": 0, "none": 1, "outside_scope": 0}},
                    "bugs": {"total": 2, "open": 1, "fixed": 1},
                    "proofs": {"run": 2, "verified": 9, "intentional_failing_checks": 1,
                               "targets_with_failing_checks": ["T02"]}},
        "targets": [target("T01", "model_proved", proof={"file": "f.rs", "result_line": "verification results:: "
                                                         "5 verified, 0 errors", "failing": []}, bugs=["BUG-01"]),
                    target("T02", "model_partly", origin="capability"),
                    target("T03", "not_started")],
        "proofs": [proof("T01"), proof("T02", 4, 1, ["lemma_fails_EXPECTED"], docs_match=False)],
        "bugs": [{"id": "BUG-01", "title_doc": "overflow", "component": "keyring", "severity": "High",
                  "confidence": "High", "status_doc": "Still present", "open": True,
                  "threats": ["TM-MPL-001"], "targets": ["T01"], "plain": "A big setting panics.",
                  "relation": {"kind": "confirmed_by_model_proof", "text": "The proof shows it."}},
                 {"id": "BUG-02", "title_doc": "fixed", "component": "cmm", "severity": "Low",
                  "confidence": "High", "status_doc": "Fixed on main", "open": False, "threats": [],
                  "targets": [], "plain": None, "relation": None}],
        "retired_targets": {}, "packaging_decisions": [], "sources": [], "checks": [],
        "source_status": {"threat_register": {"status": "ok"}},
        "components": [{"id": "lib-a", "kind": "crate", "parent": None, "name": "lib-a", "path": "a/",
                        "verus_enabled": None, "spec": {"purpose": "x"}, "gates": [], "targets": [],
                        "threats": [], "assets": []}],
        "trust_boundaries": [], "diagrams": {}, "assets": [], "adversary_models": [],
        "threat_actors": [], "attack_trees": [], "threats": [], "residual_risks": [],
        "glossary": [{"term": "Model", "text": "A hand-written copy."}],
        "evidence_labels": {"proved": "Checked on a model."}, "page_rules": ["Numbers come from runs."],
    }
    status.update(extra)
    return status


def render(status):
    with tempfile.TemporaryDirectory() as d:
        make_vendor(d)
        return dr.render_html(status, vendor_dir=d)


def visible(page):
    """The page text before the embedded JSON: what a reader can see."""
    return page[:page.index('<script type="application/json"')]


class OfflineGuardTest(unittest.TestCase):
    def wrap(self, outside):
        return (f"<html><body>{outside}{dr.MERMAID_MARK} licence https://example.invalid -->"
                "<script>var u='https://example.invalid'; fetch('x'); import('y');</script>"
                "<script>ok()</script></body></html>")

    def test_clean_page_passes(self):
        self.assertEqual(dr.offline_violations(self.wrap("<p>fine</p>")), [])

    def test_each_pattern_fails(self):
        cases = {"http://": "<a href='http://x'>", "https://": "see https://x",
                 "<script src": '<script src="x.js"></script>', "<link": '<link rel="stylesheet">',
                 "@import": "<style>@import 'x';</style>", "fetch(": "<script>fetch('x')</script>",
                 "XMLHttpRequest": "<script>new XMLHttpRequest()</script>",
                 "import(": "<script>import('x')</script>"}
        for name, snippet in cases.items():
            with self.subTest(name=name):
                self.assertIn(name, dr.offline_violations(self.wrap(snippet)))

    def test_render_raises_on_violation(self):
        with tempfile.TemporaryDirectory() as d:
            make_vendor(d)
            with self.assertRaises(dr.RenderError):
                dr.render_html(base_status(snapshot_note="see https://example.invalid"), vendor_dir=d)

    def test_a_full_page_has_no_network_reference_outside_mermaid(self):
        self.assertEqual(dr.offline_violations(render(base_status())), [])


class EscapingTest(unittest.TestCase):
    def test_script_in_threat_title_is_escaped(self):
        threat = {"id": "TM-MPL-001", "stride": "S", "title": "<script>alert(1)</script>", "links": [],
                  "components": ["lib-a"], "scope": "in_scope"}
        page = render(base_status(threats=[threat]))
        self.assertNotIn("<script>alert(1)", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)

    def test_card_and_bug_text_are_escaped(self):
        t = target("T01", "model_proved")
        t["description"]["area"] = "<b>x</b>"
        bug = dict(base_status()["bugs"][0], plain="<img src=x>")
        page = render(base_status(targets=[t], bugs=[bug]))
        self.assertNotIn("<b>x</b>", visible(page))
        self.assertNotIn("<img src=x>", visible(page))
        self.assertIn("&lt;img src=x&gt;", page)

    def test_json_embedding_escape(self):
        data = {"a": "</script><b>&amp;", "n": [1, "x>y"]}
        text = dr.embed_json(data)
        for ch in "<>&":
            self.assertNotIn(ch, text)
        self.assertEqual(json.loads(text), data)


class WordingTest(unittest.TestCase):
    """The page never says a threat is mitigated, secure or verified, and has no dash glyphs."""

    def setUp(self):
        threats = [{"id": "TM-MPL-001", "stride": "S", "title": "t", "risk": "High", "coverage": "covered",
                    "coverage_group": "covered", "components": ["lib-a"], "outside_components": [],
                    "links": [{"target": "T01", "relation": "covers", "parts": [part("model_proved")]}],
                    "failing_check_targets": []}]
        self.page = render(base_status(threats=threats))
        self.text = visible(self.page)

    def test_banned_words_and_glyphs(self):
        self.assertIsNone(re.search(r"mitigat", self.text, re.I))
        self.assertIsNone(re.search(r"\bsecure\b", self.text, re.I))
        self.assertNotIn("\u2014", self.page[:self.page.index("<!-- mermaid")])
        self.assertNotIn("\u2013", self.page[:self.page.index("<!-- mermaid")])
        for word in ("master", "slave", "whitelist", "blacklist"):
            self.assertNotIn(word, self.text.lower())

    def test_verified_appears_only_inside_a_quoted_result_line(self):
        outside_code = re.sub(r"<code>.*?</code>", "", self.text, flags=re.S)
        self.assertNotIn("verified", outside_code.lower())
        self.assertIn("<code>verification results:: 5 verified, 0 errors</code>", self.text)

    def test_page_says_a_covered_threat_is_not_shown_handled(self):
        self.assertIn("does not say a threat is handled", self.text)
        self.assertIn("none checks the shipped code", self.text.lower())


class SummaryStripTest(unittest.TestCase):
    def test_tiles_come_from_the_status_data(self):
        page = render(base_status())
        text = visible(page)
        self.assertIn("2 threat-driven, 1 capability-driven; retired: T08", text)
        self.assertIn("1 open, 1 fixed", text)
        self.assertIn("2 proof files run", text)
        self.assertIn("1 intentional failing checks in 1 proofs", text)
        self.assertIn("2026-12-02", text)
        self.assertIn("Verus 9.9", text)
        self.assertIn('class="scope">Every proof checks a hand-written model of the code.', text)

    def test_level_tile_lists_every_level_with_its_count(self):
        text = visible(render(base_status()))
        tile = text[text.index('<div class="tile wide">'):]
        tile = tile[:tile.index("targets by level")]
        counts = re.findall(r"<b>(\d+)</b>", tile)
        self.assertEqual(counts, ["0", "0", "1", "1", "1"])

    def test_no_run_shows_no_version(self):
        page = render(base_status(verus={}, proofs=[], models={"available": False, "reason": "skipped",
                                                              "cmd": "x"}))
        self.assertIn("Verus not run", visible(page))


class ChipTest(unittest.TestCase):
    def test_only_the_in_crate_level_gets_the_verus_class(self):
        status = base_status()
        for lv in LEVELS:
            c = dr.chip(status, lv)
            self.assertEqual('class="chip verus"' in c, lv == "in_crate", lv)
        self.assertEqual([k for k, v in dash_oracle.LEVEL_COLORS.items() if v == "#1b7f3b"], ["in_crate"])

    def test_chip_text_has_no_rank_number(self):
        c = dr.chip(base_status(), "model_partly", "a")
        self.assertIn("(a) Model proof, with an intentional failing check", c)
        self.assertIn("level 4: model_partly", c)


class CoverageWordingTest(unittest.TestCase):
    def setUp(self):
        self.status = base_status()
        self.ix = dr.Index(self.status)

    @staticmethod
    def threat(tid, coverage, group, levels=(), **kw):
        th = {"id": tid, "stride": "S", "title": "t", "scope": "in_scope", "components": ["lib-a"],
              "outside_components": [], "coverage": coverage, "coverage_group": group,
              "links": [{"target": "T01", "relation": "covers", "parts": [part(lv) for lv in levels]}]
              if levels else []}
        th.update(kw)
        return th

    def test_only_covers_counted(self):
        th = {"id": "S1", "links": [
            {"target": "T01", "relation": "covers", "parts": [part("model_proved")]},
            {"target": "T02", "relation": "related", "parts": [part("model_partly")]},
            {"target": "T03", "relation": "limits", "parts": [part("not_started")]},
            {"target": "T04", "relation": None, "parts": [part("not_started")]}]}
        self.assertEqual(dr.summary_levels(self.status, th), ["model_proved", "not_started"])  # None means covers
        self.assertEqual(dr.level_summary_text(self.status, th),
                         "Model proof, no failing check · No proof yet")
        self.assertEqual(dr.threat_coverage(self.status, th), "partly")

    def test_fallback_coverage_without_generator_data(self):
        f = lambda *lv: dr.threat_coverage(self.status, {"links": [  # noqa: E731
            {"relation": "covers", "parts": [part(x) for x in lv]}]})
        self.assertEqual(f("model_proved", "model_partly"), "covered")
        self.assertEqual(f("model_proved", "not_started"), "partly")
        self.assertEqual(f("not_started"), "none")
        self.assertEqual(f("in_crate_other_branch"), "none")
        self.assertEqual(dr.threat_coverage(self.status, {"links": []}), "none")

    def test_labels_for_covered_partly_and_no_proof(self):
        want = {"covered": "Covered by a model proof", "partly": "Partly covered",
                "no_proof": "Linked target has no proof yet"}
        for group, label in want.items():
            with self.subTest(group=group):
                th = self.threat("S1", "none" if group == "no_proof" else group, group, ["model_proved"])
                html_ = dr.level_summary_html(self.status, th)
                self.assertIn(f'class="{dr.COVERAGE_CLASS[group]}">{label}<', html_)
                card = dr.render_threat_card(self.status, self.ix, th, 0)
                self.assertIn(label, card)
                self.assertNotIn("No verification target", card)

    def test_failing_check_marker(self):
        th = self.threat("S1", "covered", "covered", ["model_partly"], failing_check_targets=["T02"])
        self.assertIn("failing check: T02", dr.level_summary_html(self.status, th))
        self.assertIn("failing check: T02", dr.render_threat_card(self.status, self.ix, th, 0))
        plain = self.threat("S2", "covered", "covered", ["model_proved"])
        self.assertNotIn("failing check: ", dr.level_summary_html(self.status, plain))

    def test_each_category_shows_label_and_reason(self):
        want = {"gap": ("No verification target", "nogap"), "by_design": ("By design", "accepted"),
                "trusted_dependency": ("Trusted to crypto and dependencies", "accepted"),
                "not_provable": ("No target (not provable by Verus)", "accepted"),
                "not_applicable": ("Not applicable", "accepted")}
        for cat, (label, cls) in want.items():
            with self.subTest(cat=cat):
                th = self.threat("I2", "none", cat, no_target_category=cat, no_target_reason="the <EC> is plain")
                self.assertEqual(dr.level_summary_text(self.status, th), f"{label}: the <EC> is plain")
                html_ = dr.level_summary_html(self.status, th)
                self.assertIn(f'<span class="{cls}">{label}</span>', html_)
                self.assertIn("the &lt;EC&gt; is plain", html_)
                self.assertIn(f'class="{cls}" title="the &lt;EC&gt; is plain">{label}<',
                              dr.coverage_tag(self.status, th))

    def test_missing_category_is_shown_as_gap(self):
        th = self.threat("X9", "none", None)
        th.pop("coverage_group")
        self.assertEqual(dr.coverage_group(self.status, th), "gap")
        self.assertEqual(dr.coverage_group(self.status, self.threat("X8", "none", "trusted",
                                                                     no_target_category="trusted")), "gap")

    def test_outside_threat_shows_outside_label(self):
        th = self.threat("S1", "outside_scope", "outside_scope", outside_components=["dep-x"],
                         level_summary={"levels": [], "text": "Outside the LIB", "reason": "Dep X"})
        self.assertEqual(dr.level_summary_text(self.status, th), "Outside the LIB: Dep X")
        card = dr.render_threat_card(self.status, self.ix, th, 0)
        self.assertEqual(card.count("Outside the LIB"), 3)

    def test_threat_card_rows(self):
        th = self.threat("TM-MPL-001", "covered", "covered", ["model_proved"], risk="High",
                         severity="High", likelihood="Medium", bugs=["BUG-01"], spec_note="the spec says x")
        card = dr.render_threat_card(self.status, self.ix, th, 0)
        self.assertIn('<span class="risk risk-High">High</span> severity High, likelihood Medium', card)
        self.assertIn('<a class="xl" href="#bug-BUG-01">BUG-01</a>', card)
        self.assertIn("Targets (covers)", card)
        self.assertIn("Spec text (not a level)", card)
        self.assertNotIn("mitigat", card.lower())

    def test_summary_counts_on_page(self):
        threats = [self.threat("T1", "covered", "covered", ["model_proved"]),
                   self.threat("T2", "partly", "partly", ["model_proved", "not_started"]),
                   self.threat("T3", "none", "no_proof", ["not_started"]),
                   self.threat("T4", "none", "gap", no_target_category="gap", no_target_reason="r"),
                   self.threat("T5", "none", "by_design"),
                   self.threat("T6", "none", "not_provable"),
                   self.threat("T7", "outside_scope", "outside_scope")]
        status = base_status(threats=threats)
        self.assertEqual(dr.coverage_counts(status),
                         {"covered": 1, "partly": 1, "no_proof": 1, "gap": 1, "by_design": 1,
                          "trusted_dependency": 0, "not_provable": 1, "not_applicable": 0,
                          "outside_scope": 1})
        html_ = dr.coverage_summary_html(status)
        heads = [re.sub(r"<[^>]+>", "", h) for h in re.findall(r"<th[^>]*>(.*?)</th>", html_)]
        self.assertEqual(heads, ["Status", "Group", "Count", "What it means"])
        rows = re.findall(r'<tr data-group="(\w+)"[^>]*>(.*?)</tr>', html_) + \
            re.findall(r'<tr class="total" data-group="(\w+)">(.*?)</tr>', html_)
        self.assertEqual([g for g, _ in rows], list(dr.GROUPS) + ["total"])
        cells = {g: [re.sub(r"<[^>]+>", "", td) for td in re.findall(r"<td[^>]*>(.*?)</td>", body)]
                 for g, body in rows}
        counts = dr.coverage_counts(status)
        for group in dr.GROUPS:
            self.assertEqual(cells[group][-2 if group != "gap" else -2], str(counts[group]), group)
        self.assertEqual(int(cells["total"][-2]), len(threats))
        self.assertEqual(cells["covered"][:2], ["Linked to a target", "Covered by a model proof"])
        self.assertIn('<td class="st" rowspan="3">Linked to a target</td>', html_)
        self.assertIn('<td class="st" rowspan="5">No target</td>', html_)
        self.assertIn('<tr data-group="gap" class="gaprow">', html_)
        self.assertIn("It does not say a threat is handled", html_)
        self.assertIn('<span class="outside">Outside the XYZ</span>',
                      dr.coverage_summary_html(dict(status, profile="XYZ")))

    def test_threat_tab_has_the_bugs_section_and_a_sentence_on_covers(self):
        page = render(base_status())
        text = visible(page)
        self.assertIn('<h3 id="h3-bugs">Bugs</h3>', text)
        self.assertIn('<a href="#h3-bugs">Bugs</a>', text)
        self.assertIn("A covers link says a target checks something about the code the threat concerns.", text)


class TargetsTabTest(unittest.TestCase):
    def setUp(self):
        self.page = render(base_status())
        self.text = visible(self.page)
        start = self.text.index('id="p-targets"')
        self.panel = self.text[start:self.text.index("</section>", start)]

    def test_columns_and_rows(self):
        heads = re.findall(r"<th>([^<]*)</th>", self.panel[self.panel.index('class="grid targets"'):])
        self.assertEqual(heads[:10], ["Rank", "Target", "Threats", "Property", "Level", "Proof run", "Bugs",
                                     "Components", "Score", "YAML status"])
        self.assertEqual(self.panel.count('class="trow"'), 3)
        self.assertIn("Plain title T01", self.panel)
        self.assertIn('<td class="score">9.00</td>', self.panel)
        self.assertIn('<a class="xl" href="#bug-BUG-01">BUG-01</a>', self.panel)
        self.assertIn("<code>verification results:: 5 verified, 0 errors</code>", self.panel)
        self.assertIn("no proof run", self.panel)

    def test_one_ladder_table_with_counts(self):
        self.assertEqual(self.text.count("The honesty ladder"), 1)
        table = self.panel[self.panel.index('class="grid ladder"'):]
        table = table[:table.index("</table>")]
        rows = re.findall(r"<tr><td>(\d+)</td>.*?<td class=\"mono\">(\w+)</td><td>([^<]*)</td>"
                          r"<td class=\"num[^\"]*\">(\d+)</td></tr>", table)
        self.assertEqual([k for _, k, _, _ in rows], list(LEVELS))
        self.assertEqual([int(n) for _, _, _, n in rows], [0, 0, 1, 1, 1])
        self.assertEqual(rows[0][2], "meaning of in_crate")
        self.assertIn('<td class="num zero">0</td>', table)

    def test_card_text_is_in_the_details_row(self):
        for field in ("area T01", "risk T01", "checks T01", "not shown T01"):
            self.assertIn(field, self.panel)
        self.assertIn("What the proof checks", self.panel)
        self.assertEqual(self.panel.count("What a proof would check"), 1)  # only T03 is not started
        self.assertIn("No proof exists yet, so nothing here is machine-checked. not shown T03", self.panel)

    def test_failure_explanation_notes_and_provisional_flag(self):
        t = target("T27", "model_partly")
        t["description"].update(title="Bound on calls (provisional)", failure_explanation="fails on purpose",
                                notes=["note A"])
        text = visible(render(base_status(targets=[t])))
        self.assertIn("Why a check fails on purpose", text)
        self.assertIn("fails on purpose", text)
        self.assertIn("<li>note A</li>", text)
        self.assertIn('<span class="prov">provisional</span>', text)
        self.assertNotIn('class="prov"', self.text)

    def test_missing_description_is_marked(self):
        t = target("T01", "model_proved", description=None)
        self.assertIn("no description", visible(render(base_status(targets=[t]))))

    def test_scores_are_shown_as_recorded(self):
        t = target("T01", "model_proved", score=None, rank=None)
        self.assertIn('<td class="score">-</td>', visible(render(base_status(targets=[t]))))

    def test_details_show_the_level_check(self):
        t = target("T01", "model_proved", oracle_mismatch=["T01: level x, but the run says y"],
                   mutation_line="Mutation checks (z): 3 variants")
        text = visible(render(base_status(targets=[t])))
        self.assertIn("T01: level x, but the run says y", text)
        self.assertIn("Mutation checks (z): 3 variants", text)
        self.assertIn("no difference found", self.text)


class VerusRunsTabTest(unittest.TestCase):
    def panel(self, **extra):
        text = visible(render(base_status(**extra)))
        start = text.index('<section class="panel" id="p-verus" data-tab="verus"><h2>Verus runs</h2>')
        return text[start:text.index("</section>", start)]

    def test_one_row_per_proof(self):
        panel = self.panel()
        self.assertEqual(panel.count('<tr id="pr-'), 2)
        self.assertIn("<code>verification results:: 5 verified, 0 errors</code>", panel)
        self.assertIn("<code>verification results:: 4 verified, 1 errors</code>", panel)
        self.assertIn("verus verus-proofs/t02_x.rs", panel)
        self.assertIn("exit code 1", panel)
        self.assertIn("<code>lemma_fails_EXPECTED</code>", panel)
        self.assertIn("The check states a rule the code does not follow.", panel)
        self.assertIn("A_X</b> <span class=\"muted\">(assumed)</span> x holds", panel)
        self.assertIn("Mutation checks (x): 10 variants; Verus rejects 9.", panel)
        self.assertIn("abababababab", panel)

    def test_docs_difference_and_stale_are_marked(self):
        panel = self.panel(proofs=[proof("T01", stale=True),
                                   proof("T02", 4, 1, ["f"], docs_match=False,
                                         docs_result_line="verification results:: 3 verified, 1 errors"),
                                   proof("T03", docs_match=None)])
        self.assertIn('<span class="stale">STALE</span>', panel)
        self.assertEqual(panel.count('<span class="drift">differs</span>'), 1)
        self.assertIn("verification results:: 3 verified, 1 errors", panel)
        self.assertIn('<span class="drift">no docs row</span>', panel)
        self.assertNotIn('<span class="stale">', self.panel())

    def test_unavailable_models_say_why(self):
        panel = self.panel(proofs=[], models={"available": False, "reason": "skipped (--no-verify)", "cmd": "x"})
        self.assertIn("Verus was not run: skipped (--no-verify)", panel)
        self.assertNotIn("<table", panel)

    def test_intro_says_every_proof_checks_a_model(self):
        panel = self.panel()
        self.assertIn("Every proof checks a hand-written model. None checks the code that ships.", panel)
        self.assertIn("fail on purpose", panel)

    def test_the_result_line_is_always_quoted(self):
        text = visible(render(base_status()))
        for line in re.findall(r"verification results:: \d+ verified, \d+ errors", text):
            self.assertIn(f"<code>{line}</code>", text)
        self.assertIn("'verus'", render(base_status())[render(base_status()).index("var TABS="):][:80])

    def test_tab_labels_have_no_numbers(self):
        page = render(base_status())
        labels = re.findall(r'<button type="button" data-tab="\w+">([^<]*)</button>', page)
        self.assertEqual(labels, ["Verification Targets", "Components", "Threat model", "Verus runs"])
        self.assertEqual(re.findall(r'data-tab="\w+"><h2>([^<]*)</h2>', page), labels)


class BugsSectionTest(unittest.TestCase):
    def test_rows_status_and_relation(self):
        text = visible(render(base_status()))
        start = text.index('<table class="grid bugs">')
        table = text[start:text.index("</table>", start)]
        self.assertEqual(table.count('<tr id="bug-'), 2)
        self.assertIn('<span class="bug-open">open</span>', table)
        self.assertIn('<span class="bug-fixed">fixed</span>', table)
        self.assertIn("A big setting panics.", table)
        self.assertIn("The proof shows it.", table)
        self.assertIn("confirmed_by_model_proof", table)
        self.assertIn('<a class="xl" href="#th-TM-MPL-001">TM-MPL-001</a>', table)
        self.assertIn('<a class="xl" href="#tt-T01">T01</a>', table)

    def test_no_bug_index_is_marked(self):
        self.assertIn("source missing: no bug index was read", visible(render(base_status(bugs=[]))))


class FooterTest(unittest.TestCase):
    def test_glossary_rules_and_evidence_labels(self):
        text = visible(render(base_status()))
        foot = text[text.index("<footer>"):]
        self.assertIn("<dt>Model</dt><dd>A hand-written copy.</dd>", foot)
        self.assertIn("<li>Numbers come from runs.</li>", foot)
        self.assertIn("<b>proved</b>: Checked on a model.", foot)

    def test_empty_footer_lists_are_left_out(self):
        text = visible(render(base_status(glossary=[], page_rules=[], evidence_labels={})))
        foot = text[text.index("<footer>"):]
        self.assertNotIn("Glossary", foot)
        self.assertNotIn("Page rules", foot)


class NoAttackTreesTest(unittest.TestCase):
    def test_attack_trees_not_rendered(self):
        tree = {"id": "AT1", "name": "Recover plaintext", "stride_goal": "I", "threats": ["S1"],
                "components": ["lib-a"], "links": [{"target": "T01", "relation": "covers",
                                                    "parts": [part("model_proved")], "in_register": True,
                                                    "in_recommendations": True}], "source": "doc"}
        body = visible(render(base_status(attack_trees=[tree])))
        self.assertNotIn("Attack trees", body)
        self.assertNotIn("h3-trees", body)
        self.assertNotIn("Recover plaintext", body)
        self.assertIn('<span class="xl" title="attack tree">AT1</span>', body)

    def test_no_adversary_models_means_no_heading(self):
        self.assertNotIn("Adversary models</h3>", visible(render(base_status())))
        am = {"id": "AM1", "name": "x", "components": []}
        self.assertIn("Adversary models</h3>", visible(render(base_status(adversary_models=[am]))))


class DiagramRenderTest(unittest.TestCase):
    def test_derived_line_is_shown_under_the_title(self):
        d = {"source": "diagrams/architecture.mmd", "mermaid": "flowchart LR\n  a --> b\n", "gates": [],
             "nodes": [], "check": {"status": "ok", "missing": [], "unknown": []},
             "derived_from": "docs/mpl-threat-model.md section 2 (text); not generated from code"}
        html_ = dr.render_diagram(base_status(), "architecture", d)
        self.assertIn('<div class="muted">derived: docs/mpl-threat-model.md section 2 (text); '
                      'not generated from code</div>', html_)
        d2 = dict(d, derived_from=None)
        self.assertNotIn("derived:", dr.render_diagram(base_status(), "architecture", d2))


class MermaidPinTest(unittest.TestCase):
    def test_sha_mismatch_fails(self):
        with tempfile.TemporaryDirectory() as d:
            make_vendor(d, sha="0" * 64)
            with self.assertRaises(dr.RenderError):
                dr.load_mermaid(d)

    def test_closing_script_tag_fails(self):
        with tempfile.TemporaryDirectory() as d:
            make_vendor(d, js="var a='</SCRIPT>';")
            with self.assertRaises(dr.RenderError):
                dr.load_mermaid(d)

    def test_licence_comment_before_script(self):
        page = render(base_status())
        i = page.index(dr.MERMAID_MARK)
        self.assertIn("MIT - - test licence", page[i:page.index("-->", i)])
        self.assertTrue(page[page.index("-->", i) + 3:].startswith("<script>" + FAKE_JS))

    def test_the_vendored_copy_matches_its_pin(self):
        js, licence, version, sha = dr.load_mermaid()
        self.assertEqual(len(sha), 64)
        self.assertTrue(js and licence and version)


class DiagramClassesTest(unittest.TestCase):
    def test_module_rekey_and_no_gate_classes(self):
        nodes = {"lib-a": {"parent": None, "kind": "crate"}, "lib-a::m": {"parent": "lib-a", "kind": "module"}}
        diagrams = {
            "dataflow_x": {"mermaid": "flowchart TD\n  s1 --> s2\n", "gates": []},
            "lib_modules": {"mermaid": "flowchart LR\n  subgraph lib_a[\"lib-a\"]\n    lib_a__m\n  end\n",
                            "gates": []},
        }
        out = ds.rekey_module_diagrams(diagrams, nodes)
        self.assertEqual(sorted(out), ["dataflow_x", "modules_lib-a"])
        ds.add_level_classes(out, {}, dash_oracle.LEVEL_COLORS)
        self.assertNotIn("classDef", out["dataflow_x"]["mermaid"])
        self.assertIn("%% no level classes", out["modules_lib-a"]["mermaid"])

    def test_gate_class_still_uses_the_status_level_and_the_given_colors(self):
        diagrams = {"d": {"mermaid": "flowchart TD\n  s1 --> g_Tok\n",
                          "gates": [{"token": "Tok", "target": "T01", "part": "", "node": "g_Tok"}]}}
        targets = {"T01": {"parts": [{"label": "", "level": "model_proved"}]}}
        ds.add_level_classes(diagrams, targets, dash_oracle.LEVEL_COLORS)
        self.assertIn("class g_Tok lvl_model_proved", diagrams["d"]["mermaid"])
        self.assertIn("classDef lvl_model_proved fill:#2f6fb0", diagrams["d"]["mermaid"])


class MplReviewFixesTest(unittest.TestCase):
    def test_spec_refs_split_only_outside_parentheses(self):
        got = dash_oracle.split_spec_refs("a.md#x (:1-2; no bound, stated as baseline); b.md#y")
        self.assertEqual(got, ["a.md#x (:1-2; no bound, stated as baseline)", "b.md#y"])
        self.assertEqual(dash_oracle.split_spec_refs("a; b"), ["a", "b"])
    def test_gap_found_needs_every_covers_proof_to_have_a_failing_check(self):
        def link(*levels):
            return {"relation": "covers", "parts": [{"level": lv} for lv in levels]}
        self.assertTrue(dr.gap_found({"links": [link("model_partly")]}))
        self.assertFalse(dr.gap_found({"links": [link("model_partly"), link("model_proved")]}))
        self.assertFalse(dr.gap_found({"links": []}))
    def test_gap_found_badge_marks_provisional(self):
        self.assertIn("(provisional)", dr.gap_found_badge({"title": "x (new, provisional)"}))
        self.assertNotIn("provisional", dr.gap_found_badge({"title": "x"}))
if __name__ == "__main__":
    unittest.main()
