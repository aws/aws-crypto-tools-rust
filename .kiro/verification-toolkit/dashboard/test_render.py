"""Unit tests for the HTML renderer: offline guard, escaping, the JSON
embedding, level summaries, the level 2 label, the Mermaid pin check and the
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


def make_vendor(d, js=FAKE_JS, sha=None):
    with open(os.path.join(d, "mermaid.min.js"), "w", encoding="utf-8") as f:
        f.write(js)
    sha = sha or hashlib.sha256(js.encode("utf-8")).hexdigest()
    with open(os.path.join(d, "VENDOR.md"), "w", encoding="utf-8") as f:
        f.write(f"| Version | 0.0.1 |\n| File sha256 | `{sha}` |\n")
    with open(os.path.join(d, "LICENSE"), "w", encoding="utf-8") as f:
        f.write("MIT -- test licence\n")


def parts3():
    return [{"label": "a", "level": "verus_in_crate"},
            {"label": "b", "level": "verus_gate_compiler_order"},
            {"label": "c", "level": "trusted"}]


def base_status(**extra):
    status = {
        "schema_version": 2, "generated": "now", "toolkit_version": "1", "profile": "LIB",
        "repo_sha": "abc", "snapshot_note": "snapshot.",
        "counts": [{"crate": "lib-a", "feature_args": "", "available": False, "reason": "skipped",
                    "cmd": "make"}],
        "models": {"available": False, "reason": "skipped", "cmd": "make models"},
        "levels": {k: v[0] for k, v in dash_oracle.LEVELS.items()},
        "level_colors": {k: v[1] for k, v in dash_oracle.LEVELS.items()},
        "targets": [{"id": "XT-001", "title": "t", "origin": "threat", "score": None, "property": "p",
                     "agent": None, "threats": ["S1"], "spec_refs": [], "parts": [
                         dict(p, text=f"({p['label']}) part", evidence=[], trusted=[]) for p in parts3()],
                     "findings": [], "mutations": {}, "components": ["lib-a"], "yaml_status": None,
                     "drift": None}],
        "tcb": [], "packaging_decisions": [], "sources": [], "checks": [],
        "source_status": {"threat_register": {"status": "ok"}},
        "components": [{"id": "lib-a", "kind": "crate", "parent": None, "name": "lib-a", "path": "a/",
                        "verus_enabled": True, "spec": {"purpose": "x"}, "gates": [], "targets": [],
                        "threats": [], "assets": []}],
        "trust_boundaries": [], "diagrams": {}, "assets": [], "adversary_models": [],
        "threat_actors": [], "attack_trees": [], "threats": [], "residual_risks": [],
    }
    status.update(extra)
    return status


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
            status = base_status(snapshot_note="see https://example.invalid")
            with self.assertRaises(dr.RenderError):
                dr.render_html(status, vendor_dir=d)


class EscapingTest(unittest.TestCase):
    def test_script_in_threat_title_is_escaped(self):
        threat = {"id": "S1", "stride": "S", "title": "<script>alert(1)</script>", "links": [],
                  "components": ["lib-a"], "scope": "in_scope"}
        with tempfile.TemporaryDirectory() as d:
            make_vendor(d)
            page = dr.render_html(base_status(threats=[threat]), vendor_dir=d)
        self.assertNotIn("<script>alert(1)", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertEqual(dr.offline_violations(page), [])

    def test_json_embedding_escape(self):
        data = {"a": "</script><b>&amp;", "n": [1, "x>y"]}
        text = dr.embed_json(data)
        for ch in "<>&":
            self.assertNotIn(ch, text)
        self.assertEqual(json.loads(text), data)


class LevelSummaryTest(unittest.TestCase):
    def setUp(self):
        self.status = base_status()

    def test_only_mitigates_counted_and_split_shows_three(self):
        th = {"id": "E3", "scope": "in_scope", "links": [
            {"target": "XT-001", "relation": "mitigates", "parts": parts3()},
            {"target": "XT-002", "relation": "related", "parts": [{"label": "", "level": "model_only"}]},
            {"target": "XT-003", "relation": "limits", "parts": [{"label": "", "level": "code_reading"}]},
            {"target": "XT-004", "relation": None, "parts": [{"label": "", "level": "tested"}]},
        ]}
        self.assertEqual(dr.summary_levels(self.status, th),
                         ["verus_in_crate", "verus_gate_compiler_order", "trusted"])
        text = dr.level_summary_text(self.status, th)
        self.assertEqual(text, "Verus-proven, shipped code · Verus gate + compiler order · Trusted (TCB row)")
        self.assertNotIn("Model only", text)
        self.assertNotIn("Code reading", text)
        self.assertEqual(dr.level_summary_html(self.status, th).count('class="chip'), 3)
        link = dr.link_line(self.status, dr.Index(self.status), th["links"][0])
        self.assertEqual(re.findall(r"\((\w)\) ", link), ["a", "b", "c"])

    def test_no_mitigates_and_out_of_scope(self):
        th = {"id": "T5", "scope": "in_scope",
              "links": [{"target": "XT-001", "relation": "related", "parts": parts3()}]}
        self.assertEqual(dr.level_summary_text(self.status, th), "No verification target")

    def outside(self):
        return {"id": "S1", "stride": "S", "title": "spoof", "scope": "out_of_scope",
                "scope_reason": "dependency internals", "links": [], "components": ["dep-x"],
                "coverage": "outside_scope", "outside_components": ["dep-x"],
                "level_summary": {"levels": [], "text": "Outside the LIB", "reason": "Dep X"}}

    def mixed(self):
        return {"id": "D4", "stride": "D", "title": "flood", "scope": "in_scope", "links": [],
                "components": ["lib-a", "dep-x"], "coverage": "none", "outside_components": [],
                "coverage_group": "gap", "no_target_category": "gap",
                "no_target_reason": "no limit across messages",
                "level_summary": {"levels": [], "text": "No verification target",
                                  "reason": "no limit across messages"}}

    def categorised(self, tid, cat, reason, links=()):
        return {"id": tid, "stride": tid[0], "title": "t", "scope": "in_scope", "links": list(links),
                "components": ["lib-a"], "coverage": "none", "outside_components": [],
                "coverage_group": cat, "no_target_category": cat, "no_target_reason": reason}

    def test_each_category_shows_label_and_reason(self):
        want = {"gap": ("No verification target", "nogap"), "by_design": ("By design", "accepted"),
                "trusted_dependency": ("Trusted to crypto and dependencies", "accepted"),
                "not_provable": ("Cannot be proven by Verus", "accepted"),
                "not_applicable": ("Not applicable", "accepted")}
        ix = dr.Index(self.status)
        for cat, (label, cls) in want.items():
            with self.subTest(cat=cat):
                th = self.categorised("I2", cat, "the <EC> is plaintext")
                self.assertEqual(dr.level_summary_text(self.status, th), f"{label}: the <EC> is plaintext")
                html_ = dr.level_summary_html(self.status, th)
                self.assertIn(f'<span class="{cls}">{label}</span>', html_)
                self.assertIn("the &lt;EC&gt; is plaintext", html_)
                card = dr.render_threat_card(self.status, ix, th, 0)
                self.assertEqual(card.count(f'<span class="{cls}">{label}</span>'), 3)  # heading, summary, targets
                self.assertEqual(card.count("the &lt;EC&gt; is plaintext"), 2)
                if cat != "gap":
                    self.assertNotIn("No verification target", card)
                tag = dr.coverage_tag(self.status, th)
                self.assertIn(f'class="{cls}" title="the &lt;EC&gt; is plaintext">{label}<', tag)

    def test_limits_link_stays_visible_next_to_category(self):
        th = self.categorised("S3", "not_provable", "trusted keyring",
                              [{"target": "XT-001", "relation": "limits", "parts": parts3()}])
        card = dr.render_threat_card(self.status, dr.Index(self.status), th, 0)
        self.assertIn("Limits (shown, not counted)", card)
        self.assertIn("Cannot be proven by Verus", card)
        self.assertEqual(dr.coverage_group(self.status, th), "not_provable")

    def test_trusted_dependency_is_accepted_not_ladder_level(self):
        th = self.categorised("I4", "trusted_dependency", "constant-time compare in aws-lc-rs")
        self.assertEqual(dr.coverage_group(self.status, th), "trusted_dependency")
        html_ = dr.level_summary_html(self.status, th)
        self.assertIn('<span class="accepted">Trusted to crypto and dependencies</span>', html_)
        self.assertNotIn("nogap", html_)
        self.assertNotIn("Trusted (TCB row)", html_)  # the ladder level's label
        self.assertEqual(dash_oracle.LEVELS["trusted"][0], "7 Trusted (TCB row)")
        # The ladder level key `trusted` is not a category: shown as a gap.
        self.assertEqual(dr.coverage_group(self.status, self.categorised("I4", "trusted", "r")), "gap")

    def test_missing_category_is_shown_as_gap(self):
        th = self.categorised("X9", None, None)
        th.pop("coverage_group")
        self.assertEqual(dr.coverage_group(self.status, th), "gap")
        self.assertEqual(dr.level_summary_text(self.status, th), "No verification target")

    def test_outside_threat_shows_outside_label(self):
        th = self.outside()
        self.assertEqual(dr.level_summary_text(self.status, th), "Outside the LIB: Dep X")
        html_ = dr.level_summary_html(self.status, th)
        self.assertIn('<span class="outside">Outside the LIB</span>', html_)
        self.assertNotIn("no verification target", html_)
        card = dr.render_threat_card(self.status, dr.Index(self.status), th, 0)
        self.assertNotIn("no verification target", card)
        self.assertEqual(card.count("Outside the LIB"), 3)  # heading, level summary, targets row

    def test_mixed_threat_keeps_no_verification_target(self):
        th = self.mixed()
        self.assertEqual(dr.level_summary_text(self.status, th),
                         "No verification target: no limit across messages")
        card = dr.render_threat_card(self.status, dr.Index(self.status), th, 0)
        self.assertNotIn("Outside the", card)

    def test_summary_counts_on_page(self):
        mit = {"id": "T1", "stride": "T", "title": "t", "links": [
            {"target": "XT-001", "relation": "mitigates", "parts": parts3()}], "components": ["lib-a"],
            "coverage": "mitigated", "outside_components": []}
        status = base_status(threats=[mit, self.mixed(), self.outside(),
                                      self.categorised("I2", "by_design", "r"),
                                      self.categorised("I3", "by_design", "r"),
                                      self.categorised("I6", "not_provable", "r"),
                                      self.categorised("I4", "trusted_dependency", "r"),
                                      self.categorised("E5", "not_applicable", "r")])
        self.assertEqual(dr.coverage_counts(status),
                         {"mitigated": 1, "gap": 1, "by_design": 2, "trusted_dependency": 1,
                          "not_provable": 1, "not_applicable": 1, "outside_scope": 1})
        html_ = dr.coverage_summary_html(status)
        heads = [re.sub(r"<[^>]+>", "", h) for h in re.findall(r"<th[^>]*>(.*?)</th>", html_)]
        self.assertEqual(heads, ["Status", "Group", "Count", "What it means"])
        rows = re.findall(r'<tr data-group="(\w+)"[^>]*>(.*?)</tr>', html_) + \
            re.findall(r'<tr class="total" data-group="(\w+)">(.*?)</tr>', html_)
        cells = {g: [re.sub(r"<[^>]+>", "", td) for td in re.findall(r"<td[^>]*>(.*?)</td>", body)]
                 for g, body in rows}
        want = [  # (group, status cell or None when spanned, group label, count, meaning)
            ("mitigated", "\u2705 Covered", "Mitigated", "1",
             "At least one &quot;mitigates&quot; link to a verification target"),
            ("gap", "\u26a0\ufe0f Open", "No verification target", "1",
             "A real gap: a proof or a code change could close it"),
            ("by_design", "Accepted, no &quot;mitigates&quot; link", "By design", "2",
             "The message format or the spec accepts it"),
            ("trusted_dependency", None, "Trusted to crypto and dependencies", "1",
             "The defense rests on the crypto library or a trusted dependency, not on proven code"),
            ("not_provable", None, "Cannot be proven by Verus", "1",
             "A property Verus doesn&#x27;t check, such as a code-review question"),
            ("not_applicable", None, "Not applicable", "1", "The threat can&#x27;t happen in this code"),
            ("outside_scope", "Out of scope", "Outside the LIB", "1",
             "No &quot;mitigates&quot; link, and every component it&#x27;s tagged with is an external node"),
            ("total", "", "Total", "8", ""),
        ]
        self.assertEqual([g for g, _ in rows], [w[0] for w in want])
        for group, st, label, count, meaning in want:
            with self.subTest(group=group):
                self.assertEqual(cells[group], ([st] if st is not None else []) + [label, count, meaning])
        self.assertIn('<td class="st" rowspan="4">Accepted, no &quot;mitigates&quot; link</td>', html_)
        # Counts come from the data; the Total equals the number of threats.
        counts = dr.coverage_counts(status)
        for group in dr.GROUPS:
            self.assertEqual(cells[group][-2], str(counts[group]))
        self.assertEqual(int(cells["total"][-2]), len(status["threats"]))
        # The real gap row is highlighted and keeps the red badge.
        self.assertIn('<tr data-group="gap" class="gaprow">', html_)
        self.assertIn('<span class="nogap">No verification target</span>', html_)
        # The outside row uses the profile's library short name.
        other = dict(status, profile="XYZ")
        self.assertIn('<span class="outside">Outside the XYZ</span>', dr.coverage_summary_html(other))
        with tempfile.TemporaryDirectory() as d:
            make_vendor(d)
            page = dr.render_html(status, vendor_dir=d)
        self.assertIn('id="threat-coverage"', page)


class VerusRunsTabTest(unittest.TestCase):
    def page(self):
        status = base_status(
            counts=[{"crate": "lib-a", "feature_args": "", "available": True, "verified": 99, "errors": 0,
                     "cmd": "make -C a verus", "line_index": 6}],
            models={"available": True, "verified": 78, "errors": 0, "files": 11, "cmd": "make models"})
        with tempfile.TemporaryDirectory() as d:
            make_vendor(d)
            return dr.render_html(status, vendor_dir=d)

    def test_counts_only_in_verus_tab(self):
        page = self.page()
        start = page.index('<section class="panel" id="p-verus" data-tab="verus"><h2>Verus runs</h2>')
        panel = page[start:page.index("</section>", start)]
        self.assertIn("99 verified, 0 errors", panel)
        self.assertIn("make -C a verus · log line 6", panel)
        self.assertIn("78 verified, 0 errors", panel)
        self.assertIn("models (11 files)", panel)
        self.assertIn("only with 0 errors", panel)
        self.assertIn("not a count of threats or targets", panel)
        self.assertEqual(page.count("99 verified, 0 errors"), 1)
        self.assertEqual(page.count("models (11 files)"), 1)
        self.assertIn("'verus'", page[page.index("var TABS="):][:80])

    def test_tab_labels_have_no_numbers(self):
        page = self.page()
        labels = re.findall(r'<button type="button" data-tab="\w+">([^<]*)</button>', page)
        self.assertEqual(labels, ["Verification Targets", "Components", "Threat model", "Verus runs"])
        self.assertEqual(re.findall(r'data-tab="\w+"><h2>([^<]*)</h2>', page), labels)


class LadderTableTest(unittest.TestCase):
    def page(self):
        with tempfile.TemporaryDirectory() as d:
            make_vendor(d)
            return dr.render_html(base_status(), vendor_dir=d)
    def test_one_ladder_table_with_counts_in_targets_tab(self):
        page = self.page()
        self.assertEqual(page.count("The honesty ladder"), 1)
        self.assertEqual(page.count('class="grid ladder"'), 1)
        self.assertNotIn("target parts at level", page)  # the old count tiles
        start = page.index('id="p-targets"')
        panel = page[start:page.index("</section>", start)]
        self.assertIn('<h3 id="ladder">The honesty ladder</h3>', panel)
        table = panel[panel.index('class="grid ladder"'):panel.index("</table>", panel.index('class="grid ladder"'))]
        self.assertIn("<th>Meaning</th><th>Target parts</th>", table)
        rows = re.findall(r"<tr><td>(\d+)</td>.*?<td class=\"mono\">(\w+)</td>.*?"
                          r"<td class=\"num[^\"]*\">(\d+)</td></tr>", table)
        # Every ladder level gets a row, in ladder order, with its part count
        # (fixture parts: one each at verus_in_crate, verus_gate_compiler_order, trusted).
        self.assertEqual([k for _, k, _ in rows], list(dash_oracle.LEVELS))
        counts = {k: int(n) for _, k, n in rows}
        self.assertEqual(counts["verus_in_crate"], 1)
        self.assertEqual(counts["verus_gate_compiler_order"], 1)
        self.assertEqual(counts["trusted"], 1)
        self.assertEqual(counts["tested"], 0)
        self.assertIn('<td class="num zero">0</td>', table)
        self.assertIn("Verus proves it in shipped code (0 errors).", table)
        footer = page[page.index("<footer>"):page.index("</footer>")]
        self.assertNotIn("ladder", footer)

    def test_level_names_listed_once_in_targets_tab(self):
        # The ladder table is the tab's only list of level names: no chip legend
        # repeats them between the ladder and the targets table.
        page = self.page()
        start = page.index('id="p-targets"')
        panel = page[start:page.index("</section>", start)]
        above_targets = panel[:panel.index('class="grid targets"')]
        lo = above_targets.index('class="grid ladder"')
        table = above_targets[lo:above_targets.index("</table>", lo)]
        self.assertNotIn('class="legend"', panel)
        for lv in dash_oracle.LEVELS:
            label = dr.esc(dr.level_label(base_status(), lv))
            self.assertEqual(above_targets.count(f">{label}</span>"), 1, label)
            self.assertIn(f">{label}</span>", table)


class NoAttackTreesTest(unittest.TestCase):
    def test_attack_trees_not_rendered(self):
        tree = {"id": "AT1", "name": "Recover plaintext", "stride_goal": "I", "threats": ["S1"],
                "components": ["lib-a"], "links": [{"target": "XT-001", "relation": "mitigates",
                                                    "parts": parts3(), "in_register": True,
                                                    "in_recommendations": True}], "source": "doc"}
        with tempfile.TemporaryDirectory() as d:
            make_vendor(d)
            page = dr.render_html(base_status(attack_trees=[tree]), vendor_dir=d)
        body = page[:page.index('<script type="application/json"')]
        self.assertNotIn("Attack trees", body)
        self.assertNotIn("h3-trees", body)
        self.assertNotIn("sec-trees", body)
        self.assertNotIn("Recover plaintext", body)
        self.assertNotIn('href="#at-', body)
        # The target still lists the tree id, as plain text.
        self.assertIn('<span class="xl" title="attack tree">AT1</span>', body)
class LevelTwoLabelTest(unittest.TestCase):
    def test_gate_label_never_verus_proven_alone(self):
        status = base_status()
        c = dr.chip(status, "verus_gate_compiler_order", "b")
        self.assertIn("Verus gate + compiler order", c)
        self.assertNotIn("Verus-proven", c)
        with tempfile.TemporaryDirectory() as d:
            make_vendor(d)
            page = dr.render_html(status, vendor_dir=d)
        texts = re.findall(r'title="level 2: verus_gate_compiler_order">(?:\(\w\) )?([^<]*)<', page)
        self.assertTrue(texts)
        self.assertEqual(set(texts), {"Verus gate + compiler order"})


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
        with tempfile.TemporaryDirectory() as d:
            make_vendor(d)
            page = dr.render_html(base_status(), vendor_dir=d)
        i = page.index(dr.MERMAID_MARK)
        self.assertIn("MIT - - test licence", page[i:page.index("-->", i)])
        self.assertTrue(page[page.index("-->", i) + 3:].startswith("<script>" + FAKE_JS))


class DiagramClassesTest(unittest.TestCase):
    def test_gate_class_from_status_and_module_rekey(self):
        nodes = {"lib-a": {"parent": None, "kind": "crate"}, "lib-a::m": {"parent": "lib-a", "kind": "module"}}
        diagrams = {
            "dataflow_x": {"mermaid": "flowchart TD\n  s1 --> g_Tok\n",
                           "gates": [{"token": "Tok", "target": "XT-001", "part": "b", "node": "g_Tok"}]},
            "lib_modules": {"mermaid": "flowchart LR\n  subgraph lib_a[\"lib-a\"]\n    lib_a__m\n  end\n",
                            "gates": []},
        }
        targets = {"XT-001": {"parts": parts3()}}
        out = ds.rekey_module_diagrams(diagrams, nodes)
        self.assertEqual(sorted(out), ["dataflow_x", "modules_lib-a"])
        ds.add_level_classes(out, targets)
        flow = out["dataflow_x"]["mermaid"]
        self.assertIn("class g_Tok lvl_verus_gate_compiler_order", flow)
        self.assertIn("classDef lvl_verus_gate_compiler_order fill:", flow)
        self.assertEqual(out["dataflow_x"]["gates"][0]["level"], "verus_gate_compiler_order")
        mods = out["modules_lib-a"]["mermaid"]
        self.assertNotIn("classDef", mods)
        self.assertIn("%% no level classes", mods)


if __name__ == "__main__":
    unittest.main()
