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
        self.assertEqual(dr.level_summary_text(self.status, th), "no verification target")
        th = {"id": "S1", "scope": "out_of_scope", "scope_reason": "dependency internals", "links": []}
        self.assertEqual(dr.level_summary_text(self.status, th), "out of scope: dependency internals")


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
