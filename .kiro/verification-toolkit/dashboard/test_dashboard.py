"""Unit tests for the dashboard generator. Temp files only; never runs make.

Run from the repo root:
  .kiro/verification-toolkit/dashboard/.venv/bin/python -m unittest discover \
      -s .kiro/verification-toolkit/dashboard -p 'test_*.py' -v
"""
import contextlib
import io
import os
import re
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import dash_checks  # noqa: E402
import dash_counts  # noqa: E402
import dash_oracle  # noqa: E402
import dash_sources as ds  # noqa: E402
import dash_yaml  # noqa: E402
import gen_dashboard  # noqa: E402

# Example from the ESDK profile: the crate names below mirror the shape of a
# real `make -C esdk verus` log (vstd, then the prim dependency, then esdk).
ESDK_LOG = textwrap.dedent("""\
    PATH="/home/u/verus:$PATH" cargo verus verify
       Compiling vstd v0.0.0
    verification results:: 900 verified, 0 errors
        Checking aws-mpl-primitives v0.1.0
    verification results:: 18 verified, 0 errors
        Checking aws-esdk v1.0.0
    verification results:: 99 verified, 0 errors
    # aws-lc-rs needs a crypto backend, so the minimal build keeps aws-lc-sys (as CI does).
    PATH="/home/u/verus:$PATH" cargo verus verify --no-default-features --features aws-lc-sys
        Checking aws-mpl-primitives v0.1.0
    verification results:: 18 verified, 0 errors
        Checking aws-esdk v1.0.0
    error: something
    verification results:: 98 verified, 0 errors
    """)
TWO_SETS = [{"args": ""}, {"args": "--no-default-features --features aws-lc-sys"}]


class CountsTest(unittest.TestCase):
    def test_picks_own_crate_lines(self):
        entries = dash_counts.parse_crate_log(ESDK_LOG, "aws-esdk", TWO_SETS, "make -C esdk verus")
        self.assertEqual([(e["feature_args"], e["verified"], e["line_index"]) for e in entries],
                         [("", 99, 7), ("--no-default-features --features aws-lc-sys", 98, 14)])
        self.assertTrue(all(e["cache_busted"] and e["errors"] == 0 for e in entries))

    def test_dependency_crate_keyed_separately(self):
        entries = dash_counts.parse_crate_log(ESDK_LOG, "aws-mpl-primitives", TWO_SETS, "x")
        self.assertEqual([e["line_index"] for e in entries], [5, 11])

    def test_missing_line_is_error(self):
        log = "\n".join(ESDK_LOG.splitlines()[:8])
        with self.assertRaises(dash_counts.CountError):
            dash_counts.parse_crate_log(log, "aws-esdk", TWO_SETS, "x")

    def test_nonzero_errors_is_error(self):
        log = ESDK_LOG.replace("99 verified, 0 errors", "97 verified, 2 errors")
        with self.assertRaises(dash_counts.CountError):
            dash_counts.parse_crate_log(log, "aws-esdk", TWO_SETS, "x")

    def test_models(self):
        log = ("== Verifying a.rs ==\nnoise\nverification results:: 7 verified, 0 errors\n"
               "== Verifying b.rs ==\nverification results:: 3 verified, 0 errors\n")
        m = dash_counts.parse_models_log(log, ["a.rs", "b.rs"], "make -C m verify")
        self.assertEqual((m["verified"], m["files"], m["per_file"]), (10, 2, {"a.rs": 7, "b.rs": 3}))
        with self.assertRaises(dash_counts.CountError):
            dash_counts.parse_models_log(log, ["a.rs", "b.rs", "c.rs"], "x")
        with self.assertRaises(dash_counts.CountError):
            dash_counts.parse_models_log(log.replace("3 verified, 0", "3 verified, 1"), ["a.rs", "b.rs"], "x")

    def test_cache_bust_trim(self):
        self.assertEqual(dash_counts.trim_cache_bust("touch p/src/lib.rs (or the changed p/src/*.rs file)"),
                         "touch p/src/lib.rs")
        self.assertEqual(dash_counts.trim_cache_bust("touch e/src/lib.rs"), "touch e/src/lib.rs")
        self.assertEqual(dash_counts.trim_cache_bust(""), "")

    def test_no_verify_never_has_numbers(self):
        prof = {"crates": [{"name": "c", "verify_cmd": "make c", "feature_sets": TWO_SETS},
                           {"name": "d", "verify_cmd": ""}], "models": {"verify_cmd": "make m"}}
        counts, models = dash_counts.run_counts(prof, "/nonexistent", no_verify=True)
        self.assertEqual(len(counts), 2)
        self.assertTrue(all(c["available"] is False and "verified" not in c for c in counts))
        self.assertEqual(models["available"], False)


class RecommendationsTest(unittest.TestCase):
    def test_split_two_documents_in_one_fence(self):
        md = textwrap.dedent("""\
            # Doc
            ```yaml
            recommendation:
              id: XT-2026-001
              priority_score: 3.5
              threat_references:
                - { id: S1, category: Spoofing }
                - { id: "(none)" }
              status: in_crate
            recommendation:
              id: XT-2026-002
              status: model_only
            ```
            """)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "r.md")
            with open(p, "w") as f:
                f.write(md)
            recs, errors = dash_yaml.load_recommendations(p, "XT-2026-NNN", "XT-0NN")
        self.assertEqual(errors, [])
        self.assertEqual(sorted(recs), ["XT-001", "XT-002"])
        self.assertEqual(recs["XT-001"]["yaml_id"], "XT-2026-001")
        self.assertEqual(dash_oracle.threat_ids(recs["XT-001"]), ["S1"])

    def test_id_mapper_keeps_unmatched(self):
        m = dash_yaml.id_mapper("XT-2026-NNN", "XT-0NN")
        self.assertEqual(m("XT-2026-019"), "XT-019")
        self.assertEqual(m("XT-2026-C03"), "XT-2026-C03")


class OracleTest(unittest.TestCase):
    MD = textwrap.dedent("""\
        ## 2. Other
        | XT-009 not here | in-crate | x |
        ## 3. Target coverage
        | Target | Status | Residual |
        |---|---|---|
        | XT-001 key check | **in-crate** for (a) | (c) constant time is trusted |
        | Infra: seam | x | y |
        | XT-002 order | model only | none |
        ## 4. Next
        """)

    def test_rows(self):
        rows = dash_oracle.parse_oracle(self.MD, "3")
        self.assertEqual(sorted(rows), ["XT-001", "XT-002"])
        self.assertEqual(rows["XT-002"]["status_text"], "model only")
        self.assertEqual(dash_oracle.oracle_location("docs/r.md section 3 (Target coverage)"),
                         ("docs/r.md", "3"))

    def test_keyword_cross_check(self):
        rows = dash_oracle.parse_oracle(self.MD, "3")
        text = rows["XT-001"]["status_text"] + " " + rows["XT-001"]["residual_text"]
        self.assertTrue(dash_oracle.level_supported("verus_gate_compiler_order", text))
        self.assertTrue(dash_oracle.level_supported("trusted", text))
        self.assertFalse(dash_oracle.level_supported("model_only", text))
        self.assertIsNone(dash_oracle.level_supported("not_started", text))
        prof = {"targets": [
            {"id": "XT-001", "parts": [{"part": "(a) d", "level": "verus_in_crate", "where": ""},
                                       {"part": "(c) t", "level": "model_only", "where": ""}]},
            {"id": "XT-003", "parts": [{"part": "p", "level": "trusted", "where": ""}]}]}
        targets, mism = dash_oracle.build_targets(prof, {}, rows, [], "src")
        self.assertEqual([p["label"] for p in targets[0]["parts"]], ["a", "c"])
        self.assertEqual(targets[1]["parts"][0]["label"], "")
        self.assertTrue(any("XT-001" in m and "model_only" in m for m in mism))
        self.assertTrue(any(m.startswith("XT-003: no row") for m in mism))
        self.assertTrue(any(m.startswith("XT-002: oracle row with no profile target") for m in mism))

    def test_labels_by_position(self):
        parts = [{"part": "x"}, {"part": "y"}, {"part": "z"}]
        self.assertEqual(dash_oracle.part_labels(parts), ["a", "b", "c"])

    def test_expand_ids(self):
        known = ["A1", "A2", "A13", "A14–A17", "A20", "T-cmp", "A-OPEN"]
        self.assertEqual(dash_oracle.expand_ids("specs (A1-A13)", known), ["A1", "A2", "A13"])
        self.assertEqual(dash_oracle.expand_ids("calls A14-A20", known), ["A14–A17", "A20"])
        self.assertEqual(dash_oracle.expand_ids("under A-OPEN and T-cmp", known), ["T-cmp", "A-OPEN"])


class PathTest(unittest.TestCase):
    # Example from the ESDK profile: crate ids and paths as in its profile.
    ROOTS = [("esdk/", "aws-esdk", False), ("prim/", "aws-mpl-primitives", False),
             ("mpl/", "aws-crypto-mpl", True), ("esdk/shims/aws-esdk-cpp/", "aws-esdk-cpp", False)]

    def test_mapping(self):
        f = ds.path_to_component
        self.assertEqual(f("esdk/src/lib.rs", self.ROOTS), "aws-esdk")
        self.assertEqual(f("prim/src/lib.rs", self.ROOTS), "aws-mpl-primitives")
        self.assertEqual(f("esdk/src/message/body/body_aad.rs", self.ROOTS),
                         "aws-esdk::message::body::body_aad")
        self.assertEqual(f("esdk/src/message/mod.rs", self.ROOTS), "aws-esdk::message")
        self.assertEqual(f("esdk/src/message/body/mod.rs", self.ROOTS), "aws-esdk::message::body")
        self.assertEqual(f("esdk/src/message/", self.ROOTS), "aws-esdk::message")
        self.assertEqual(f("esdk/clippy.toml", self.ROOTS), "aws-esdk")
        self.assertEqual(f("mpl/src/cmm/default_cmm.rs", self.ROOTS), "aws-crypto-mpl")
        self.assertEqual(f("esdk/shims/aws-esdk-cpp/src/lib.rs", self.ROOTS), "aws-esdk-cpp")
        self.assertIsNone(f("verification/x.rs", self.ROOTS))
        self.assertEqual(f("esdk/src/error/inner.rs", self.ROOTS, {"aws-esdk", "aws-esdk::error"}),
                         "aws-esdk::error")

    def test_node_id_rule(self):
        self.assertEqual(ds.node_id("aws-esdk::decrypt_gate"), "aws_esdk__decrypt_gate")
        self.assertEqual(ds.node_id("TB-mpl"), "TB_mpl")
        self.assertEqual(ds.node_id("VR-001"), "VR_001")

    def test_mermaid_nodes(self):
        text = textwrap.dedent("""\
            flowchart LR
              %% gate: Tok XT-001 b
              subgraph lib_a["lib-a (crate)"]
                lib_a__gate["gate (x -> y)"]
              end
              lib_a -->|uses| ext_b[(store)]
              lib_a -- label text --> TB_x{{boundary}}
              s1([read]) --> g_Tok>Tok · XT-001] & s2
              classDef lvl fill:#fff
              class g_Tok lvl
            """)
        self.assertEqual(ds.mermaid_nodes(text),
                         ["lib_a", "lib_a__gate", "ext_b", "TB_x", "s1", "g_Tok", "s2"])
        self.assertEqual(ds.mermaid_gates(text),
                         [{"token": "Tok", "target": "XT-001", "part": "b", "node": "g_Tok"}])

    def test_level_summary_counts_only_mitigates(self):
        links = [{"relation": "mitigates", "parts": [{"label": "a", "level": "trusted"},
                                                      {"label": "b", "level": "verus_in_crate"}]},
                 {"relation": "limits", "parts": [{"label": "", "level": "compiler_lint"}]},
                 {"relation": "related", "parts": [{"label": "", "level": "model_only"}]}]
        s = ds.level_summary(links)
        self.assertEqual(s["levels"], ["verus_in_crate", "trusted"])
        self.assertEqual(ds.level_summary(links[1:])["levels"], [])


class ThreatCoverageTest(unittest.TestCase):
    """Outside the library: every component tag is an external node (design §8)."""
    NODES = {
        "lib-a": {"id": "lib-a", "kind": "crate", "parent": None, "name": "lib-a"},
        "lib-a::m": {"id": "lib-a::m", "kind": "module", "parent": "lib-a", "name": "m"},
        "dep-x": {"id": "dep-x", "kind": "external", "parent": None, "name": "Dep X"},
        "ext::svc": {"id": "ext::svc", "kind": "external", "parent": None, "name": "Service"},
    }
    MIT = [{"relation": "mitigates", "parts": [{"label": "", "level": "verus_in_crate"}]}]

    def threat(self, tid, comps, links=()):
        return {"id": tid, "components": list(comps), "links": list(links)}

    def run_coverage(self, threats, register=None):
        return ds.apply_threat_coverage(threats, register or {"threats": []}, self.NODES, "LIB")

    def test_all_external_threat_is_outside(self):
        th = self.threat("S1", ["dep-x", "ext::svc"])
        self.run_coverage([th])
        self.assertEqual(th["coverage"], "outside_scope")
        self.assertEqual(th["outside_components"], ["dep-x", "ext::svc"])
        self.assertEqual(th["level_summary"],
                         {"levels": [], "text": "Outside the LIB", "reason": "Dep X, Service"})

    def test_mixed_tags_keep_no_verification_target(self):
        # Like ESDK D4: one library module and one external node.
        th = self.threat("D4", ["lib-a::m", "dep-x"])
        self.run_coverage([th], {"threats": [{"id": "D4", "scope": "out_of_scope"}]})
        self.assertEqual(th["coverage"], "none")
        self.assertEqual(th["outside_components"], [])
        self.assertEqual(th["level_summary"]["text"], "No verification target")
        self.assertEqual(th["coverage_group"], "gap")

    def test_unknown_or_missing_tags_are_not_outside(self):
        a, b = self.threat("X1", ["nope"]), self.threat("X2", [])
        self.run_coverage([a, b])
        self.assertEqual((a["coverage"], b["coverage"]), ("none", "none"))

    def test_mitigates_link_wins_and_keeps_outside_components(self):
        th = self.threat("E2", ["dep-x"], self.MIT)
        self.run_coverage([th])
        self.assertEqual(th["coverage"], "mitigated")
        self.assertEqual(th["outside_components"], ["dep-x"])
        self.assertEqual(th["level_summary"]["levels"], ["verus_in_crate"])

    def test_explicit_in_scope_is_not_outside(self):
        th = self.threat("S4", ["dep-x"])
        self.run_coverage([th], {"threats": [{"id": "S4", "scope": "in_scope"}]})
        self.assertEqual(th["coverage"], "none")

    def test_summary_counts(self):
        threats = [self.threat("T1", ["lib-a"], self.MIT), self.threat("T2", ["lib-a"]),
                   self.threat("D4", ["lib-a::m", "dep-x"]), self.threat("S1", ["dep-x"]),
                   self.threat("S4", ["ext::svc"])]
        self.assertEqual(self.run_coverage(threats),
                         {"total": 5, "mitigated": 1, "none": 2, "outside_scope": 2,
                          "outside_label": "Outside the LIB",
                          "groups": {"mitigated": 1, "gap": 2, "by_design": 0, "trusted_dependency": 0,
                                     "not_provable": 0, "not_applicable": 0, "outside_scope": 2}})

    def categorised(self, tid, cat, comps=("lib-a",), links=()):
        th = self.threat(tid, comps, links)
        th.update(no_target_category=cat, no_target_reason=f"why {tid}")
        return th

    def test_each_category_has_its_group_label_and_reason(self):
        want = {"gap": "No verification target", "by_design": "By design",
                "trusted_dependency": "Trusted to crypto and dependencies",
                "not_provable": "Cannot be proven by Verus", "not_applicable": "Not applicable"}
        for cat, label in want.items():
            with self.subTest(cat=cat):
                th = self.categorised("X1", cat)
                self.run_coverage([th])
                self.assertEqual(th["coverage"], "none")
                self.assertEqual(th["coverage_group"], cat)
                self.assertEqual(th["level_summary"], {"levels": [], "text": label, "reason": "why X1"})

    def test_gap_count_holds_only_real_gaps(self):
        threats = [self.threat("T1", ["lib-a"], self.MIT), self.categorised("E1", "gap"),
                   self.categorised("I2", "by_design"), self.categorised("I3", "by_design"),
                   self.categorised("I6", "not_provable"), self.categorised("E5", "not_applicable"),
                   self.categorised("S2", "trusted_dependency"),
                   self.categorised("I4", "trusted_dependency"),
                   self.threat("S1", ["dep-x"])]
        c = self.run_coverage(threats)
        self.assertEqual(c["groups"], {"mitigated": 1, "gap": 1, "by_design": 2, "trusted_dependency": 2,
                                       "not_provable": 1, "not_applicable": 1, "outside_scope": 1})
        self.assertEqual(c["none"], 7)
        self.assertEqual(sum(c["groups"].values()), c["total"])

    def test_outside_and_mitigated_take_precedence_over_category(self):
        out = self.categorised("S1", "by_design", comps=("dep-x",))
        mit = self.categorised("T1", "gap", links=self.MIT)
        self.run_coverage([out, mit])
        self.assertEqual((out["coverage_group"], mit["coverage_group"]), ("outside_scope", "mitigated"))
        self.assertEqual(out["level_summary"]["text"], "Outside the LIB")

    def check(self, threats):
        self.run_coverage(threats)
        return dash_checks.check_no_target_category({"register": {"threats": []},
                                                     "reg": {"threats": threats}})

    def test_check_ok_when_every_unmitigated_threat_has_category_and_reason(self):
        c = self.check([self.categorised("E1", "gap"), self.threat("T1", ["lib-a"], self.MIT),
                        self.threat("S1", ["dep-x"])])
        self.assertEqual(c, {"id": "no-target-category", "status": "ok", "detail": []})

    def test_check_fails_on_missing_category_or_reason(self):
        no_cat = self.threat("D2", ["lib-a"])
        no_reason = self.categorised("D4", "gap")
        no_reason["no_target_reason"] = "  "
        c = self.check([no_cat, no_reason])
        self.assertEqual(c["status"], "fail")
        self.assertIn("D2: no mitigates link and not outside the library; missing no_target_category "
                      "and no_target_reason", c["detail"][0])
        self.assertIn("D4: no mitigates link and not outside the library; missing no_target_reason",
                      c["detail"][1])

    def test_check_fails_on_unknown_category(self):
        c = self.check([self.categorised("I2", "by-design")])
        self.assertEqual(c["status"], "fail")
        self.assertIn("I2: no_target_category 'by-design' is not one of gap, by_design, "
                      "trusted_dependency, not_provable, not_applicable", c["detail"][0])

    def test_trusted_dependency_counts_and_label(self):
        th = self.categorised("I4", "trusted_dependency")
        c = self.run_coverage([th, self.categorised("S3", "trusted_dependency")])
        self.assertEqual(c["groups"]["trusted_dependency"], 2)
        self.assertEqual(c["groups"]["gap"], 0)
        self.assertEqual(th["level_summary"]["text"], "Trusted to crypto and dependencies")
        self.assertEqual(self.check([self.categorised("I4", "trusted_dependency")])["status"], "ok")

    def test_ladder_level_name_trusted_is_not_a_category(self):
        # `trusted` is an honesty-ladder level for target parts; the category is
        # `trusted_dependency`, so `trusted` is rejected and shown as a gap.
        self.assertIn("trusted", dash_oracle.LEVELS)
        self.assertNotIn("trusted", ds.NO_TARGET_CATEGORIES)
        self.assertNotIn("trusted_dependency", dash_oracle.LEVELS)
        th = self.categorised("I4", "trusted")
        c = self.run_coverage([th])
        self.assertEqual((th["coverage_group"], c["groups"]["gap"]), ("gap", 1))
        chk = self.check([self.categorised("I4", "trusted")])
        self.assertEqual(chk["status"], "fail")
        self.assertIn("I4: no_target_category 'trusted' is not one of", chk["detail"][0])

    def test_check_warns_on_mitigated_threat_with_category(self):
        c = self.check([self.categorised("T1", "gap", links=self.MIT)])
        self.assertEqual(c["status"], "warn")
        self.assertIn("T1: has a mitigates link", c["detail"][0])

    def test_check_warns_on_outside_threat_with_category(self):
        c = self.check([self.categorised("S1", "not_provable", comps=("dep-x",))])
        self.assertEqual(c["status"], "warn")
        self.assertIn("S1: every tag is external", c["detail"][0])

    def test_label_comes_from_library_name(self):
        self.assertEqual(ds.outside_label("MPL"), "Outside the MPL")
        self.assertEqual(ds.outside_label(None), "Outside the library")

    def test_scope_override_disagreeing_with_tags_warns(self):
        register = {"threats": [
            {"id": "D4", "components": ["lib-a::m", "dep-x"], "scope": "out_of_scope"},
            {"id": "S4", "components": ["dep-x"], "scope": "in_scope"},
            {"id": "S1", "components": ["dep-x", "ext::svc"], "scope": "out_of_scope"},
            {"id": "T1", "components": ["lib-a"], "scope": "in_scope"},
            {"id": "T2", "components": ["lib-a"]}]}
        c = dash_checks.check_scope_vs_tags({"register": register, "nodes": self.NODES})
        self.assertEqual(c["status"], "warn")
        self.assertEqual(len(c["detail"]), 2, c["detail"])
        self.assertIn("D4: scope out_of_scope, but tagged with in-scope component(s) lib-a::m",
                      c["detail"][0])
        self.assertIn("S4: scope in_scope, but every tag is external (dep-x)", c["detail"][1])
        ok = dash_checks.check_scope_vs_tags({"register": {"threats": register["threats"][2:]},
                                              "nodes": self.NODES})
        self.assertEqual(ok["status"], "ok")


# ---------------------------------------------------------------- checks fixture

FILES = {
    "profile.yaml": """\
        library: {short_name: "LIB"}
        crates:
          - name: lib-a
            path: a/
            role: "A crate"
            verus_enabled: true
            verify_cmd: "make -C a verus"
            feature_sets: [{args: ""}]
            cache_bust: "touch a/src/lib.rs"
            unsafe: "none"
          - name: ext-b
            path: b/
            role: "external crate"
            verus_enabled: false
            verify_cmd: ""
        models: {verify_cmd: "", files: []}
        components:
          - {name: gate, path: a/src/gate.rs, role: "gate module"}
          - {name: ghost, path: a/src/ghost.rs, role: "does not exist"}
        trust_boundaries:
          - {id: TB-x, what: "dep-c safe API, reached only through b", where: "a/src/gate.rs", ladder_level: trusted}
        typestate_gates:
          - {module: a/src/gate.rs, tokens: [Tok, Missing], targets: [XT-001]}
        tcb: {doc_section: 'docs/report.md, section "TCB table" (rows)', modules: [], labeled_assumptions: []}
        ids: {target_format: "XT-0NN", yaml_id_format: "XT-2026-NNN"}
        targets:
          - id: XT-001
            title: one
            parts:
              - {part: "(a) decision", level: verus_in_crate, where: "a/src/gate.rs"}
              - {part: "(b) timing", level: trusted, where: "somewhere else"}
          - id: XT-002
            title: two
            parts:
              - {part: "only part", level: model_only, where: "a/src/lib.rs"}
        artifacts:
          maintained:
            - {path: docs/tm.md, role: "threats, trust boundaries"}
            - {path: docs/recs.md, role: "recommendations"}
          status_oracle: "docs/report.md section 3 (Target coverage)"
          baseline_markers:
            - {file: docs/tm.md, pattern: "**Revised:** ... against `<sha>` (line 1)"}
          dashboard:
            output_json: out/status.json
            output_html: out/page.html
            threat_register: reg.yaml
            components: comp.yaml
            target_descriptions: desc.yaml
            diagrams_dir: diagrams/
            module_files: [a/src/lib.rs]
        """,
    "a/Cargo.toml": '[package]\nname = "lib-a"\n[dependencies]\ndep-c = "1"\n',
    "a/src/lib.rs": "mod gate;\nmod other;\n",
    "a/src/gate.rs": "pub struct Tok;\n",
    "a/src/other.rs": "\n",
    "b/Cargo.toml": '[package]\nname = "ext-b"\n',
    "docs/report.md": """\
        ## 3. Target coverage
        | Target | Status | Residual |
        |---|---|---|
        | XT-001 one | **in-crate** decision | none |
        | XT-009 stray | in-crate | x |
        ### TCB table
        | Id | Item | ensures | Kind / source |
        |---|---|---|---|
        | R1 | thing | x | naming |
        """,
    "docs/tm.md": """\
        **Revised:** Nov, against `aaaaaaa1`.
        ## 4. Assets
        | ID | Asset |
        |---|---|
        | A1 | data |
        | A2 | key |
        ## 8. Threat Identification (STRIDE)
        ### 8.1 Spoofing
        | ID | Threat |
        |---|---|
        | S1 | spoof |
        """,
    "docs/recs.md": """\
        ```yaml
        recommendation:
          id: XT-2026-001
          status: in_crate
          threat_references:
            - { id: S1 }
            - { id: T9 }
        recommendation:
          id: XT-2026-002
          status: in_crate
        ```
        """,
    "reg.yaml": """\
        schema_version: 1
        baseline: bbbbbbb2
        assets:
          - {id: A1, name: data, components: [lib-a]}
        threats:
          - {id: S1, stride: S, title: spoof, components: [lib-a::other, ext-b::inner, nope]}
          - {id: S2, stride: S, title: dep only, components: [ext-b], scope: out_of_scope}
          - {id: S3, stride: S, title: mixed, components: [lib-a, ext-b], scope: out_of_scope,
             no_target_category: by_design, no_target_reason: "the format shows it"}
        target_links:
          - {target: XT-001, threat: S1, relation: mitigates, source: "docs/tm.md §14"}
          - {target: XT-002, threat: S1, relation: related}
          - {target: XT-404, threat: S1, relation: mitigates}
        """,
    "comp.yaml": "schema_version: 1\ncomponents: []\n",
    "desc.yaml": "schema_version: 1\ndescriptions:\n  XT-001: {protects: p, proven: q}\n",
    "diagrams/architecture.mmd": "flowchart LR\n  lib_a[lib-a] --> ext_b\n  lib_a__bogus[x]\n",
    "diagrams/dataflow-decrypt.mmd": "flowchart TD\n  %% gate: Tok XT-001 a\n  s1 --> g_Tok\n",
}


def write_fixture(root, files):
    for rel, text in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(textwrap.dedent(text))


class ChecksTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        write_fixture(cls.tmp.name, FILES)
        cls.status, _, _ = gen_dashboard.build(cls.tmp.name, "profile.yaml", True, log=lambda *_: None)
        cls.checks = {c["id"]: c for c in cls.status["checks"]}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def assertCheck(self, cid, status, needle):
        c = self.checks[cid]
        self.assertEqual(c["status"], status, c)
        self.assertTrue(any(needle in d for d in c["detail"]), c["detail"])

    def test_sources_present_ok_when_all_present(self):
        self.assertEqual(self.checks["sources-present"]["status"], "ok")

    def test_ids_markdown_register(self):
        self.assertCheck("ids-markdown-register", "warn", "not in the register: A2")

    def test_register_baseline(self):
        self.assertCheck("register-baseline", "warn", "bbbbbbb2 vs docs/tm.md baseline aaaaaaa1")

    def test_threat_links_agree(self):
        self.assertCheck("threat-links-agree", "warn",
                         "XT-001: docs/tm.md §14 / register lists S1; the recommendations YAML "
                         "XT-2026-001 lists S1, T9")

    def test_link_targets_exist(self):
        self.assertCheck("link-targets-exist", "fail", "XT-404")

    def test_components_exist(self):
        self.assertCheck("components-exist", "fail", "a/src/ghost.rs does not exist")

    def test_modules_covered(self):
        self.assertCheck("modules-covered", "warn", "mod other (lib-a::other)")

    def test_tags_known(self):
        self.assertCheck("tags-known", "fail", "ext-b::inner names a module of external crate")
        self.assertCheck("tags-known", "fail", "tag nope is not a known component id")

    def test_target_components(self):
        self.assertCheck("target-components", "warn", "XT-001 (b)")

    def test_tag_vs_target(self):
        self.assertCheck("tag-vs-target", "warn", "S1 -> XT-001 (a): part lives in lib-a::gate")

    def test_diagram_nodes(self):
        self.assertCheck("diagram-nodes", "fail", "lib_a__bogus")
        self.assertCheck("diagram-nodes", "fail", "TB_x")
        self.assertCheck("diagram-nodes", "fail", "missing gate nodes g_Missing")

    def test_gate_tokens_in_code(self):
        self.assertCheck("gate-tokens-in-code", "fail", "no `struct Missing`")
        self.assertFalse(any(d.startswith("Tok:") for d in self.checks["gate-tokens-in-code"]["detail"]))

    def test_levels_vs_oracle(self):
        self.assertCheck("levels-vs-oracle", "warn", "XT-001: part (b) level trusted")
        self.assertCheck("levels-vs-oracle", "warn", "XT-002: no row")
        self.assertCheck("levels-vs-oracle", "warn", "XT-009: oracle row with no profile target")

    def test_yaml_status_drift(self):
        self.assertCheck("yaml-status-drift", "warn", "XT-002")

    def test_direct_deps(self):
        self.assertCheck("direct-deps", "warn", "lib-a: a/Cargo.toml [dependencies] names dep-c")

    def test_scope_vs_tags(self):
        self.assertCheck("scope-vs-tags", "warn", "S3: scope out_of_scope, but tagged with in-scope")
        self.assertEqual(len(self.checks["scope-vs-tags"]["detail"]), 1)

    def test_threat_coverage_counts(self):
        cov = {t["id"]: t["coverage"] for t in self.status["threats"]}
        self.assertEqual(cov, {"S1": "mitigated", "S2": "outside_scope", "S3": "none"})
        self.assertEqual(self.status["threat_coverage"],
                         {"total": 3, "mitigated": 1, "none": 1, "outside_scope": 1,
                          "outside_label": "Outside the LIB",
                          "groups": {"mitigated": 1, "gap": 0, "by_design": 1, "trusted_dependency": 0,
                                     "not_provable": 0, "not_applicable": 0, "outside_scope": 1}})
        s3 = self.status["threats"][2]
        self.assertEqual((s3["coverage_group"], s3["no_target_reason"]), ("by_design", "the format shows it"))
        self.assertEqual(self.checks["no-target-category"]["status"], "ok")

    def test_threat_links_and_summary(self):
        th = self.status["threats"][0]
        self.assertEqual(th["level_summary"]["levels"], ["verus_in_crate", "trusted"])
        rel = [l for l in th["links"] if l["target"] == "XT-002"][0]
        self.assertEqual(rel["relation"], "related")
        self.assertEqual(rel["parts"], [{"label": "", "level": "model_only"}])
        self.assertTrue(th["link_drift"])

    def test_status_shape(self):
        s = self.status
        self.assertEqual(s["schema_version"], 2)
        self.assertEqual(s["counts"][0]["available"], False)
        t = {x["id"]: x for x in s["targets"]}
        self.assertEqual(t["XT-001"]["description"], {"protects": "p", "proven": "q"})
        self.assertEqual(t["XT-001"]["components"], ["lib-a::gate"])
        roles = {x["path"]: x["role"] for x in s["sources"]}
        self.assertEqual(roles["reg.yaml"], "threat_register")
        self.assertEqual([x for x in s["sources"] if x["path"] == "reg.yaml"][0]["baseline"], "bbbbbbb2")
        comp = {c["id"]: c for c in s["components"]}
        self.assertEqual(comp["ext-b"]["kind"], "external")
        self.assertIn("TB-x", comp["lib-a::gate"]["spec"]["trusts"])
        self.assertEqual(comp["lib-a::gate"]["gates"], ["Tok", "Missing"])


def clean_files():
    """The fixture without the structured sources and the failing entries: no `fail` check."""
    files = {k: v for k, v in FILES.items()
             if k not in ("reg.yaml", "comp.yaml", "desc.yaml") and not k.startswith("diagrams/")}
    files["profile.yaml"] = re.sub(r"^.*ghost.*\n", "", files["profile.yaml"], flags=re.M).replace(
        "tokens: [Tok, Missing]", "tokens: [Tok]")
    return files


def run_main(args):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
        code = gen_dashboard.main(args)
    return code, err.getvalue()


class MainWriteTest(unittest.TestCase):
    """main(): what is written for a `fail` check and for --no-verify."""

    def test_fail_check_writes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            write_fixture(d, FILES)
            out = [os.path.join(d, "notes", "s.json"), os.path.join(d, "notes", "p.html")]
            code, err = run_main(["--repo", d, "--profile", "profile.yaml", "--no-verify",
                                  "--out-json", out[0], "--out-html", out[1]])
            self.assertEqual(code, 1)
            self.assertIn("nothing written", err)
            self.assertFalse(any(os.path.exists(p) for p in out))

    def test_no_verify_refuses_profile_outputs(self):
        with tempfile.TemporaryDirectory() as d:
            write_fixture(d, clean_files())
            committed = [os.path.join(d, "out", "status.json"), os.path.join(d, "out", "page.html")]
            code, err = run_main(["--repo", d, "--profile", "profile.yaml", "--no-verify"])
            self.assertEqual(code, 2)
            self.assertIn("--write-default-outputs", err)
            self.assertFalse(any(os.path.exists(p) for p in committed))
            # Naming a profile output path explicitly is refused too.
            code, _ = run_main(["--repo", d, "--profile", "profile.yaml", "--no-verify",
                                "--out-json", "out/status.json", "--out-html", "notes/p.html"])
            self.assertEqual(code, 2)
            self.assertFalse(os.path.exists(os.path.join(d, "notes", "p.html")))

    def test_no_verify_writes_elsewhere_or_when_allowed(self):
        with tempfile.TemporaryDirectory() as d:
            write_fixture(d, clean_files())
            code, _ = run_main(["--repo", d, "--profile", "profile.yaml", "--no-verify",
                                "--out-json", "notes/s.json", "--out-html", "notes/p.html"])
            self.assertEqual(code, 0)
            self.assertTrue(os.path.exists(os.path.join(d, "notes", "s.json")))
            self.assertFalse(os.path.exists(os.path.join(d, "out", "status.json")))
            code, _ = run_main(["--repo", d, "--profile", "profile.yaml", "--no-verify",
                                "--write-default-outputs"])
            self.assertEqual(code, 0)
            self.assertTrue(os.path.exists(os.path.join(d, "out", "status.json")))


class OracleKeywordTest(unittest.TestCase):
    """levels-vs-oracle wording: real rows from the ESDK status oracle (VR-009, VR-011)."""
    VR009 = ("**both halves in-crate**. esdk half ... | **prim half trust boundary**: the aws-lc-rs "
             "HKDF crypto and the extract/expand/fill results")
    VR011 = ("**confinement** to `esdk/src/secret.rs`, compiler- and clippy-checked (not Verus); "
             "**Verus**: the secret types' accessors and the commitment-value declassification | "
             "not Verus-proven overall")

    def mismatches(self, level, row_text):
        prof = {"targets": [{"id": "XT-001", "parts": [{"part": "p", "level": level, "where": ""}]}]}
        rows = {"XT-001": {"title_text": "", "status_text": row_text, "residual_text": ""}}
        return dash_oracle.build_targets(prof, {}, rows, [], "src")[1]

    def test_trust_boundary_supports_trusted(self):
        self.assertTrue(dash_oracle.level_supported("trusted", self.VR009))
        self.assertEqual(self.mismatches("trusted", self.VR009), [])

    def test_bold_verus_label_supports_in_crate(self):
        self.assertTrue(dash_oracle.level_supported("verus_in_crate", self.VR011))
        self.assertEqual(self.mismatches("verus_in_crate", self.VR011), [])

    def test_real_level_mismatch_still_warns(self):
        # "not Verus" / "not Verus-proven" alone must not count as a Verus claim.
        row = "compiler- and clippy-checked (not Verus) | not Verus-proven overall"
        self.assertFalse(dash_oracle.level_supported("verus_in_crate", row))
        self.assertEqual(self.mismatches("verus_in_crate", row),
                         ["XT-001: part (-) level verus_in_crate has no matching keyword in the oracle row"])
        self.assertTrue(self.mismatches("model_only", self.VR011))


class RelationChecksTest(unittest.TestCase):
    """tag-vs-target and threat-links-agree look at claim links only."""

    def ctx(self, relation):
        links = [{"target": "XT-001", "threat": "S1", "relation": relation}]
        return {
            "register": {"threats": [{"id": "S1", "components": ["lib-a::other"]}]},
            "reg": {"reg_links": links},
            "targets": [{"id": "XT-001", "threats": [],
                         "parts": [{"label": "a", "components": ["lib-a::gate"]}]}],
            "nodes": {"lib-a::gate": {"kind": "module"}},
            "recs": {"XT-001": {"yaml_id": "XT-2026-001"}},
            "threat_doc": "docs/tm.md",
        }

    def test_tag_vs_target_skips_non_mitigates(self):
        self.assertEqual(dash_checks.check_tag_vs_target(self.ctx("related"))["status"], "ok")
        self.assertEqual(dash_checks.check_tag_vs_target(self.ctx("limits"))["status"], "ok")
        warn = dash_checks.check_tag_vs_target(self.ctx("mitigates"))
        self.assertEqual(warn["status"], "warn")
        self.assertIn("S1 -> XT-001 (a): part lives in lib-a::gate", warn["detail"][0])

    def test_threat_links_agree_skips_related(self):
        self.assertEqual(dash_checks.check_threat_links_agree(self.ctx("related"))["status"], "ok")
        warn = dash_checks.check_threat_links_agree(self.ctx("mitigates"))
        self.assertEqual(warn["status"], "warn")
        self.assertIn("XT-001: register lists S1", warn["detail"][0])


class DirectDepsTest(unittest.TestCase):
    """direct-deps compares the code with the boundary text, not with direct_uses."""
    FILES = {
        "a/Cargo.toml": '[package]\nname = "lib-a"\n[dependencies]\ndep-c = "1"\n',
        "a/src/lib.rs": "mod h;\nmod q;\n",
        "a/src/h.rs": "use dep_c::constant_time;\n",
        "a/src/q.rs": "// dep-c with a hyphen is not a use\n",
        "b/Cargo.toml": '[package]\nname = "ext-b"\n[dependencies]\ndep-c = "1"\n',
        "b/src/lib.rs": "use dep_c::x;\n",
    }

    def check(self, what):
        prof = {"crates": [{"name": "lib-a", "path": "a/"}, {"name": "ext-b", "path": "b/"}],
                "trust_boundaries": [{"id": "TB-x", "what": what}]}
        with tempfile.TemporaryDirectory() as d:
            write_fixture(d, self.FILES)
            return dash_checks.check_direct_deps({"profile": prof, "reader": ds.Reader(d),
                                                  "direct_uses": [{"from": "lib-a", "to": "dep-c"}]})

    def test_listed_direct_use_passes(self):
        c = self.check("dep-c safe API, reached through b, and directly from a/src/h.rs")
        self.assertEqual(c, {"id": "direct-deps", "status": "ok", "detail": []})

    def test_only_through_warns_despite_direct_uses_entry(self):
        c = self.check("dep-c safe API, reached only through b")
        self.assertEqual(c["status"], "warn")
        self.assertEqual(len(c["detail"]), 1)
        self.assertIn("a/src/h.rs names dep_c", c["detail"][0])

    def test_listed_file_without_use_warns(self):
        c = self.check("dep-c safe API, reached through b, and directly from a/src/h.rs and a/src/q.rs")
        self.assertEqual(c["status"], "warn")
        self.assertIn("lists a/src/q.rs as a direct use of dep-c; a/src/q.rs does not name dep_c",
                      c["detail"][0])


class MissingSourcesTest(unittest.TestCase):
    def test_missing_sources_warn_not_fail(self):
        files = clean_files()
        with tempfile.TemporaryDirectory() as d:
            write_fixture(d, files)
            status, _, _ = gen_dashboard.build(d, "profile.yaml", True, log=lambda *_: None)
        checks = {c["id"]: c for c in status["checks"]}
        self.assertEqual(checks["sources-present"]["status"], "warn")
        self.assertEqual(len(checks["sources-present"]["detail"]), 4)
        self.assertFalse([c for c in status["checks"] if c["status"] == "fail"], status["checks"])
        self.assertEqual({v["status"] for v in status["source_status"].values()}, {"missing"})
        self.assertEqual(status["threats"], [])


if __name__ == "__main__":
    unittest.main()
