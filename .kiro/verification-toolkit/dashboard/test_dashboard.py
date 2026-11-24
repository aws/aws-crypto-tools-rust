"""Unit tests for the dashboard generator. Temp files only; never runs make.

Run from the repo root:
  .kiro/verification-toolkit/dashboard/.venv/bin/python -m unittest discover \
      -s .kiro/verification-toolkit/dashboard -p 'test_*.py' -v
"""
import os
import re
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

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
        s = ds.level_summary(links, "in_scope", None)
        self.assertEqual(s["levels"], ["verus_in_crate", "trusted"])
        self.assertEqual(ds.level_summary(links[1:], "in_scope", None)["text"], "no verification target")
        out = ds.level_summary(links, "out_of_scope", "dependency")
        self.assertEqual((out["text"], out["scope_reason"]), ("out of scope", "dependency"))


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


class MissingSourcesTest(unittest.TestCase):
    def test_missing_sources_warn_not_fail(self):
        files = {k: v for k, v in FILES.items()
                 if k not in ("reg.yaml", "comp.yaml", "desc.yaml") and not k.startswith("diagrams/")}
        files["profile.yaml"] = re.sub(r"^.*ghost.*\n", "", files["profile.yaml"], flags=re.M).replace(
            "tokens: [Tok, Missing]", "tokens: [Tok]")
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
