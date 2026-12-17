"""Unit tests for the MPL dashboard generator. Temp files only; Verus is replaced
by a small shell script that prints canned output.

Run from the repo root:
  .kiro/mpl-verification-toolkit/dashboard/.venv/bin/python -m unittest discover \
      -s .kiro/mpl-verification-toolkit/dashboard -p 'test_*.py' -v
"""
import contextlib
import io
import json
import os
import re
import stat
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import dash_checks  # noqa: E402
import dash_counts  # noqa: E402
import dash_mpl  # noqa: E402
import dash_oracle  # noqa: E402
import dash_sources as ds  # noqa: E402
import dash_yaml  # noqa: E402
import gen_dashboard  # noqa: E402

# A log shaped like a `cargo verus` run of a Verus-enabled crate. The MPL profile has no
# such crate; the parser is kept from the ESDK copy and these generic fixtures still test it.
CRATE_LOG = textwrap.dedent("""\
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
    """dash_counts is kept from the ESDK copy. The MPL build does not call run_counts."""

    def test_picks_own_crate_lines(self):
        entries = dash_counts.parse_crate_log(CRATE_LOG, "aws-esdk", TWO_SETS, "make -C esdk verus")
        self.assertEqual([(e["feature_args"], e["verified"], e["line_index"]) for e in entries],
                         [("", 99, 7), ("--no-default-features --features aws-lc-sys", 98, 14)])
        self.assertTrue(all(e["cache_busted"] and e["errors"] == 0 for e in entries))

    def test_dependency_crate_keyed_separately(self):
        entries = dash_counts.parse_crate_log(CRATE_LOG, "aws-mpl-primitives", TWO_SETS, "x")
        self.assertEqual([e["line_index"] for e in entries], [5, 11])

    def test_missing_line_is_error(self):
        log = "\n".join(CRATE_LOG.splitlines()[:8])
        with self.assertRaises(dash_counts.CountError):
            dash_counts.parse_crate_log(log, "aws-esdk", TWO_SETS, "x")

    def test_nonzero_errors_is_error(self):
        log = CRATE_LOG.replace("99 verified, 0 errors", "97 verified, 2 errors")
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
    TWO_DOCS = textwrap.dedent("""\
        # Doc
        ```yaml
        recommendation:
          id: VR-2026-T01
          priority_score: 3.5
          threat_references:
            - { id: TM-MPL-001, category: Spoofing }
            - { id: "(none)" }
          proof_status: "Proved (model level, not the shipped code, under stated hypotheses): 5 verified, 0 errors"
        recommendation:
          id: VR-2026-T02
        ```
        """)

    def write(self, d, name, text):
        p = os.path.join(d, name)
        with open(p, "w") as f:
            f.write(text)
        return p

    def test_split_two_documents_in_one_fence(self):
        with tempfile.TemporaryDirectory() as d:
            p = self.write(d, "r.md", self.TWO_DOCS)
            recs, errors = dash_yaml.load_recommendations(p, "VR-2026-<id>", "<id>")
        self.assertEqual(errors, [])
        self.assertEqual(sorted(recs), ["T01", "T02"])
        self.assertEqual(recs["T01"]["yaml_id"], "VR-2026-T01")
        self.assertEqual(dash_oracle.threat_ids(recs["T01"]), ["TM-MPL-001"])

    def test_two_docs_and_a_broken_chunk(self):
        second = ("```yaml\nrecommendation:\n  id: VR-2026-C01\n  note: ok\n"
                  "recommendation:\n  id: VR-2026-T08\n  property: bad: colon: here\n```\n")
        with tempfile.TemporaryDirectory() as d:
            a = self.write(d, "01.md", self.TWO_DOCS)
            b = self.write(d, "02.md", second)
            recs, errors = dash_yaml.load_recommendations([a, b], "VR-2026-<id>", "<id>")
        self.assertEqual(sorted(recs), ["C01", "T01", "T02"])
        self.assertEqual(recs["C01"]["yaml_doc"], "02.md")
        self.assertEqual(len(errors), 1)
        self.assertIn("unparsable recommendation chunk in 02.md", errors[0])

    def test_same_id_in_two_docs_is_reported(self):
        with tempfile.TemporaryDirectory() as d:
            a = self.write(d, "a.md", self.TWO_DOCS)
            b = self.write(d, "b.md", self.TWO_DOCS)
            recs, errors = dash_yaml.load_recommendations([a, b], "VR-2026-<id>", "<id>")
        self.assertEqual(sorted(recs), ["T01", "T02"])
        self.assertEqual(recs["T01"]["yaml_doc"], "a.md")
        self.assertEqual(len(errors), 2)

    def test_id_mapper_keeps_unmatched(self):
        m = dash_yaml.id_mapper("XT-2026-NNN", "XT-0NN")
        self.assertEqual(m("XT-2026-019"), "XT-019")
        self.assertEqual(m("XT-2026-C03"), "XT-2026-C03")

    def test_id_mapper_prefix_form(self):
        m = dash_yaml.id_mapper("VR-2026-<id>", "<id>")
        self.assertEqual(m("VR-2026-T01"), "T01")
        self.assertEqual(m("VR-2026-C08"), "C08")
        self.assertEqual(m("OTHER-1"), "OTHER-1")
        self.assertEqual(m("VR-2026-"), "VR-2026-")


# ---------------------------------------------------------------- doc parsers

RANKED_MD = textwrap.dedent("""\
    ## 1. Combined ranked summary
    | Rank | Score | Origin | Target | Property | Agent | Ref | Effort | Proof status |
    |---|---|---|---|---|---|---|---|---|
    | 1 | 9.00 | T | T01 `one` | prop one | A | TM-MPL-001 | S | Proved (model level, not the shipped code, under stated hypotheses): 5 verified, 0 errors |
    | 2 | 5.00 | T | T02 two | prop two | A | TM-MPL-002 | S | Partly proved (model level, not the shipped code, under stated hypotheses): 4 verified, 1 errors |
    | 3 | 1.00 | C | T03 three | prop three | B | none | M | None yet |
    | - | Retired | T | T08 gone | x | x | x | x | Retired |
    ## 2. Next
    ## Proofs written (HEAD abc)
    | Target | Proof file | Result line (re-run) | Status | Assumptions |
    |---|---|---|---|---|
    | T01 | [`t01_one.rs`](../verus-proofs/t01_one.rs) | `verification results:: 5 verified, 0 errors` | Proved (model level, not the shipped code, under stated hypotheses) | A_X |
    | T02 | [`t02_two.rs`](../verus-proofs/t02_two.rs) | `verification results:: 4 verified, 1 errors` | Partly proved (model level, not the shipped code, under stated hypotheses) | none |
    Canonical status strings
    """)

BUGS_MD = textwrap.dedent("""\
    | ID | Title | Component | Severity | Confidence | Spec conflict | Status on main | Related threats | Related targets | Priority |
    |---|---|---|---|---|---|---|---|---|---|
    | [BUG-01](a.md) | overflow | keyring | High | High | no | Still present on main | TM-MPL-001 (High) | T01, T03 | now |
    | [BUG-02](b.md) | fixed one | cmm | Low | High | no | Fixed on main | TM-MPL-002 | T02 | none |
    """)

THREAT_MD = textwrap.dedent("""\
    > Produced against HEAD `aaaaaaa1`.
    ## 3. Assets
    | ID | Asset |
    |---|---|
    | A1 | data |
    | A2 | key |
    ## 5. Trust Boundaries
    | ID | Boundary |
    |---|---|
    | TB1 | one |
    ## 7. Threat Identification (STRIDE)
    ### 7.1 Spoofing
    | ID | Threat | Component |
    |---|---|---|
    | TM-MPL-001 | spoof | `a::gate` |
    | TM-MPL-002 | tamper | `a::other` |
    ## Appendix
    | ID | STRIDE | Severity | Likelihood | Risk (a1) | Risk (b2) | Note |
    |---|---|---|---|---|---|---|
    | TM-MPL-001 | S | High | Medium | High | **High** | x |
    | TM-MPL-002 | T | Low | Low | Low | Low | y |
    ### Bug → threat mapping
    | Bug | Status on main | Threat(s) | Effect |
    |---|---|---|---|
    | BUG-01 overflow | Open | TM-MPL-001, 002 | none |
    | BUG-02 fixed | **Fixed** | TM-MPL-002 | none |
    | BUG-03(a) x | Open | TM-MPL-003, **025** | none |
    | BUG-03(b) y | Fixed | TM-MPL-004 | none |
    """)

PROOFS_README = textwrap.dedent("""\
    # Proofs
    ## T01: one (VR-2026-T01 / TM-MPL-001)
    text
    - Mutation checks (`x.md`): 10 variants; Verus rejects 9.
    ## T02: two
    text without the line
    ## Other heading
    - Mutation checks (not a proof section)
    """)


class ParsersTest(unittest.TestCase):
    def test_ranked_active_and_retired(self):
        active, retired = dash_mpl.parse_ranked(RANKED_MD)
        self.assertEqual(sorted(active), ["T01", "T02", "T03"])
        self.assertEqual(sorted(retired), ["T08"])
        self.assertEqual((active["T01"]["rank"], active["T01"]["score"], active["T01"]["origin"]),
                         (1, "9.00", "threat"))
        self.assertEqual(active["T03"]["origin"], "capability")
        self.assertEqual(active["T01"]["technical_name"], "one")

    def test_proofs_written(self):
        rows = dash_mpl.parse_proofs_written(RANKED_MD)
        self.assertEqual(sorted(rows), ["T01", "T02"])
        self.assertEqual((rows["T02"]["verified"], rows["T02"]["errors"], rows["T02"]["file"]),
                         (4, 1, "t02_two.rs"))
        self.assertEqual(rows["T01"]["result_line"], "verification results:: 5 verified, 0 errors")

    def test_missing_section_raises(self):
        with self.assertRaises(dash_mpl.DocError):
            dash_mpl.parse_ranked("# nothing here\n")

    def test_doc_level_strings(self):
        f = dash_mpl.doc_level
        self.assertEqual(f("Proved (model level, not the shipped code): 1 verified, 0 errors"), "model_proved")
        self.assertEqual(f("Partly proved (model level, x): 1 verified, 1 errors"), "model_partly")
        self.assertEqual(f("None yet"), "not_started")
        self.assertEqual(f("Partly proved (in-crate, Mahnush_Verus only; not on this branch)"),
                         "in_crate_other_branch")
        self.assertIsNone(f("Something else"))

    def test_bugs(self):
        bugs = dash_mpl.parse_bugs(BUGS_MD)
        self.assertEqual([(b["id"], b["open"]) for b in bugs], [("BUG-01", True), ("BUG-02", False)])
        self.assertEqual(bugs[0]["threats"], ["TM-MPL-001"])
        self.assertEqual(bugs[0]["targets"], ["T01", "T03"])

    def test_bug_row_with_wrong_cell_count_raises(self):
        with self.assertRaises(dash_mpl.DocError):
            dash_mpl.parse_bugs("| [BUG-01](a.md) | only | three |\n")

    def test_stride_and_risk(self):
        stride = dash_mpl.parse_stride_tables(THREAT_MD)
        self.assertEqual(sorted(stride), ["TM-MPL-001", "TM-MPL-002"])
        self.assertEqual(stride["TM-MPL-001"]["component"], "a::gate")
        risk = dash_mpl.parse_risk_matrix(THREAT_MD)
        self.assertEqual(risk["TM-MPL-001"]["risk"], "High")
        self.assertEqual(risk["TM-MPL-001"]["risk_column"], "Risk (b2)")
        self.assertEqual(dash_mpl.parse_risk_matrix("no table"), {})

    def test_bug_threat_mapping_merges_sub_bugs_and_bare_numbers(self):
        m = dash_mpl.parse_bug_threat_mapping(THREAT_MD)
        self.assertEqual(m["BUG-01"], {"open": True, "threats": ["TM-MPL-001", "TM-MPL-002"]})
        self.assertEqual(m["BUG-02"], {"open": False, "threats": ["TM-MPL-002"]})
        self.assertEqual(m["BUG-03"], {"open": True, "threats": ["TM-MPL-003", "TM-MPL-004", "TM-MPL-025"]})

    def test_mutation_lines_are_verbatim_per_proof_section(self):
        m = dash_mpl.parse_mutation_lines(PROOFS_README)
        self.assertEqual(m["T01"], "Mutation checks (`x.md`): 10 variants; Verus rejects 9.")
        self.assertIsNone(m["T02"])
        self.assertNotIn("Other", m)

    def test_cards_need_every_key(self):
        with self.assertRaises(dash_mpl.DocError):
            dash_mpl.load_cards('{"targets": {}}')
        with self.assertRaises(dash_mpl.DocError):
            dash_mpl.load_cards("not json")


CARDS = {
    "honesty_levels": [
        {"key": "in_crate", "label": "Proved in the shipped code", "rank": 1, "text": "m1"},
        {"key": "in_crate_other_branch", "label": "Partly proved elsewhere", "rank": 2, "text": "m2"},
        {"key": "model_proved", "label": "Model proof, no failing check", "rank": 3, "text": "m3"},
        {"key": "model_partly", "label": "Model proof, with an intentional failing check", "rank": 4,
         "text": "m4"},
        {"key": "not_started", "label": "No proof yet", "rank": 5, "text": "m5"}],
    "evidence_labels": {"proved": "Checked on a model.", "assumed": "Taken as true."},
    "page_rules": ["Every number is read from the docs or a run."],
    "glossary": [{"term": "Model", "text": "A hand-written copy."}],
    "hypotheses": {"A_X": {"kind": "assumed", "text": "x holds"}},
    "proofs": {"T01": {"hypotheses": ["A_X"], "expected_failures": []},
               "T02": {"hypotheses": [], "expected_failures": ["lemma_fails_EXPECTED"],
                       "failure_explanation": "The check states a rule the code does not follow."}},
    "bugs": {"BUG-01": {"plain": "A big setting panics.",
                        "relation": {"kind": "confirmed_by_model_proof", "target": "T01", "text": "Shown."}}},
    "retired": {"T08": "removed"},
    "targets": {
        "T01": {"title": "One plain title", "area": "area one", "risk": "risk one", "checks": "checks one",
                "not_shown": "not shown one", "notes": ["note one"]},
        "T02": {"title": "Two plain title", "area": "area two", "risk": "risk two", "checks": "checks two",
                "not_shown": "not shown two", "notes": []},
        "T03": {"title": "Three (provisional)", "area": "area three", "risk": "risk three",
                "checks": "checks three", "not_shown": "not shown three", "notes": []}},
}


class LadderTest(unittest.TestCase):
    def test_levels_come_from_the_cards(self):
        levels, colors, meanings = dash_oracle.levels_from_cards(CARDS)
        self.assertEqual(list(levels), list(dash_oracle.LEVEL_KEYS))
        self.assertEqual(levels["model_partly"], "4 Model proof, with an intentional failing check")
        self.assertEqual(meanings["not_started"], "m5")
        self.assertEqual(set(colors), set(dash_oracle.LEVEL_KEYS))

    def test_only_in_crate_is_green(self):
        green = [k for k, c in dash_oracle.LEVEL_COLORS.items() if c.startswith("#1b7f")]
        self.assertEqual(green, ["in_crate"])
        self.assertEqual(dash_oracle.VERUS_LEVELS, {"in_crate"})

    def test_cards_with_other_levels_raise(self):
        bad = dict(CARDS, honesty_levels=CARDS["honesty_levels"][:4])
        with self.assertRaises(dash_mpl.DocError):
            dash_oracle.levels_from_cards(bad)


class OracleTest(unittest.TestCase):
    PROFILE = {"targets": [
        {"id": "T01", "title": "one", "parts": [{"part": "p", "level": "model_proved", "where": "a/x.rs"}]},
        {"id": "T02", "title": "two", "parts": [{"part": "p", "level": "model_proved", "where": ""}]},
        {"id": "T03", "title": "three", "parts": [{"part": "p", "level": "not_started", "where": ""}]},
        {"id": "T09", "title": "stray", "parts": [{"part": "p", "level": "bogus", "where": ""}]}]}

    def run_rec(self, tid, verified, errors):
        return {"target": tid, "verified": verified, "errors": errors,
                "result_line": f"verification results:: {verified} verified, {errors} errors"}

    def build(self, proofs):
        ranked, _ = dash_mpl.parse_ranked(RANKED_MD)
        rows = dash_mpl.parse_proofs_written(RANKED_MD)
        recs = {"T01": {"proof_status": "Proved (model level, x): 5 verified, 0 errors", "priority_score": 9.0,
                        "threat_references": [{"id": "TM-MPL-001"}], "trace_to_spec": "a; b"},
                "T02": {"proof_status": "None yet"}}
        return dash_oracle.build_targets(self.PROFILE, recs, ranked, rows, proofs, "src",
                                         {"T01": "Mutation checks (x)"})

    def test_levels_agree_with_docs_and_runs(self):
        targets, mism = self.build({"T01": self.run_rec("T01", 5, 0), "T02": self.run_rec("T02", 4, 1)})
        by = {t["id"]: t for t in targets}
        self.assertEqual((by["T01"]["rank"], by["T01"]["score"], by["T01"]["origin"]), (1, "9.00", "threat"))
        self.assertEqual(by["T03"]["origin"], "capability")
        self.assertEqual(by["T01"]["mutation_line"], "Mutation checks (x)")
        self.assertEqual(by["T01"]["spec_refs"], ["a", "b"])
        self.assertEqual(by["T01"]["threats"], ["TM-MPL-001"])
        self.assertIs(by["T01"]["drift"], False)
        self.assertEqual(by["T01"]["oracle_mismatch"], [])
        # T02: profile says model_proved; section 1, Proofs written and the run all say partly
        t02 = [m for m in mism if m.startswith("T02:")]
        self.assertEqual(len(t02), 3, t02)
        self.assertTrue(any("section 1 table says model_partly" in m for m in t02))
        self.assertTrue(any("Proofs written table says model_partly" in m for m in t02))
        self.assertTrue(any("fresh Verus run says model_partly" in m for m in t02))
        self.assertIs(by["T02"]["drift"], True)
        self.assertEqual(by["T03"]["oracle_mismatch"], [])

    def test_bad_level_and_missing_row(self):
        _, mism = self.build({})
        self.assertIn("T09: level 'bogus' is not a ladder level", mism)
        self.assertTrue(any(m.startswith("T09:") for m in mism))

    def test_ranked_row_without_profile_target(self):
        prof = {"targets": [self.PROFILE["targets"][0]]}
        ranked, _ = dash_mpl.parse_ranked(RANKED_MD)
        _, mism = dash_oracle.build_targets(prof, {}, ranked, {}, {}, "src")
        self.assertIn("T02: row in the section 1 table with no profile target", mism)

    def test_a_model_level_with_no_run_warns_only_when_runs_exist(self):
        _, with_runs = self.build({"T02": self.run_rec("T02", 4, 1)})
        self.assertTrue(any(m.startswith("T01:") and "no proof file was run" in m for m in with_runs))
        _, no_runs = self.build({})
        self.assertFalse(any("no proof file was run" in m for m in no_runs))

    def test_labels_by_position(self):
        parts = [{"part": "x"}, {"part": "y"}, {"part": "z"}]
        self.assertEqual(dash_oracle.part_labels(parts), ["a", "b", "c"])
        self.assertEqual(dash_oracle.part_labels([{"part": "(c) q"}]), ["c"])
        self.assertEqual(dash_oracle.part_labels([{"part": "only"}]), [""])

    def test_run_level(self):
        self.assertEqual(dash_oracle.run_level({"errors": 0}), "model_proved")
        self.assertEqual(dash_oracle.run_level({"errors": 2}), "model_partly")


class PathTest(unittest.TestCase):
    ROOTS = [("esdk/", "aws-esdk", True), ("prim/", "aws-mpl-primitives", False),
             ("mpl/", "aws-crypto-mpl", False), ("esdk/shims/aws-esdk-cpp/", "aws-esdk-cpp", False)]

    def test_mapping(self):
        f = ds.path_to_component
        self.assertEqual(f("prim/src/lib.rs", self.ROOTS), "aws-mpl-primitives")
        self.assertEqual(f("mpl/src/cmm/default_cmm.rs", self.ROOTS), "aws-crypto-mpl::cmm::default_cmm")
        self.assertEqual(f("mpl/src/keyring/mod.rs", self.ROOTS), "aws-crypto-mpl::keyring")
        self.assertEqual(f("mpl/src/keyring/", self.ROOTS), "aws-crypto-mpl::keyring")
        self.assertEqual(f("mpl/Cargo.toml", self.ROOTS), "aws-crypto-mpl")
        self.assertEqual(f("esdk/src/lib.rs", self.ROOTS), "aws-esdk")
        self.assertEqual(f("esdk/src/message/body.rs", self.ROOTS), "aws-esdk")  # external: never expanded
        self.assertEqual(f("esdk/shims/aws-esdk-cpp/src/lib.rs", self.ROOTS), "aws-esdk-cpp")
        self.assertIsNone(f("verus-proofs/x.rs", self.ROOTS))
        self.assertEqual(f("mpl/src/cmm/inner.rs", self.ROOTS, {"aws-crypto-mpl", "aws-crypto-mpl::cmm"}),
                         "aws-crypto-mpl::cmm")

    def test_node_id_rule(self):
        self.assertEqual(ds.node_id("aws-crypto-mpl::cmm"), "aws_crypto_mpl__cmm")
        self.assertEqual(ds.node_id("TB-mpl"), "TB_mpl")
        self.assertEqual(ds.node_id("TM-MPL-001"), "TM_MPL_001")

    def test_mermaid_nodes(self):
        text = textwrap.dedent("""\
            flowchart LR
              %% derived: docs/mpl-threat-model.md section 2 (text); not generated from code
              subgraph lib_a["lib-a (crate)"]
                lib_a__gate["gate (x -> y)"]
              end
              lib_a -->|uses| ext_b[(store)]
              lib_a -- label text --> TB_x{{boundary}}
              s1([read]) --> s2 & s3
              classDef lvl fill:#fff
              class s1 lvl
            """)
        self.assertEqual(ds.mermaid_nodes(text),
                         ["lib_a", "lib_a__gate", "ext_b", "TB_x", "s1", "s2", "s3"])
        self.assertEqual(ds.mermaid_gates(text), [])
        self.assertEqual(gen_dashboard.derived_line(text),
                         "docs/mpl-threat-model.md section 2 (text); not generated from code")
        self.assertIsNone(gen_dashboard.derived_line("flowchart LR\n  a --> b\n"))

    def test_level_summary_counts_only_covers(self):
        links = [{"relation": "covers", "parts": [{"label": "a", "level": "model_partly"},
                                                  {"label": "b", "level": "model_proved"}]},
                 {"relation": "limits", "parts": [{"label": "", "level": "in_crate"}]},
                 {"relation": "related", "parts": [{"label": "", "level": "not_started"}]}]
        s = ds.level_summary(links)
        self.assertEqual(s["levels"], ["model_proved", "model_partly"])
        self.assertEqual(ds.level_summary(links[1:])["levels"], [])
        levels, _, _ = dash_oracle.levels_from_cards(CARDS)
        self.assertEqual(ds.level_summary(links, levels)["text"],
                         "Model proof, no failing check · Model proof, with an intentional failing check")

    def test_crate_external_rule(self):
        self.assertTrue(ds.crate_external({"expand": False, "verus_enabled": True}))
        self.assertFalse(ds.crate_external({"expand": True, "verus_enabled": False}))
        self.assertTrue(ds.crate_external({"verus_enabled": False}))
        self.assertFalse(ds.crate_external({"verus_enabled": True}))
        self.assertFalse(ds.crate_external({}))


class ThreatCoverageTest(unittest.TestCase):
    """Coverage is computed from the covers links and the target levels (D7)."""
    NODES = {
        "lib-a": {"id": "lib-a", "kind": "crate", "parent": None, "name": "lib-a"},
        "lib-a::m": {"id": "lib-a::m", "kind": "module", "parent": "lib-a", "name": "m"},
        "dep-x": {"id": "dep-x", "kind": "external", "parent": None, "name": "Dep X"},
        "ext::svc": {"id": "ext::svc", "kind": "external", "parent": None, "name": "Service"},
    }

    @staticmethod
    def link(level, relation="covers", target="T01"):
        return {"relation": relation, "target": target, "parts": [{"label": "", "level": level}]}

    def threat(self, tid, comps, links=()):
        return {"id": tid, "components": list(comps), "links": list(links)}

    def run_coverage(self, threats, register=None):
        return ds.apply_threat_coverage(threats, register or {"threats": []}, self.NODES, "LIB")

    def test_covered_needs_every_linked_target_to_have_a_proof(self):
        th = self.threat("S1", ["lib-a"], [self.link("model_proved"), self.link("model_partly", target="T02")])
        self.run_coverage([th])
        self.assertEqual((th["coverage"], th["coverage_group"]), ("covered", "covered"))
        self.assertEqual(th["failing_check_targets"], ["T02"])
        self.assertEqual(th["level_summary"]["levels"], ["model_proved", "model_partly"])

    def test_partly_when_one_target_has_no_proof(self):
        th = self.threat("S2", ["lib-a"], [self.link("model_proved"), self.link("not_started", target="T03")])
        self.run_coverage([th])
        self.assertEqual((th["coverage"], th["coverage_group"]), ("partly", "partly"))
        self.assertEqual(th["failing_check_targets"], [])

    def test_none_when_linked_targets_have_no_proof(self):
        th = self.threat("S3", ["lib-a"], [self.link("not_started"),
                                           self.link("in_crate_other_branch", target="C03")])
        self.run_coverage([th])
        self.assertEqual((th["coverage"], th["coverage_group"]), ("none", "no_proof"))

    def test_other_branch_proof_is_not_a_proof_here(self):
        th = self.threat("S4", ["lib-a"], [self.link("in_crate_other_branch")])
        self.run_coverage([th])
        self.assertEqual(th["coverage"], "none")

    def test_related_and_limits_links_do_not_count(self):
        th = self.threat("S5", ["lib-a"], [self.link("model_proved", relation="related"),
                                           self.link("model_proved", relation="limits")])
        self.run_coverage([th])
        self.assertEqual((th["coverage"], th["coverage_group"]), ("none", "gap"))

    def test_no_link_uses_the_register_category(self):
        th = self.threat("S6", ["lib-a"])
        th.update(no_target_category="not_provable", no_target_reason="a review question")
        self.run_coverage([th])
        self.assertEqual((th["coverage"], th["coverage_group"]), ("none", "not_provable"))
        self.assertEqual(th["level_summary"],
                         {"levels": [], "text": "Cannot be proven by Verus", "reason": "a review question"})

    def test_all_external_threat_is_outside(self):
        th = self.threat("S7", ["dep-x", "ext::svc"])
        self.run_coverage([th])
        self.assertEqual(th["coverage"], "outside_scope")
        self.assertEqual(th["level_summary"],
                         {"levels": [], "text": "Outside the LIB", "reason": "Dep X, Service"})

    def test_mixed_tags_and_unknown_tags_are_not_outside(self):
        mixed = self.threat("S8", ["lib-a::m", "dep-x"])
        unknown, empty = self.threat("S9", ["nope"]), self.threat("S10", [])
        self.run_coverage([mixed, unknown, empty])
        self.assertEqual([t["coverage"] for t in (mixed, unknown, empty)], ["none"] * 3)
        self.assertEqual(mixed["coverage_group"], "gap")

    def test_explicit_in_scope_is_not_outside(self):
        th = self.threat("S11", ["dep-x"])
        self.run_coverage([th], {"threats": [{"id": "S11", "scope": "in_scope"}]})
        self.assertEqual(th["coverage"], "none")

    def test_a_covers_link_wins_over_outside(self):
        th = self.threat("S12", ["dep-x"], [self.link("model_proved")])
        self.run_coverage([th])
        self.assertEqual(th["coverage"], "covered")
        self.assertEqual(th["outside_components"], ["dep-x"])

    def test_summary_counts(self):
        threats = [self.threat("T1", ["lib-a"], [self.link("model_proved")]),
                   self.threat("T2", ["lib-a"], [self.link("model_proved"), self.link("not_started")]),
                   self.threat("T3", ["lib-a"], [self.link("not_started")]),
                   self.threat("T4", ["lib-a"]), self.threat("T5", ["dep-x"])]
        threats[3].update(no_target_category="by_design", no_target_reason="r")
        c = self.run_coverage(threats)
        self.assertEqual(c, {"total": 5, "covered": 1, "partly": 1, "none": 2, "outside_scope": 1,
                             "outside_label": "Outside the LIB",
                             "groups": {"covered": 1, "partly": 1, "no_proof": 1, "gap": 0, "by_design": 1,
                                        "trusted_dependency": 0, "not_provable": 0, "not_applicable": 0,
                                        "outside_scope": 1}})
        self.assertEqual(sum(c["groups"].values()), c["total"])

    def test_each_category_has_its_group_label_and_reason(self):
        want = {"gap": "No verification target", "by_design": "By design",
                "trusted_dependency": "Trusted to crypto and dependencies",
                "not_provable": "Cannot be proven by Verus", "not_applicable": "Not applicable"}
        for cat, label in want.items():
            with self.subTest(cat=cat):
                th = self.categorised("X1", cat)
                self.run_coverage([th])
                self.assertEqual((th["coverage"], th["coverage_group"]), ("none", cat))
                self.assertEqual(th["level_summary"], {"levels": [], "text": label, "reason": "why X1"})

    def categorised(self, tid, cat, comps=("lib-a",), links=()):
        th = self.threat(tid, comps, links)
        th.update(no_target_category=cat, no_target_reason=f"why {tid}")
        return th

    def check(self, threats):
        self.run_coverage(threats)
        return dash_checks.check_no_target_category({"register": {"threats": []},
                                                     "reg": {"threats": threats}})

    def test_check_ok_when_every_unlinked_threat_has_category_and_reason(self):
        c = self.check([self.categorised("E1", "gap"), self.threat("T1", ["lib-a"], [self.link("model_proved")]),
                        self.threat("S1", ["dep-x"])])
        self.assertEqual(c, {"id": "no-target-category", "status": "ok", "detail": []})

    def test_check_fails_on_missing_category_or_reason(self):
        no_reason = self.categorised("D4", "gap")
        no_reason["no_target_reason"] = "  "
        c = self.check([self.threat("D2", ["lib-a"]), no_reason])
        self.assertEqual(c["status"], "fail")
        self.assertIn("D2: no covers link and not outside the library; missing no_target_category "
                      "and no_target_reason", c["detail"][0])
        self.assertIn("D4: no covers link and not outside the library; missing no_target_reason",
                      c["detail"][1])

    def test_check_fails_on_unknown_category(self):
        c = self.check([self.categorised("I2", "by-design")])
        self.assertEqual(c["status"], "fail")
        self.assertIn("I2: no_target_category 'by-design' is not one of gap, by_design, "
                      "trusted_dependency, not_provable, not_applicable", c["detail"][0])

    def test_ladder_level_name_trusted_is_not_a_category(self):
        self.assertNotIn("trusted", ds.NO_TARGET_CATEGORIES)
        th = self.categorised("I4", "trusted")
        c = self.run_coverage([th])
        self.assertEqual((th["coverage_group"], c["groups"]["gap"]), ("gap", 1))
        self.assertEqual(self.check([self.categorised("I4", "trusted")])["status"], "fail")

    def test_check_warns_on_linked_threat_with_category(self):
        c = self.check([self.categorised("T1", "gap", links=[self.link("model_proved")])])
        self.assertEqual(c["status"], "warn")
        self.assertIn("T1: has a covers link", c["detail"][0])
        c = self.check([self.categorised("T2", "gap", links=[self.link("not_started")])])
        self.assertEqual(c["status"], "warn")

    def test_check_warns_on_outside_threat_with_category(self):
        c = self.check([self.categorised("S1", "not_provable", comps=("dep-x",))])
        self.assertEqual(c["status"], "warn")
        self.assertIn("S1: every tag is external", c["detail"][0])

    def test_label_comes_from_library_name(self):
        self.assertEqual(ds.outside_label("MPL"), "Outside the MPL")
        self.assertEqual(ds.outside_label(None), "Outside the library")

    def test_no_coverage_value_says_mitigated(self):
        self.assertEqual(ds.COVERAGE, ("covered", "partly", "none", "outside_scope"))
        self.assertFalse([g for g in ds.COVERAGE_GROUPS if "mitigat" in g])
        self.assertEqual(ds.CLAIM_RELATIONS, ("covers", "limits"))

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


# ---------------------------------------------------------------- proof runs

FAKE_VERUS = """\
#!/bin/sh
if [ "$1" = "--version" ]; then
  printf 'Version: 9.9\\nProfile: release\\nPlatform: testbox\\nToolchain: 1.0\\n'
  exit 0
fi
case "$1" in
  *t01_one.rs) echo "verification results:: 5 verified, 0 errors"; exit 0 ;;
  *t02_two.rs)
    printf 'error: assertion failed\\n  --> %s:3:5\\n' "$1"
    echo "verification results:: 4 verified, 1 errors"; exit 1 ;;
  *t03_surprise.rs)
    printf 'error: assertion failed\\n  --> %s:1:5\\n' "$1"
    echo "verification results:: 4 verified, 1 errors"; exit 1 ;;
  *t04_clean_but_expected_fail.rs) echo "verification results:: 2 verified, 0 errors"; exit 0 ;;
  *t05_noresult.rs) echo "something broke"; exit 1 ;;
esac
echo "unknown file $1"; exit 3
"""
PROOF_SRC = {
    "t01_one.rs": "proof fn lemma_ok() {}\n",
    "t02_two.rs": "proof fn lemma_ok() {}\nproof fn lemma_fails_EXPECTED() {\n    assert(false);\n}\n",
    "t03_surprise.rs": "proof fn lemma_surprise() {\n    assert(false);\n}\n",
    "t04_clean_but_expected_fail.rs": "proof fn lemma_f() {}\n",
    "t05_noresult.rs": "proof fn x() {}\n",
}


def make_verus(dirpath):
    path = os.path.join(dirpath, "verus")
    with open(path, "w") as f:
        f.write(FAKE_VERUS)
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
    return path


class ProofRunTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.verus = make_verus(cls.tmp.name)
        os.makedirs(os.path.join(cls.tmp.name, "proofs"))
        for name, text in PROOF_SRC.items():
            with open(os.path.join(cls.tmp.name, "proofs", name), "w") as f:
                f.write(text)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_one(self, name, expected=(), doc_row=None):
        return dash_mpl.run_proof(self.verus, self.tmp.name, f"proofs/{name}", "T00", expected, doc_row)

    def test_clean_proof(self):
        r = self.run_one("t01_one.rs")
        self.assertEqual((r["verified"], r["errors"], r["exit_code"], r["failing"]), (5, 0, 0, []))
        self.assertEqual(r["result_line"], "verification results:: 5 verified, 0 errors")
        self.assertEqual(r["command"], "verus proofs/t01_one.rs")
        self.assertEqual(len(r["sha256"]), 64)
        self.assertFalse(r["stale"])
        self.assertEqual((r["unexpected"], r["missing_expected"], r["located_matches_errors"]), ([], [], True))

    def test_intentional_failing_check_is_found_by_function_name(self):
        r = self.run_one("t02_two.rs", ["lemma_fails_EXPECTED"],
                         {"verified": 4, "errors": 1, "result_line": "verification results:: 4 verified, 1 errors"})
        self.assertEqual((r["errors"], r["exit_code"], r["failing"]), (1, 1, ["lemma_fails_EXPECTED"]))
        self.assertEqual((r["unexpected"], r["missing_expected"], r["docs_match"]), ([], [], True))

    def test_unexpected_failure_is_recorded(self):
        r = self.run_one("t03_surprise.rs", ["lemma_other"])
        self.assertEqual(r["unexpected"], ["lemma_surprise"])
        self.assertEqual(r["missing_expected"], ["lemma_other"])

    def test_expected_failure_that_does_not_fail_is_recorded(self):
        r = self.run_one("t04_clean_but_expected_fail.rs", ["lemma_f"])
        self.assertEqual((r["unexpected"], r["missing_expected"]), ([], ["lemma_f"]))

    def test_docs_row_difference_is_recorded(self):
        r = self.run_one("t01_one.rs", doc_row={"verified": 6, "errors": 0,
                                                "result_line": "verification results:: 6 verified, 0 errors"})
        self.assertIs(r["docs_match"], False)
        self.assertEqual(self.run_one("t01_one.rs")["docs_match"], None)

    def test_missing_result_line_is_a_hard_failure(self):
        with self.assertRaises(dash_counts.CountError) as cm:
            self.run_one("t05_noresult.rs")
        self.assertIn("no 'verification results::' line", str(cm.exception))

    def test_missing_file_is_a_hard_failure(self):
        with self.assertRaises(dash_counts.CountError):
            self.run_one("nothing.rs")

    def test_missing_binary_is_tool_missing(self):
        with self.assertRaises(dash_counts.ToolMissing):
            dash_mpl.run_proof("/nonexistent/verus", self.tmp.name, "proofs/t01_one.rs", "T01", [])

    def test_find_verus_prefers_env_then_profile(self):
        old = os.environ.get("VERUS_BIN")
        try:
            os.environ["VERUS_BIN"] = self.verus
            self.assertEqual(dash_mpl.find_verus({"toolchain": {"verus_binary": "/nonexistent"}}), self.verus)
            del os.environ["VERUS_BIN"]
            self.assertEqual(dash_mpl.find_verus({"toolchain": {"verus_binary": self.verus}}), self.verus)
        finally:
            if old is None:
                os.environ.pop("VERUS_BIN", None)
            else:
                os.environ["VERUS_BIN"] = old

    def test_version_and_summary(self):
        self.assertEqual(dash_mpl.verus_version(self.verus), ("9.9", "release, testbox, 1.0"))
        recs = dash_mpl.run_proofs(self.verus, self.tmp.name, [
            {"target": "T01", "file": "proofs/t01_one.rs"},
            {"target": "T02", "file": "proofs/t02_two.rs", "expected": ["lemma_fails_EXPECTED"]}],
            log=lambda *_: None)
        s = dash_mpl.models_summary(recs, "cmd", "9.9", "p")
        self.assertEqual((s["files"], s["verified"], s["errors"]), (2, 9, 1))

    def test_enclosing_fn(self):
        self.assertEqual(dash_mpl.enclosing_fn(PROOF_SRC["t02_two.rs"], 3), "lemma_fails_EXPECTED")
        self.assertEqual(dash_mpl.enclosing_fn("no function here", 1), "?")

    def test_changed_file_is_marked_stale(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "proofs"))
            script = os.path.join(d, "verus")
            with open(script, "w") as f:
                f.write('#!/bin/sh\necho changed >> "$1"\necho "verification results:: 1 verified, 0 errors"\n')
            os.chmod(script, 0o755)
            with open(os.path.join(d, "proofs", "p.rs"), "w") as f:
                f.write("proof fn a() {}\n")
            r = dash_mpl.run_proof(script, d, "proofs/p.rs", "T01", [])
        self.assertTrue(r["stale"])


# ---------------------------------------------------------------- checks fixture

FILES = {
    "profile.yaml": """\
        library: {short_name: "LIB"}
        crates:
          - name: lib-a
            path: a/
            role: "A crate"
            expand: true
            verify_cmd: ""
            unsafe: "none"
          - name: ext-b
            path: b/
            role: "caller crate"
            expand: false
            verify_cmd: ""
        models:
          path: proofs/
          verify_cmd: "verus <file>"
          files:
            - {file: t01_one.rs, target: T01}
            - {file: t02_two.rs, target: T02}
        components:
          - {name: gate, path: a/src/gate.rs, role: "gate module"}
          - {name: ghost, path: a/src/ghost.rs, role: "does not exist"}
        trust_boundaries:
          - {id: TB1, what: "boundary one", where: "a/src/gate.rs", ladder_level: trusted}
        toolchain: {verus_version: "9.9", verus_binary: "~/verus/verus"}
        ids: {target_format: "<id>", yaml_id_format: "VR-2026-<id>"}
        targets:
          - id: T01
            title: one
            parts:
              - {part: "p one", level: model_proved, where: "a/src/gate.rs"}
          - id: T02
            title: two
            parts:
              - {part: "p two", level: model_partly, where: "a/src/lib.rs"}
          - id: T03
            title: three
            parts:
              - {part: "p three", level: not_started, where: "somewhere else"}
        artifacts:
          maintained:
            - {path: docs/tm.md, role: "threats, trust boundaries"}
            - {path: docs/recs.md, role: "recommendations: threat-driven"}
          status_oracle: "docs/targets.md section 1 (Combined ranked summary)"
          baseline_markers:
            - {file: docs/tm.md, pattern: "... HEAD `<sha>` (line 1)"}
          dashboard:
            output_json: out/status.json
            output_html: out/page.html
            plain_cards: cards.json
            bug_index: docs/bugs.md
            verus_readme: proofs/README.md
            scope_source: scope.json
            threat_register: reg.yaml
            components: comp.yaml
            target_descriptions: desc.yaml
            diagrams_dir: diagrams/
            module_files: [a/src/lib.rs]
        """,
    "a/Cargo.toml": '[package]\nname = "lib-a"\n',
    "a/src/lib.rs": "mod gate;\nmod other;\n",
    "a/src/gate.rs": "pub fn g() {}\n",
    "a/src/other.rs": "\n",
    "b/Cargo.toml": '[package]\nname = "ext-b"\n',
    "docs/targets.md": RANKED_MD + "\nT02 fails on purpose in lemma_fails_EXPECTED.\n",
    "docs/bugs.md": BUGS_MD,
    "docs/tm.md": THREAT_MD,
    "docs/recs.md": """\
        ```yaml
        recommendation:
          id: VR-2026-T01
          priority_score: 9.50
          proof_status: "Proved (model level, not the shipped code, under stated hypotheses): 5 verified, 0 errors"
          threat_references:
            - { id: TM-MPL-001 }
            - { id: TM-MPL-009 }
        recommendation:
          id: VR-2026-T02
          priority_score: 5.00
          proof_status: "None yet"
        ```
        """,
    "proofs/README.md": PROOFS_README,
    "proofs/t01_one.rs": PROOF_SRC["t01_one.rs"],
    "proofs/t02_two.rs": PROOF_SRC["t02_two.rs"],
    "cards.json": json.dumps(CARDS),
    "scope.json": '{"scope_statement": "Every proof checks a model."}',
    "reg.yaml": """\
        schema_version: 1
        baseline: bbbbbbb2
        assets:
          - {id: A1, name: data, type: data, components: [lib-a]}
        threats:
          - {id: TM-MPL-001, stride: S, title: spoof, risk: High, bugs: [BUG-01], components: [lib-a::other, ext-b::inner, nope]}
          - {id: TM-MPL-002, stride: T, title: two links, risk: Low, components: [lib-a]}
          - {id: TM-MPL-003, stride: T, title: no proof, components: [lib-a]}
          - {id: TM-MPL-004, stride: S, title: caller only, components: [ext-b], scope: out_of_scope}
          - {id: TM-MPL-005, stride: S, title: mixed, components: [lib-a, ext-b], scope: out_of_scope,
             no_target_category: not_provable, no_target_reason: "a review question"}
        target_links:
          - {target: T01, threat: TM-MPL-001, relation: covers, source: "docs/tm.md section 14"}
          - {target: T02, threat: TM-MPL-002, relation: covers}
          - {target: T03, threat: TM-MPL-002, relation: covers}
          - {target: T03, threat: TM-MPL-003, relation: covers}
          - {target: T02, threat: TM-MPL-001, relation: related}
          - {target: T404, threat: TM-MPL-003, relation: covers}
        """,
    "comp.yaml": "schema_version: 1\ncomponents: []\n",
    "desc.yaml": ("schema_version: 1\ndescriptions:\n"
                  "  T01: {title: One plain title, area: area one, risk: risk one, checks: checks one,\n"
                  "        not_shown: not shown one, notes: [note one]}\n"
                  "  T02: {title: Two plain title, area: area two, risk: risk two, checks: DIFFERENT,\n"
                  "        not_shown: not shown two, notes: [], failure_explanation: x, score: 5.0}\n"),
    "diagrams/architecture.mmd": ("flowchart LR\n  %% derived: docs/tm.md section 2 (text); not generated from code\n"
                                  "  lib_a[lib-a] --> ext_b\n  lib_a__bogus[x]\n"),
    "diagrams/dataflow-decrypt.mmd": "flowchart TD\n  s1 --> s2\n",
}


def write_fixture(root, files):
    for rel, text in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(textwrap.dedent(text))


@contextlib.contextmanager
def fake_verus_env(dirpath):
    old = os.environ.get("VERUS_BIN")
    os.environ["VERUS_BIN"] = make_verus(dirpath)
    try:
        yield
    finally:
        if old is None:
            os.environ.pop("VERUS_BIN", None)
        else:
            os.environ["VERUS_BIN"] = old


class ChecksTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.bin = tempfile.TemporaryDirectory()
        write_fixture(cls.tmp.name, FILES)
        with fake_verus_env(cls.bin.name):
            cls.status, _, _ = gen_dashboard.build(cls.tmp.name, "profile.yaml", False, log=lambda *_: None)
        cls.checks = {c["id"]: c for c in cls.status["checks"]}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()
        cls.bin.cleanup()

    def assertCheck(self, cid, status, needle):
        c = self.checks[cid]
        self.assertEqual(c["status"], status, c)
        self.assertTrue(any(needle in d for d in c["detail"]), c["detail"])

    def test_sources_present_ok_when_all_present(self):
        self.assertEqual(self.checks["sources-present"]["status"], "ok")

    def test_ids_markdown_register(self):
        self.assertCheck("ids-markdown-register", "warn", "not in the register: A2")
        self.assertCheck("ids-markdown-register", "warn", "in the register but not in")
        # TB1 comes from the profile trust_boundaries and counts as a register id
        self.assertFalse(any("TB1" in d for d in self.checks["ids-markdown-register"]["detail"]))

    def test_register_baseline(self):
        self.assertCheck("register-baseline", "warn", "bbbbbbb2 vs docs/tm.md baseline aaaaaaa1")

    def test_threat_links_agree(self):
        self.assertCheck("threat-links-agree", "warn",
                         "T01: docs/tm.md section 14 / register lists TM-MPL-001; the recommendations YAML "
                         "VR-2026-T01 lists TM-MPL-001, TM-MPL-009")
        self.assertCheck("threat-links-agree", "warn", "T03: register lists TM-MPL-002, TM-MPL-003; "
                         "the recommendations YAML has no block for T03")

    def test_link_targets_exist(self):
        self.assertCheck("link-targets-exist", "fail", "T404")

    def test_components_exist(self):
        self.assertCheck("components-exist", "fail", "a/src/ghost.rs does not exist")

    def test_modules_covered(self):
        self.assertCheck("modules-covered", "warn", "mod other (lib-a::other)")

    def test_tags_known(self):
        self.assertCheck("tags-known", "fail", "ext-b::inner names a module of external crate")
        self.assertCheck("tags-known", "fail", "tag nope is not a known component id")

    def test_target_components(self):
        self.assertCheck("target-components", "warn", "T03")

    def test_diagram_nodes(self):
        self.assertCheck("diagram-nodes", "fail", "lib_a__bogus")
        self.assertFalse(any("gate nodes" in d for d in self.checks["diagram-nodes"]["detail"]))

    def test_dropped_checks_are_not_run(self):
        for cid in ("gate-tokens-in-code", "direct-deps", "levels-vs-oracle"):
            self.assertNotIn(cid, self.checks)

    def test_levels_vs_run_ok_when_profile_matches_docs_and_runs(self):
        self.assertEqual(self.checks["levels-vs-run"], {"id": "levels-vs-run", "status": "ok", "detail": []})

    def test_yaml_status_drift(self):
        self.assertCheck("yaml-status-drift", "warn", "T02: recommendations YAML proof_status 'None yet'")

    def test_results_equal_docs_and_failing_checks_are_ok(self):
        self.assertEqual(self.checks["results-equal-docs"]["status"], "ok")
        self.assertEqual(self.checks["failing-checks-expected"]["status"], "ok")
        self.assertEqual(self.checks["no-stale-proofs"]["status"], "ok")
        self.assertEqual(self.checks["verus-version"]["status"], "ok")

    def test_ids_unique_is_ok(self):
        self.assertEqual(self.checks["ids-unique"]["status"], "ok")

    def test_scores_match_docs(self):
        self.assertCheck("scores-match-docs", "warn", "T01: YAML priority_score 9.5; section 1 table 9.00")
        self.assertCheck("scores-match-docs", "warn", "description T02 carries score")

    def test_descriptions_match_cards(self):
        self.assertCheck("descriptions-match-cards", "warn", "T02: description field checks differs")
        self.assertCheck("descriptions-match-cards", "warn", "T03: no entry in the target descriptions")
        self.assertFalse(any(d.startswith("T01") for d in self.checks["descriptions-match-cards"]["detail"]))

    def test_bugs_agree(self):
        self.assertCheck("bugs-agree", "warn", "BUG-01: bug index threats TM-MPL-001; the threat model table "
                                              "TM-MPL-001, TM-MPL-002")
        self.assertCheck("bugs-agree", "warn", "BUG-02: register threats none; bug index TM-MPL-002")

    def test_scope_vs_tags(self):
        self.assertCheck("scope-vs-tags", "warn", "TM-MPL-005: scope out_of_scope, but tagged with in-scope")
        self.assertEqual(len(self.checks["scope-vs-tags"]["detail"]), 1)

    def test_threat_coverage_counts(self):
        cov = {t["id"]: (t["coverage"], t["coverage_group"]) for t in self.status["threats"]}
        self.assertEqual(cov, {"TM-MPL-001": ("covered", "covered"), "TM-MPL-002": ("partly", "partly"),
                               "TM-MPL-003": ("none", "no_proof"), "TM-MPL-004": ("outside_scope", "outside_scope"),
                               "TM-MPL-005": ("none", "not_provable")})
        self.assertEqual(self.status["threat_coverage"]["groups"],
                         {"covered": 1, "partly": 1, "no_proof": 1, "gap": 0, "by_design": 0,
                          "trusted_dependency": 0, "not_provable": 1, "not_applicable": 0, "outside_scope": 1})
        self.assertEqual(self.checks["no-target-category"]["status"], "ok")
        self.assertEqual(self.status["threats"][1]["failing_check_targets"], ["T02"])

    def test_threat_links_and_summary(self):
        th = self.status["threats"][0]
        self.assertEqual((th["risk"], th["bugs"]), ("High", ["BUG-01"]))
        self.assertEqual(th["level_summary"]["levels"], ["model_proved"])
        rel = [l for l in th["links"] if l["target"] == "T02"][0]
        self.assertEqual(rel["relation"], "related")
        self.assertEqual(rel["parts"], [{"label": "", "level": "model_partly"}])

    def test_proof_records(self):
        by = {p["target"]: p for p in self.status["proofs"]}
        self.assertEqual(sorted(by), ["T01", "T02"])
        self.assertEqual(by["T02"]["failing"], ["lemma_fails_EXPECTED"])
        self.assertEqual(by["T02"]["hypotheses"], [])
        self.assertEqual(by["T01"]["hypotheses"], [{"name": "A_X", "kind": "assumed", "text": "x holds"}])
        self.assertEqual(by["T02"]["failure_explanation"], "The check states a rule the code does not follow.")
        self.assertEqual(by["T01"]["mutation_line"], "Mutation checks (`x.md`): 10 variants; Verus rejects 9.")
        self.assertIsNone(by["T02"]["mutation_line"])
        self.assertEqual(by["T01"]["sha12"], by["T01"]["sha256"][:12])
        self.assertEqual(self.status["summary"]["proofs"],
                         {"run": 2, "verified": 9, "intentional_failing_checks": 1,
                          "targets_with_failing_checks": ["T02"]})

    def test_status_shape(self):
        s = self.status
        self.assertEqual(s["schema_version"], 3)
        self.assertEqual(s["declared_nondeterministic_fields"], ["generated"])
        self.assertEqual(s["counts"], [])
        self.assertEqual(s["scope_statement"], "Every proof checks a model.")
        self.assertEqual(s["level_counts"], {"in_crate": 0, "in_crate_other_branch": 0, "model_proved": 1,
                                             "model_partly": 1, "not_started": 1})
        self.assertEqual(s["verus"], {"version": "9.9", "platform": "release, testbox, 1.0"})
        t = {x["id"]: x for x in s["targets"]}
        self.assertEqual(t["T01"]["description"]["title"], "One plain title")
        self.assertEqual(t["T01"]["components"], ["lib-a::gate"])
        self.assertEqual(t["T01"]["bugs"], ["BUG-01"])
        self.assertEqual(t["T01"]["proof"]["result_line"], "verification results:: 5 verified, 0 errors")
        self.assertIsNone(t["T03"]["proof"])
        self.assertEqual([b["id"] for b in s["bugs"]], ["BUG-01", "BUG-02"])
        self.assertEqual(s["bugs"][0]["plain"], "A big setting panics.")
        self.assertEqual(s["retired_targets"], {"T08": "removed"})
        roles = {x["path"]: x["role"] for x in s["sources"]}
        self.assertEqual(roles["reg.yaml"], "threat_register")
        self.assertEqual(roles["cards.json"], "plain_cards")
        self.assertEqual([x for x in s["sources"] if x["path"] == "reg.yaml"][0]["baseline"], "bbbbbbb2")
        comp = {c["id"]: c for c in s["components"]}
        self.assertEqual(comp["ext-b"]["kind"], "external")
        self.assertEqual(comp["lib-a"]["kind"], "crate")
        self.assertIn("TB1", comp["lib-a::gate"]["spec"]["trusts"])
        self.assertEqual(s["diagrams"]["architecture"]["derived_from"],
                         "docs/tm.md section 2 (text); not generated from code")

    def test_generator_notes_report_the_broken_chunk_only_when_present(self):
        self.assertNotIn("generator-notes", self.checks)


class NewCheckUnitTest(unittest.TestCase):
    """The run-based checks on hand-made contexts."""

    @staticmethod
    def proof(**kw):
        p = {"target": "T01", "file": "p/t01.rs", "verified": 1, "errors": 0, "failing": [],
             "expected_failures": [], "unexpected": [], "missing_expected": [],
             "located_matches_errors": True, "stale": False, "docs_match": True,
             "docs_result_line": "x", "result_line": "verification results:: 1 verified, 0 errors"}
        p.update(kw)
        return p

    def ctx(self, *proofs, **extra):
        c = {"proofs": list(proofs), "doc_proofs": {}, "profile": {"targets": []}, "targets": [],
             "reg": {"threats": [], "assets": []}, "targets_doc_text": "lemma_f"}
        c.update(extra)
        return c

    def test_checks_skip_without_runs(self):
        for fn in (dash_checks.check_results_equal_docs, dash_checks.check_failing_checks_expected,
                   dash_checks.check_no_stale_proofs):
            c = fn(self.ctx())
            self.assertEqual(c["status"], "warn")
            self.assertTrue(c["detail"][0].startswith("skipped"))

    def test_unexpected_failure_fails(self):
        c = dash_checks.check_failing_checks_expected(self.ctx(self.proof(
            errors=1, failing=["lemma_x"], unexpected=["lemma_x"])))
        self.assertEqual(c["status"], "fail")
        self.assertIn("T01: failing function(s) not expected: lemma_x", c["detail"][0])

    def test_expected_failure_that_passes_fails(self):
        c = dash_checks.check_failing_checks_expected(self.ctx(self.proof(
            expected_failures=["lemma_f"], missing_expected=["lemma_f"])))
        self.assertEqual(c["status"], "fail")
        self.assertIn("expected failing function(s) did not fail: lemma_f", c["detail"][0])

    def test_error_count_that_was_not_located_fails(self):
        c = dash_checks.check_failing_checks_expected(self.ctx(self.proof(
            errors=2, failing=["a"], expected_failures=["a"], located_matches_errors=False)))
        self.assertEqual(c["status"], "fail")
        self.assertIn("Verus reported 2 error(s) but 1 failing function(s)", c["detail"][0])

    def test_expected_name_missing_from_docs_warns(self):
        p = self.proof(errors=1, failing=["lemma_g"], expected_failures=["lemma_g"])
        c = dash_checks.check_failing_checks_expected(self.ctx(p))
        self.assertEqual(c["status"], "warn")
        self.assertIn("lemma_g is not named in the targets doc", c["detail"][0])
        self.assertEqual(dash_checks.check_failing_checks_expected(
            self.ctx(p, targets_doc_text="has lemma_g"))["status"], "ok")

    def test_intentional_failure_alone_is_ok(self):
        p = self.proof(errors=1, failing=["lemma_f"], expected_failures=["lemma_f"])
        self.assertEqual(dash_checks.check_failing_checks_expected(self.ctx(p))["status"], "ok")

    def test_stale_proof_fails(self):
        c = dash_checks.check_no_stale_proofs(self.ctx(self.proof(stale=True)))
        self.assertEqual(c["status"], "fail")
        self.assertIn("p/t01.rs changed while it was being checked", c["detail"][0])
        self.assertEqual(dash_checks.check_no_stale_proofs(self.ctx(self.proof()))["status"], "ok")

    def test_results_equal_docs(self):
        c = dash_checks.check_results_equal_docs(self.ctx(
            self.proof(docs_match=False, docs_result_line="verification results:: 2 verified, 0 errors"),
            self.proof(target="T02", docs_match=None), doc_proofs={"T09": {}}))
        self.assertEqual(c["status"], "warn")
        self.assertEqual(len(c["detail"]), 3, c["detail"])
        self.assertIn("T09: the Proofs written table has a row but no proof file was run", c["detail"][2])

    def test_hard_checks_are_the_two_proof_checks(self):
        self.assertEqual(dash_checks.HARD_CHECKS, ("failing-checks-expected", "no-stale-proofs"))

    def test_ids_unique_reports_duplicates_and_cross_use(self):
        ctx = self.ctx(targets=[{"id": "T01"}, {"id": "T01"}],
                       reg={"threats": [{"id": "T01"}], "assets": []})
        c = dash_checks.check_ids_unique(ctx)
        self.assertEqual(c["status"], "fail")
        self.assertIn("target id T01 appears 2 times", c["detail"])
        self.assertTrue(any("used for a target and a threat" in d for d in c["detail"]))

    def test_scores_in_the_profile_are_reported(self):
        ctx = self.ctx(profile={"targets": [{"id": "T01", "score": 3}]}, ranked={})
        c = dash_checks.check_scores_match_docs(ctx)
        self.assertEqual(c["status"], "warn")
        self.assertIn("profile target T01 carries score", c["detail"][0])

    def test_verus_version_pin(self):
        ctx = self.ctx(profile={"toolchain": {"verus_version": "1.0"}}, verus={"version": "2.0"})
        self.assertEqual(dash_checks.check_verus_version(ctx)["status"], "warn")
        ctx["verus"] = {"version": "1.0"}
        self.assertEqual(dash_checks.check_verus_version(ctx)["status"], "ok")
        self.assertEqual(dash_checks.check_verus_version(self.ctx(verus={}))["status"], "warn")


class RelationChecksTest(unittest.TestCase):
    """tag-vs-target and threat-links-agree look at claim links only."""

    def ctx(self, relation):
        links = [{"target": "T01", "threat": "TM-MPL-001", "relation": relation}]
        return {
            "register": {"threats": [{"id": "TM-MPL-001", "components": ["lib-a::other"]}]},
            "reg": {"reg_links": links},
            "targets": [{"id": "T01", "threats": [],
                         "parts": [{"label": "a", "components": ["lib-a::gate"]}]}],
            "nodes": {"lib-a::gate": {"kind": "module"}},
            "recs": {"T01": {"yaml_id": "VR-2026-T01"}},
            "threat_doc": "docs/tm.md",
        }

    def test_tag_vs_target_skips_non_covers(self):
        self.assertEqual(dash_checks.check_tag_vs_target(self.ctx("related"))["status"], "ok")
        self.assertEqual(dash_checks.check_tag_vs_target(self.ctx("limits"))["status"], "ok")
        warn = dash_checks.check_tag_vs_target(self.ctx("covers"))
        self.assertEqual(warn["status"], "warn")
        self.assertIn("TM-MPL-001 -> T01 (a): part lives in lib-a::gate", warn["detail"][0])

    def test_threat_links_agree_skips_related(self):
        self.assertEqual(dash_checks.check_threat_links_agree(self.ctx("related"))["status"], "ok")
        warn = dash_checks.check_threat_links_agree(self.ctx("covers"))
        self.assertEqual(warn["status"], "warn")
        self.assertIn("T01: register lists TM-MPL-001", warn["detail"][0])


def clean_files():
    """The fixture without the entries that make a check fail, and with consistent docs."""
    files = {k: v for k, v in FILES.items() if k not in ("reg.yaml", "comp.yaml", "desc.yaml")
             and not k.startswith("diagrams/")}
    files["profile.yaml"] = re.sub(r"^.*ghost.*\n", "", files["profile.yaml"], flags=re.M)
    return files


def run_main(args):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
        code = gen_dashboard.main(args)
    return code, err.getvalue()


class MainWriteTest(unittest.TestCase):
    """main(): what is written for a `fail` check, a hard failure and --no-verify."""

    def test_fail_check_writes_nothing(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as b, fake_verus_env(b):
            write_fixture(d, FILES)
            out = [os.path.join(d, "notes", "s.json"), os.path.join(d, "notes", "p.html")]
            code, err = run_main(["--repo", d, "--profile", "profile.yaml",
                                  "--out-json", out[0], "--out-html", out[1]])
            self.assertEqual(code, 1)
            self.assertIn("nothing written", err)
            self.assertFalse(any(os.path.exists(p) for p in out))

    def test_unexpected_failing_check_is_exit_2_and_writes_nothing(self):
        files = clean_files()
        files["cards.json"] = json.dumps(dict(CARDS, proofs={
            "T01": CARDS["proofs"]["T01"], "T02": {"hypotheses": [], "expected_failures": []}}))
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as b, fake_verus_env(b):
            write_fixture(d, files)
            out = [os.path.join(d, "notes", "s.json"), os.path.join(d, "notes", "p.html")]
            code, err = run_main(["--repo", d, "--profile", "profile.yaml",
                                  "--out-json", out[0], "--out-html", out[1]])
            self.assertEqual(code, 2)
            self.assertIn("1 check(s) failed", err)
            self.assertFalse(any(os.path.exists(p) for p in out))

    def test_proof_file_with_no_result_line_is_exit_2(self):
        files = clean_files()
        files["proofs/t05_noresult.rs"] = PROOF_SRC["t05_noresult.rs"]
        files["profile.yaml"] = files["profile.yaml"].replace(
            "- {file: t02_two.rs, target: T02}", "- {file: t02_two.rs, target: T02}\n"
            "            - {file: t05_noresult.rs, target: T05}")
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as b, fake_verus_env(b):
            write_fixture(d, files)
            code, err = run_main(["--repo", d, "--profile", "profile.yaml", "--out-json", "n/s.json",
                                  "--out-html", "n/p.html"])
            self.assertEqual(code, 2)
            self.assertIn("proof run or doc failure", err)
            self.assertFalse(os.path.exists(os.path.join(d, "n", "s.json")))

    def test_no_verify_refuses_profile_outputs(self):
        with tempfile.TemporaryDirectory() as d:
            write_fixture(d, clean_files())
            committed = [os.path.join(d, "out", "status.json"), os.path.join(d, "out", "page.html")]
            code, err = run_main(["--repo", d, "--profile", "profile.yaml", "--no-verify"])
            self.assertEqual(code, 2)
            self.assertIn("--write-default-outputs", err)
            self.assertFalse(any(os.path.exists(p) for p in committed))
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
            with open(os.path.join(d, "notes", "s.json")) as f:
                status = json.load(f)
            self.assertEqual(status["models"]["available"], False)
            self.assertEqual(status["proofs"], [])
            self.assertFalse(os.path.exists(os.path.join(d, "out", "status.json")))
            code, _ = run_main(["--repo", d, "--profile", "profile.yaml", "--no-verify",
                                "--write-default-outputs"])
            self.assertEqual(code, 0)
            self.assertTrue(os.path.exists(os.path.join(d, "out", "status.json")))

    def test_full_run_writes_json_and_page_and_is_deterministic(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as b, fake_verus_env(b):
            write_fixture(d, clean_files())
            outs = []
            for n in ("one", "two"):
                code, err = run_main(["--repo", d, "--profile", "profile.yaml",
                                      "--out-json", f"{n}/s.json", "--out-html", f"{n}/p.html"])
                self.assertEqual(code, 0, err)
                with open(os.path.join(d, n, "s.json")) as f:
                    status = json.load(f)
                status.pop("generated")
                outs.append(status)
            self.assertEqual(outs[0], outs[1])
            with open(os.path.join(d, "one", "p.html"), encoding="utf-8") as f:
                page = f.read()
            self.assertIn("T02", page)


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

    def test_missing_cards_is_a_hard_failure(self):
        files = clean_files()
        del files["cards.json"]
        with tempfile.TemporaryDirectory() as d:
            write_fixture(d, files)
            with self.assertRaises(dash_mpl.DocError):
                gen_dashboard.build(d, "profile.yaml", True, log=lambda *_: None)

    def test_no_binary_makes_the_proofs_unavailable(self):
        with tempfile.TemporaryDirectory() as d:
            write_fixture(d, clean_files())
            with mock.patch("dash_mpl.find_verus", return_value=None):
                status, _, _ = gen_dashboard.build(d, "profile.yaml", False, log=lambda *_: None)
        self.assertFalse(status["models"]["available"])
        self.assertIn("Verus binary not found", status["models"]["reason"])
        self.assertEqual(status["proofs"], [])


if __name__ == "__main__":
    unittest.main()
