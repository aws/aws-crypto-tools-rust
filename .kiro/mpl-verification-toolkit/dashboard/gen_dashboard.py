#!/usr/bin/env python3
"""Verification dashboard generator for the MPL (copied from the ESDK generator).

Reads the library profile (and the files it names), runs Verus once on each
proof file the profile lists, runs the drift checks, and writes the status JSON
(schema v3: v2 plus MPL additions) and the HTML page. Every library fact comes
from the profile or the files it names. YAML is loaded with yaml.safe_load only.
No network access at any step.

Exit status: 0 ok (warn checks allowed), 1 a `fail` check (nothing written),
2 a hard failure, nothing written: a proof file with no Verus result line or
not found, a failing check that is not expected or an expected one that did not
fail (failing-checks-expected), a proof file that changed during the run
(no-stale-proofs), a vendored Mermaid checksum mismatch, the renderer's offline
guard, a card file that does not match the ladder, or --no-verify aimed at the
profile's output paths without --write-default-outputs.

An intentional failing check is not an error: the cards list which functions are
expected to fail, and the page shows each one with its explanation.

Run with the venv next to this file, from the repo root:
  .venv/bin/python gen_dashboard.py [--no-verify --out-json J --out-html H] [--repo R] [--profile P]
"""
import argparse
import datetime
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import yaml  # noqa: E402

import dash_checks  # noqa: E402
import dash_counts  # noqa: E402
import dash_mpl  # noqa: E402
import dash_oracle  # noqa: E402
import dash_render  # noqa: E402
import dash_sources as ds  # noqa: E402
import dash_yaml  # noqa: E402

VERSION = "1"
SCHEMA_VERSION = 3
DEFAULT_PROFILE = ".kiro/mpl-verification-profile/verification-profile.yaml"
NONDETERMINISTIC_FIELDS = ["generated"]


def git(repo, *args):
    p = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True)
    return p.stdout.strip() if p.returncode == 0 else None


def maintained_docs(profile, keyword):
    return [m.get("path") for m in ((profile.get("artifacts") or {}).get("maintained") or [])
            if keyword in (m.get("role") or "").lower() and m.get("path")]


def maintained_doc(profile, keyword):
    found = maintained_docs(profile, keyword)
    return found[0] if found else None


def first_path(text):
    """The doc path at the start of a profile text like 'docs/x.md section 1 (...)'."""
    parts = (text or "").strip().split()
    return parts[0] if parts else None


def read_optional(reader, rel, role):
    if rel and reader.exists(rel):
        return reader.read_text(rel, role)
    return None


def target_for_file(entry):
    """Target id of a profile models.files[] entry: its `target`, else the file name prefix."""
    if entry.get("target"):
        return str(entry["target"])
    m = re.match(r"^([tc]\d{2})_", os.path.basename(entry.get("file") or ""))
    return m.group(1).upper() if m else None


def tracked_changes(repo, ignore):
    """Tracked files with uncommitted changes, without the generator's own outputs."""
    # No strip() on the whole output: the first status line may start with a space.
    p = subprocess.run(["git", "-C", repo, "status", "--porcelain", "--untracked-files=no"],
                       capture_output=True, text=True)
    out = p.stdout if p.returncode == 0 else ""
    paths = [line[3:].strip() for line in out.splitlines() if line.strip()]
    return sorted(p for p in paths if os.path.normpath(p) not in ignore)


def run_models(profile, repo, cards, doc_proofs, no_verify, log):
    """(records[], models{}, verus{}) for the profile's models.files[]."""
    models_prof = profile.get("models") or {}
    cmd = models_prof.get("verify_cmd") or ""
    if no_verify:
        return [], dash_mpl.unavailable_models("skipped (--no-verify)", cmd), {}
    binary = dash_mpl.find_verus(profile)
    if binary is None:
        return [], dash_mpl.unavailable_models(
            "Verus binary not found (set VERUS_BIN or toolchain.verus_binary)", cmd), {}
    version, platform = dash_mpl.verus_version(binary)
    base = (models_prof.get("path") or "").rstrip("/")
    entries = []
    for f in models_prof.get("files") or []:
        tid = target_for_file(f)
        entries.append({"target": tid, "file": f"{base}/{f['file']}" if base else f["file"],
                        "expected": ((cards.get("proofs") or {}).get(tid) or {}).get("expected_failures") or [],
                        "doc_row": doc_proofs.get(tid)})
    try:
        records = dash_mpl.run_proofs(binary, repo, entries, log=log)
    except dash_counts.ToolMissing as e:
        return [], dash_mpl.unavailable_models(str(e), cmd), {}
    return (records, dash_mpl.models_summary(records, cmd, version, platform),
            {"version": version, "platform": platform})


def build(repo, profile_rel, no_verify, log=print):
    reader = ds.Reader(repo)
    profile = yaml.safe_load(reader.read_text(profile_rel, "profile"))
    artifacts = profile.get("artifacts") or {}
    dash = artifacts.get("dashboard") or {}
    ids = profile.get("ids") or {}

    # Plain-language cards: ladder labels, expected failing checks, descriptions.
    source_status = {}
    cards_text = read_optional(reader, dash.get("plain_cards"), "plain_cards")
    if cards_text is None:
        raise dash_mpl.DocError(f"plain-language cards not found: {dash.get('plain_cards')!r} "
                                "(profile artifacts.dashboard.plain_cards)")
    cards = dash_mpl.load_cards(cards_text)
    levels, level_colors, level_meanings = dash_oracle.levels_from_cards(cards)

    # Recommendations YAML (metadata only), one or more docs.
    rec_docs = [d for d in maintained_docs(profile, "recommendations") if reader.exists(d)]
    for d in rec_docs:
        reader.read_text(d, "recommendations")
    recs, rec_errors = {}, []
    if rec_docs:
        recs, rec_errors = dash_yaml.load_recommendations(
            [reader.abspath(d) for d in rec_docs], ids.get("yaml_id_format"), ids.get("target_format"))

    # The targets doc: section 1 ranked table and the Proofs written table.
    targets_doc = first_path(artifacts.get("status_oracle"))
    targets_text = read_optional(reader, targets_doc, "status_oracle")
    ranked, retired, doc_proofs = {}, {}, {}
    if targets_text:
        ranked, retired = dash_mpl.parse_ranked(targets_text)
        doc_proofs = dash_mpl.parse_proofs_written(targets_text)
    status_source = f"{targets_doc} section 1 and Proofs written (parts and levels from profile targets[].parts)"

    # Bugs and the mutation-check lines.
    bug_text = read_optional(reader, dash.get("bug_index"), "bug_index")
    bugs = dash_mpl.parse_bugs(bug_text) if bug_text else []
    readme_text = read_optional(reader, dash.get("verus_readme"), "verus_readme")
    mutations = dash_mpl.parse_mutation_lines(readme_text) if readme_text else {}

    # Verus runs: one per proof file, now. No count is ever read from a doc.
    proofs, models, verus = run_models(profile, repo, cards, doc_proofs, no_verify, log)
    proofs_by_target = {p["target"]: p for p in proofs}

    targets, level_mismatches = dash_oracle.build_targets(
        profile, recs, ranked, doc_proofs, proofs_by_target, status_source, mutations)
    if not ranked:
        level_mismatches.insert(0, f"status source {artifacts.get('status_oracle')!r}: no ranked rows read")
    targets_by_id = {t["id"]: t for t in targets}
    for t in targets:
        t["bugs"] = [b["id"] for b in bugs if t["id"] in b["targets"]]

    # Structured sources.
    register, source_status["threat_register"] = ds.load_yaml_source(
        reader, dash.get("threat_register"), "threat_register")
    comp_yaml, source_status["components"] = ds.load_yaml_source(
        reader, dash.get("components"), "components")
    descs, source_status["target_descriptions"] = ds.load_yaml_source(
        reader, dash.get("target_descriptions"), "target_descriptions")
    diagram_texts, source_status["diagrams"] = ds.load_diagrams(reader, dash.get("diagrams_dir"))
    if register is not None:
        entry = reader.entry(dash.get("threat_register"))
        if entry is not None:
            entry["baseline"] = register.get("baseline")

    # Component tree.
    problems = []
    nodes, roots, mod_decls, aliases, direct_uses = ds.build_components(
        profile, comp_yaml, reader, dash.get("module_files"), problems)
    tb_comp = ds.attach_boundaries(profile, nodes, roots)
    for t in targets:
        for p in t["parts"]:
            p["components"] = ds.where_components(p["where"], roots, nodes, aliases)
            for c in p["components"]:
                if c not in t["components"]:
                    t["components"].append(c)
                if c in nodes:
                    nodes[c]["targets"].append({"target": t["id"], "part": p["label"], "level": p["level"]})
    profile_component_ids = {c.get("name"): ds.path_to_component(c.get("path"), roots, nodes)
                             for c in profile.get("components") or []}

    # Threat register.
    threat_doc = maintained_doc(profile, "threat")
    threat_doc_text = read_optional(reader, threat_doc, "threat_model")
    reg = ds.process_register(register, profile, targets_by_id, recs, threat_doc, levels)
    threat_coverage = ds.apply_threat_coverage(reg["threats"], register, nodes,
                                               (profile.get("library") or {}).get("short_name"), levels)
    for th in reg["threats"]:
        for c in th["components"]:
            if c in nodes and th["id"] not in nodes[c]["threats"]:
                nodes[c]["threats"].append(th["id"])
    for a in reg["assets"]:
        for c in a["components"]:
            if c in nodes and a["id"] not in nodes[c]["assets"]:
                nodes[c]["assets"].append(a["id"])
    trust_boundaries = ds.build_trust_boundaries(profile, register, tb_comp, nodes)
    bug_map = dash_mpl.parse_bug_threat_mapping(threat_doc_text) if threat_doc_text else {}

    # Diagrams (structure only in the sources). The MPL has no typestate gates.
    diagrams = {}
    for key, (rel, text) in diagram_texts.items():
        node_list, unknown = ds.classify_nodes(
            ds.mermaid_nodes(text), nodes, [b["id"] for b in trust_boundaries],
            list(targets_by_id), set())
        diagrams[key] = {"source": rel, "sha256": reader.entry(rel)["sha256"], "mermaid": text,
                         "derived_from": derived_line(text), "nodes": node_list, "gates": [],
                         "check": {"status": "ok", "missing": [], "unknown": unknown}}
    diagrams = ds.rekey_module_diagrams(diagrams, nodes)
    ds.add_level_classes(diagrams, targets_by_id, level_colors)

    # Plain-language target descriptions (fields copied from the cards by the profile).
    if descs is not None:
        for d in ds.entries_with_ids(descs.get("descriptions")):
            if d["id"] in targets_by_id:
                targets_by_id[d["id"]]["description"] = {f: d.get(f) for f in dash_checks.DESCRIPTION_FIELDS}

    # Proof records for the page: hypotheses and explanations come from the cards.
    for p in proofs:
        card = (cards.get("proofs") or {}).get(p["target"]) or {}
        hyp = cards.get("hypotheses") or {}
        p["hypotheses"] = [{"name": h, "kind": (hyp.get(h) or {}).get("kind"),
                            "text": (hyp.get(h) or {}).get("text")} for h in card.get("hypotheses") or []]
        p["failure_explanation"] = card.get("failure_explanation")
        p["result_clause"] = card.get("result_clause")
        p["mutation_line"] = mutations.get(p["target"])
        p["sha12"] = p["sha256"][:12]
        t = targets_by_id.get(p["target"])
        if t is not None:
            t["proof"] = {k: p[k] for k in ("file", "result_line", "verified", "errors", "failing")}

    scope_statement = None
    scope_text = read_optional(reader, dash.get("scope_source"), "scope_source")
    if scope_text:
        scope_statement = (json.loads(scope_text) or {}).get("scope_statement")

    ctx = {
        "profile": profile, "reader": reader, "targets": targets, "recs": recs,
        "register": register, "reg": reg, "components_yaml": comp_yaml, "nodes": nodes,
        "mod_decls": mod_decls, "direct_uses": direct_uses, "diagrams": diagrams,
        "source_status": source_status, "threat_doc": threat_doc,
        "threat_doc_text": threat_doc_text, "level_mismatches": level_mismatches,
        "status_source_doc": f"{targets_doc} section 1",
        "profile_component_ids": profile_component_ids,
        "proofs": proofs, "doc_proofs": doc_proofs, "ranked": ranked, "descs": descs, "cards": cards,
        "bugs": bugs, "bug_map": bug_map, "verus": verus, "targets_doc_text": targets_text,
    }
    checks = dash_checks.run_checks(ctx)
    extra = problems + rec_errors
    if scope_statement is None:
        extra.append("scope statement not found (profile artifacts.dashboard.scope_source, key scope_statement)")
    if extra:
        checks.append(dash_checks.warn_if("generator-notes", extra))

    sha = git(repo, "rev-parse", "--short", "HEAD")
    outputs = {os.path.normpath(p) for p in (dash.get("output_json"), dash.get("output_html")) if p}
    changed = tracked_changes(repo, outputs)
    note = ("Proof results were not run (--no-verify); no number is shown." if no_verify else
            "Proof results are a snapshot of one Verus run per proof file at generation time; "
            "re-run the commands for current numbers.")
    if changed:
        note += " Tracked files with uncommitted changes: " + ", ".join(changed) + "."

    for n in nodes.values():
        n.pop("explicit_trusts", None)
    status = {
        "schema_version": SCHEMA_VERSION,
        "generated": datetime.datetime.now().isoformat(timespec="seconds"),
        "declared_nondeterministic_fields": list(NONDETERMINISTIC_FIELDS),
        "toolkit_version": VERSION,
        "profile": (profile.get("library") or {}).get("short_name"),
        "repo_sha": sha,
        "snapshot_note": note,
        "scope_statement": scope_statement,
        "counts": [],
        "models": models,
        "verus": verus,
        "levels": levels,
        "level_colors": level_colors,
        "level_meanings": level_meanings,
        "level_counts": level_counts(targets),
        "summary": summarize(targets, reg["threats"], threat_coverage, bugs, proofs, retired),
        "targets": targets,
        "retired_targets": cards.get("retired") or {},
        "proofs": proofs,
        "bugs": bug_rows(bugs, cards),
        "packaging_decisions": [{"id": d.get("id"), "status": d.get("status")}
                                for d in profile.get("packaging_decisions") or []],
        "sources": reader.sources,
        "source_status": source_status,
        "checks": checks,
        "components": list(nodes.values()),
        "trust_boundaries": trust_boundaries,
        "diagrams": diagrams,
        "assets": reg["assets"],
        "adversary_models": reg["adversary_models"],
        "threat_actors": reg["threat_actors"],
        "attack_trees": reg["attack_trees"],
        "threats": reg["threats"],
        "threat_coverage": threat_coverage,
        "residual_risks": reg["residual_risks"],
        "glossary": cards.get("glossary") or [],
        "evidence_labels": cards.get("evidence_labels") or {},
        "page_rules": cards.get("page_rules") or [],
    }
    return status, dash, ctx


def derived_line(text):
    """The first `%% derived:` comment of a diagram source (shown under its title)."""
    for line in text.splitlines():
        m = re.match(r"^\s*%%\s*derived:\s*(.*)$", line)
        if m:
            return m.group(1).strip()
    return None


def level_counts(targets):
    """Targets per ladder level; every level is listed, so in_crate shows 0."""
    counts = {k: 0 for k in dash_oracle.LEVEL_KEYS}
    for t in targets:
        for p in t["parts"]:
            if p["level"] in counts:
                counts[p["level"]] += 1
    return counts


def bug_rows(bugs, cards):
    out = []
    for b in bugs:
        card = (cards.get("bugs") or {}).get(b["id"]) or {}
        row = dict(b)
        row["plain"] = card.get("plain")
        row["relation"] = card.get("relation")
        out.append(row)
    return out


def summarize(targets, threats, coverage, bugs, proofs, retired):
    by_risk = {}
    for th in threats:
        key = th.get("risk") or "unrated"
        by_risk[key] = by_risk.get(key, 0) + 1
    failing = [p for p in proofs if p["errors"]]
    return {
        "targets": {"total": len(targets),
                    "threat": sum(1 for t in targets if t["origin"] == "threat"),
                    "capability": sum(1 for t in targets if t["origin"] == "capability"),
                    "retired": sorted(retired)},
        "threats": {"total": len(threats), "by_risk": by_risk,
                    "coverage": {k: coverage.get(k, 0) for k in ds.COVERAGE}},
        "bugs": {"total": len(bugs), "open": sum(1 for b in bugs if b["open"]),
                 "fixed": sum(1 for b in bugs if not b["open"])},
        "proofs": {"run": len(proofs), "verified": sum(p["verified"] for p in proofs),
                   "intentional_failing_checks": sum(p["errors"] for p in failing),
                   "targets_with_failing_checks": sorted(p["target"] for p in failing)},
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--repo", help="repository root (default: git toplevel of the current directory)")
    ap.add_argument("--profile", default=DEFAULT_PROFILE, help="profile path relative to the repo")
    ap.add_argument("--no-verify", action="store_true",
                    help="skip the Verus runs; proof results are marked unavailable")
    ap.add_argument("--out-json", help="output JSON path (default: profile artifacts.dashboard.output_json)")
    ap.add_argument("--out-html", help="output HTML path (default: profile artifacts.dashboard.output_html)")
    ap.add_argument("--write-default-outputs", action="store_true",
                    help="with --no-verify, allow writing the profile's output paths (a build with no proof runs)")
    args = ap.parse_args(argv)

    repo = args.repo or git(os.getcwd(), "rev-parse", "--show-toplevel")
    if not repo:
        print("error: not in a git repository; pass --repo", file=sys.stderr)
        return 2
    repo = os.path.abspath(repo)
    try:
        status, dash, _ = build(repo, args.profile, args.no_verify)
    except (dash_counts.CountError, dash_mpl.DocError) as e:
        print(f"error: proof run or doc failure, nothing written: {e}", file=sys.stderr)
        return 2

    out_json = args.out_json or dash.get("output_json")
    out_html = args.out_html or dash.get("output_html")
    if not out_json or not out_html:
        print("error: no output paths (profile artifacts.dashboard.output_json/output_html)", file=sys.stderr)
        return 2

    def resolve(rel):
        return os.path.normpath(rel if os.path.isabs(rel) else os.path.join(repo, rel))

    committed = {resolve(p) for p in (dash.get("output_json"), dash.get("output_html")) if p}
    if args.no_verify and not args.write_default_outputs and \
            committed & {resolve(out_json), resolve(out_html)}:
        print("error: --no-verify has no proof results and would overwrite the profile's output files "
              "(artifacts.dashboard.output_json/output_html); pass --out-json/--out-html "
              "elsewhere (for example into artifacts.task_notes_dir), or --write-default-outputs; "
              "nothing written", file=sys.stderr)
        return 2

    print_summary(status)
    fails = [c for c in status["checks"] if c["status"] == "fail"]
    if fails:
        print(f"error: {len(fails)} check(s) failed, nothing written", file=sys.stderr)
        return 2 if any(c["id"] in dash_checks.HARD_CHECKS for c in fails) else 1
    try:
        page = dash_render.render_html(status)
    except dash_render.RenderError as e:
        print(f"error: render failed, nothing written: {e}", file=sys.stderr)
        return 2
    for rel, text in ((out_json, json.dumps(status, indent=2, ensure_ascii=False, sort_keys=False) + "\n"),
                      (out_html, page)):
        path = rel if os.path.isabs(rel) else os.path.join(repo, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        print("wrote", rel)
    return 0


def print_summary(status):
    m = status["models"]
    print("proofs:", f"{m['verified']} verified, {m['errors']} errors over {m['files']} files"
          if m.get("available", True) else f"unavailable ({m['reason']})")
    for p in status["proofs"]:
        print(f"proof {p['target']}: {p['result_line']}"
              + (f" (failing: {', '.join(p['failing'])})" if p["failing"] else ""))
    for c in status["checks"]:
        print(f"check {c['id']}: {c['status']}" + (f" ({len(c['detail'])} detail)" if c["detail"] else ""))
        if c["status"] != "ok":
            for d in c["detail"]:
                print(f"  {c['status'].upper()} {d}")


if __name__ == "__main__":
    sys.exit(main())
