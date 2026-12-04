#!/usr/bin/env python3
"""Verification dashboard generator.

Reads the library profile (and the files it names), runs the profile's verify
commands for live counts, runs the drift checks, and writes the status JSON
(schema v2) and the HTML page. Every library fact comes from the profile or
the files it names. YAML is loaded with yaml.safe_load only.

Exit status: 0 ok (warn checks allowed), 1 a `fail` check (nothing written),
2 a hard failure, nothing written: a count failure (missing result line or
non-zero errors), a vendored Mermaid checksum mismatch, the renderer's
offline guard, or --no-verify aimed at the profile's output paths without
--write-default-outputs.

Run with the venv next to this file:
  .venv/bin/python gen_dashboard.py [--no-verify --out-json J --out-html H] [--repo R] [--profile P]
"""
import argparse
import datetime
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import yaml  # noqa: E402

import dash_checks  # noqa: E402
import dash_counts  # noqa: E402
import dash_oracle  # noqa: E402
import dash_render  # noqa: E402
import dash_sources as ds  # noqa: E402
import dash_yaml  # noqa: E402

VERSION = "1"
SCHEMA_VERSION = 2
DEFAULT_PROFILE = ".kiro/verification-profile/verification-profile.yaml"


def git(repo, *args):
    p = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True)
    return p.stdout.strip() if p.returncode == 0 else None


def maintained_doc(profile, keyword):
    for m in ((profile.get("artifacts") or {}).get("maintained") or []):
        if keyword in (m.get("role") or "").lower():
            return m.get("path")
    return None


def read_optional(reader, rel, role):
    if rel and reader.exists(rel):
        return reader.read_text(rel, role)
    return None


def build(repo, profile_rel, no_verify, log=print):
    reader = ds.Reader(repo)
    profile = yaml.safe_load(reader.read_text(profile_rel, "profile"))
    artifacts = profile.get("artifacts") or {}
    dash = artifacts.get("dashboard") or {}
    ids = profile.get("ids") or {}

    counts, models = dash_counts.run_counts(profile, repo, no_verify=no_verify, log=log)

    # Recommendations YAML (metadata only).
    recs_doc = maintained_doc(profile, "recommendations")
    recs, rec_errors = {}, []
    if recs_doc and reader.exists(recs_doc):
        reader.read_text(recs_doc, "recommendations")
        recs, rec_errors = dash_yaml.load_recommendations(
            reader.abspath(recs_doc), ids.get("yaml_id_format"), ids.get("target_format"))

    # Status oracle and TCB rows.
    oracle_doc, section = dash_oracle.oracle_location(artifacts.get("status_oracle"))
    oracle_text = read_optional(reader, oracle_doc, "status_oracle")
    oracle_rows = dash_oracle.parse_oracle(oracle_text, section) if oracle_text and section else {}
    status_source = f"{oracle_doc} section {section} (parts and labels from profile targets[].parts)"
    tcb_doc, tcb_title = dash_oracle.tcb_location((profile.get("tcb") or {}).get("doc_section"))
    tcb_text = oracle_text if tcb_doc == oracle_doc else read_optional(reader, tcb_doc, "status_oracle")
    tcb = (dash_oracle.read_tcb(tcb_text, tcb_title, f"{tcb_doc}, {tcb_title}")
           if tcb_text and tcb_title else [])

    targets, oracle_mismatches = dash_oracle.build_targets(profile, recs, oracle_rows, tcb, status_source)
    if not oracle_rows:
        oracle_mismatches.insert(0, f"status oracle {artifacts.get('status_oracle')!r}: no rows read")
    targets_by_id = {t["id"]: t for t in targets}

    # Structured sources.
    source_status = {}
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
        profile, comp_yaml, reader, dash.get("module_files"), tcb, problems)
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
    reg = ds.process_register(register, profile, targets_by_id, recs, threat_doc)
    threat_coverage = ds.apply_threat_coverage(reg["threats"], register, nodes,
                                               (profile.get("library") or {}).get("short_name"))
    for th in reg["threats"]:
        for c in th["components"]:
            if c in nodes and th["id"] not in nodes[c]["threats"]:
                nodes[c]["threats"].append(th["id"])
    for a in reg["assets"]:
        for c in a["components"]:
            if c in nodes and a["id"] not in nodes[c]["assets"]:
                nodes[c]["assets"].append(a["id"])
    trust_boundaries = ds.build_trust_boundaries(profile, register, tb_comp, nodes)

    # Diagrams (structure only in the sources).
    gate_tokens = {tok for g in profile.get("typestate_gates") or [] for tok in ds.as_list(g.get("tokens"))}
    for _, text in diagram_texts.values():
        gate_tokens |= {g["token"] for g in ds.mermaid_gates(text)}
    diagrams = {}
    for key, (rel, text) in diagram_texts.items():
        node_list, unknown = ds.classify_nodes(
            ds.mermaid_nodes(text), nodes, [b["id"] for b in trust_boundaries],
            list(targets_by_id), gate_tokens)
        diagrams[key] = {"source": rel, "sha256": reader.entry(rel)["sha256"], "mermaid": text,
                         "nodes": node_list, "gates": ds.mermaid_gates(text),
                         "check": {"status": "ok", "missing": [], "unknown": unknown}}
    # Per-crate module diagrams are keyed modules_<crate>; gate nodes get level
    # classes from the status data (the sources hold structure only).
    diagrams = ds.rekey_module_diagrams(diagrams, nodes)
    ds.add_level_classes(diagrams, targets_by_id)

    # Plain-language target descriptions.
    if descs is not None:
        for d in ds.entries_with_ids(descs.get("descriptions")):
            if d["id"] in targets_by_id:
                targets_by_id[d["id"]]["description"] = {"protects": d.get("protects"),
                                                         "proven": d.get("proven")}

    ctx = {
        "profile": profile, "reader": reader, "targets": targets, "recs": recs,
        "register": register, "reg": reg, "components_yaml": comp_yaml, "nodes": nodes,
        "mod_decls": mod_decls, "direct_uses": direct_uses, "diagrams": diagrams,
        "source_status": source_status, "threat_doc": threat_doc,
        "threat_doc_text": threat_doc_text, "oracle_mismatches": oracle_mismatches,
        "status_source_doc": f"{oracle_doc} section {section}",
        "profile_component_ids": profile_component_ids,
    }
    checks = dash_checks.run_checks(ctx)
    extra = problems + rec_errors
    if extra:
        checks.append(dash_checks.warn_if("generator-notes", extra))

    sha = git(repo, "rev-parse", "--short", "HEAD")
    dirty = bool(git(repo, "status", "--porcelain"))
    note = ("Counts were not run (--no-verify); no number is shown." if no_verify else
            "Counts are a snapshot of one live run at generation time (cache busted); "
            "re-run the commands for current numbers.")
    if dirty:
        note += " Working tree had uncommitted changes."

    for n in nodes.values():
        n.pop("explicit_trusts", None)
    status = {
        "schema_version": SCHEMA_VERSION,
        "generated": datetime.datetime.now().isoformat(timespec="seconds"),
        "toolkit_version": VERSION,
        "profile": (profile.get("library") or {}).get("short_name"),
        "repo_sha": sha,
        "snapshot_note": note,
        "counts": counts,
        "models": models,
        "levels": {k: v[0] for k, v in dash_oracle.LEVELS.items()},
        "level_colors": {k: v[1] for k, v in dash_oracle.LEVELS.items()},
        "targets": targets,
        "tcb": tcb,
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
    }
    return status, dash, ctx


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--repo", help="repository root (default: git toplevel of the current directory)")
    ap.add_argument("--profile", default=DEFAULT_PROFILE, help="profile path relative to the repo")
    ap.add_argument("--no-verify", action="store_true",
                    help="skip the verify commands; counts are marked unavailable")
    ap.add_argument("--out-json", help="output JSON path (default: profile artifacts.dashboard.output_json)")
    ap.add_argument("--out-html", help="output HTML path (default: profile artifacts.dashboard.output_html)")
    ap.add_argument("--write-default-outputs", action="store_true",
                    help="with --no-verify, allow writing the profile's output paths (a build with no counts)")
    args = ap.parse_args(argv)

    repo = args.repo or git(os.getcwd(), "rev-parse", "--show-toplevel")
    if not repo:
        print("error: not in a git repository; pass --repo", file=sys.stderr)
        return 2
    repo = os.path.abspath(repo)
    try:
        status, dash, _ = build(repo, args.profile, args.no_verify)
    except dash_counts.CountError as e:
        print(f"error: count failure, nothing written: {e}", file=sys.stderr)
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
        print("error: --no-verify has no counts and would overwrite the profile's output files "
              "(artifacts.dashboard.output_json/output_html); pass --out-json/--out-html "
              "elsewhere (for example into artifacts.task_notes_dir), or --write-default-outputs; "
              "nothing written", file=sys.stderr)
        return 2

    print_summary(status)
    fails = [c for c in status["checks"] if c["status"] == "fail"]
    if fails:
        print(f"error: {len(fails)} check(s) failed, nothing written", file=sys.stderr)
        return 1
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
    for c in status["counts"]:
        val = (f"{c['verified']}/{c['errors']}" if c.get("available", True) else f"unavailable ({c['reason']})")
        print(f"count {c['crate']} [{c['feature_args'] or 'default'}]: {val}")
    m = status["models"]
    print("models:", f"{m['verified']}/{m['errors']} over {m['files']} files" if m.get("available", True)
          else f"unavailable ({m['reason']})")
    for c in status["checks"]:
        print(f"check {c['id']}: {c['status']}" + (f" ({len(c['detail'])} detail)" if c["detail"] else ""))
        if c["status"] != "ok":
            for d in c["detail"]:
                print(f"  {c['status'].upper()} {d}")


if __name__ == "__main__":
    sys.exit(main())
