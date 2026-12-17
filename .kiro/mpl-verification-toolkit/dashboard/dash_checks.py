"""Drift checks (design section 6.4). Each check returns
{id, status: ok|warn|fail, detail[]}. A `fail` stops the run: the generator
writes nothing and exits 1, or 2 for a check in HARD_CHECKS. A `warn` is shown
in the page's warning bar.

MPL changes against the ESDK copy: gate-tokens-in-code and direct-deps are
dropped (the MPL has no typestate gates and its boundary text has no
"reached only through" rule); levels-vs-oracle is levels-vs-run; the checks
results-equal-docs, failing-checks-expected, no-stale-proofs, ids-unique,
scores-match-docs, descriptions-match-cards, bugs-agree and verus-version are new.
"""
import re

from dash_sources import (NO_TARGET_CATEGORIES, as_list, crate_external, entries_with_ids,
                          external_only, is_claim_link, is_external_component, link_relation,
                          node_id, norm_path, related)

MD_ID_RE = re.compile(r"^(A\d+|TB\d+|TM-MPL-\d+|[STRIDE]\d+|RR\d+)$")
ATTACK_TREE_RE = re.compile(r"^###\s+Attack Tree\s+(\d+)\b")
# Headings of docs/mpl-threat-model.md whose tables carry the ids: "Assets",
# "Trust Boundaries" and "Threat Identification (STRIDE)". The residual risk rows
# have no unique ids, so that section is not read.
ID_SECTION_KEYWORDS = ("assets", "trust boundaries", "threat identification", "stride")
# A fail in one of these checks is a hard failure (exit 2), not a doc fix (exit 1).
HARD_CHECKS = ("failing-checks-expected", "no-stale-proofs")
DESCRIPTION_FIELDS = ("title", "area", "risk", "checks", "not_shown", "notes", "failure_explanation")


def result(cid, status, detail):
    return {"id": cid, "status": status, "detail": list(detail)}


def warn_if(cid, detail):
    return result(cid, "warn" if detail else "ok", detail)


def skipped(cid, why):
    return result(cid, "warn", [f"skipped: {why}"])


def natural_key(x):
    return [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", str(x))]


def fmt_ids(ids):
    ids = sorted(set(ids), key=natural_key)
    return ", ".join(ids) if ids else "none"


# ---------------------------------------------------------------- markdown ids

def markdown_ids(md_text):
    """Ids in the first cell of table rows under the id-carrying sections, plus
    `### Attack Tree N` headings as ATN. Returns (ids, section labels)."""
    ids, sections, inside = set(), [], False
    for line in md_text.splitlines():
        h2 = re.match(r"^##\s+(?:(\d+)\.\s*)?(.*)$", line)
        if h2 and not line.startswith("###"):
            title = h2.group(2).lower()
            inside = any(k in title for k in ID_SECTION_KEYWORDS)
            if inside:
                sections.append("§" + h2.group(1) if h2.group(1) else h2.group(2))
            continue
        at = ATTACK_TREE_RE.match(line)
        if at:
            ids.add("AT" + at.group(1))
            continue
        if inside and line.startswith("|"):
            cell = line.strip().strip("|").split("|")[0].strip().strip("*`").strip()
            if MD_ID_RE.match(cell):
                ids.add(cell)
    return ids, sections


def register_ids(reg, profile=None):
    ids = set()
    for tb in (profile or {}).get("trust_boundaries") or []:
        if isinstance(tb, dict) and tb.get("id") is not None:
            ids.add(str(tb["id"]))
    for key in ("assets", "threats", "residual_risks", "attack_trees"):
        for x in as_list(reg.get(key)):
            if isinstance(x, dict) and x.get("id") is not None:
                ids.add(str(x["id"]))
    for x in as_list(reg.get("trust_boundaries")):
        if isinstance(x, dict) and x.get("set", "threat_model") != "profile":
            ids.add(str(x.get("id")))
    return ids


def check_ids_markdown_register(ctx):
    cid = "ids-markdown-register"
    if ctx["register"] is None:
        return skipped(cid, "threat register missing")
    if ctx["threat_doc_text"] is None:
        return skipped(cid, f"threat model doc {ctx['threat_doc']} not read")
    md, sections = markdown_ids(ctx["threat_doc_text"])
    reg = register_ids(ctx["register"], ctx["profile"])
    detail = []
    only_md, only_reg = md - reg, reg - md
    where = f"{ctx['threat_doc']} {', '.join(sections)}"
    if only_md:
        detail.append(f"in {where} but not in the register: {fmt_ids(only_md)}")
    if only_reg:
        detail.append(f"in the register but not in {where}: {fmt_ids(only_reg)}")
    return warn_if(cid, detail)


# ---------------------------------------------------------------- baseline

def baseline_regex(pattern):
    """Profile marker pattern like '**Revised:** ... against `<sha>` (line 7)' ->
    (line prefix, regex for the sha)."""
    pat = re.sub(r"\s*\(line[^)]*\)\s*$", "", pattern or "")
    prefix, _, rest = pat.partition("...") if "..." in pat else ("", "", pat)
    before, _, after = rest.partition("<sha>")
    rx = re.compile(re.escape(before.strip()) + r"\s*([0-9a-f]{7,40})" + re.escape(after.strip()))
    return prefix.strip(), rx


def doc_baseline(md_text, pattern):
    prefix, rx = baseline_regex(pattern)
    for line in md_text.splitlines():
        if prefix and not line.startswith(prefix):
            continue
        found = rx.findall(line)
        if found:
            return found[-1]
    return None


def check_register_baseline(ctx):
    cid = "register-baseline"
    if ctx["register"] is None:
        return skipped(cid, "threat register missing")
    marker = next((m for m in ((ctx["profile"].get("artifacts") or {}).get("baseline_markers") or [])
                   if m.get("file") == ctx["threat_doc"]), None)
    if marker is None or ctx["threat_doc_text"] is None:
        return skipped(cid, f"no baseline marker for {ctx['threat_doc']} in profile artifacts.baseline_markers")
    doc_sha = doc_baseline(ctx["threat_doc_text"], marker.get("pattern"))
    reg_sha = str(ctx["register"].get("baseline") or "")
    if not doc_sha:
        return result(cid, "warn", [f"{ctx['threat_doc']}: no baseline found with pattern {marker.get('pattern')!r}"])
    if not reg_sha or not (doc_sha.startswith(reg_sha) or reg_sha.startswith(doc_sha)):
        return result(cid, "warn", [f"register baseline {reg_sha or '(none)'} vs {ctx['threat_doc']} "
                                    f"baseline {doc_sha}"])
    return result(cid, "ok", [])


# ---------------------------------------------------------------- links

def check_threat_links_agree(ctx):
    cid = "threat-links-agree"
    if ctx["register"] is None:
        return skipped(cid, "threat register missing")
    # `related` links are context, not a claim, so they are not compared.
    reg_links = [l for l in ctx["reg"]["reg_links"] if is_claim_link(l)]
    detail = []
    for t in ctx["targets"]:
        tid = t["id"]
        mine = [l for l in reg_links if l.get("target") == tid]
        reg_set = {str(l.get("threat")) for l in mine}
        rec = ctx["recs"].get(tid)
        if rec is None:
            if reg_set:
                detail.append(f"{tid}: register lists {fmt_ids(reg_set)}; the recommendations YAML "
                              f"has no block for {tid}")
            continue
        rec_set = set(t["threats"])
        if reg_set == rec_set:
            continue
        srcs = sorted({str(l.get("source")) for l in mine if l.get("source")})
        lead = f"{' / '.join(srcs)} / " if srcs else ""
        detail.append(f"{tid}: {lead}register lists {fmt_ids(reg_set)}; the recommendations YAML "
                      f"{rec.get('yaml_id', tid)} lists {fmt_ids(rec_set)}")
    return warn_if(cid, detail)


def check_link_targets_exist(ctx):
    cid = "link-targets-exist"
    if ctx["register"] is None:
        return skipped(cid, "threat register missing")
    ids = {t["id"] for t in ctx["targets"]}
    bad = [f"register link {l.get('threat')} -> {l.get('target')}: target not in profile targets[]"
           for l in ctx["reg"]["reg_links"] if l.get("target") not in ids]
    return result(cid, "fail" if bad else "ok", bad)


# ---------------------------------------------------------------- components

def check_components_exist(ctx):
    cid = "components-exist"
    paths = []
    for c in ctx["profile"].get("components") or []:
        paths.append((f"profile components[] {c.get('name')}", c.get("path")))
    for c in ctx["profile"].get("crates") or []:
        paths.append((f"profile crates[] {c.get('name')}", c.get("path")))
    cy = ctx["components_yaml"] or {}
    for key in ("components", "externals"):
        for c in entries_with_ids(cy.get(key)):
            if c.get("path"):
                paths.append((f"components.yaml {key} {c['id']}", c.get("path")))
    bad = [f"{who}: {p} does not exist" for who, p in paths
           if p and not ctx["reader"].exists(norm_path(p))]
    return result(cid, "fail" if bad else "ok", bad)


def check_modules_covered(ctx):
    cid = "modules-covered"
    cy = ctx["components_yaml"] or {}
    covered = {n["id"] for n in ctx["nodes"].values() if n["in_profile"]}
    covered |= {c["id"] for c in entries_with_ids(cy.get("components"))}
    covered |= {c["id"] for c in entries_with_ids(cy.get("no_spec"))}
    detail = [f"{d['file']}:{d['line']}: mod {d['id'].rsplit('::', 1)[-1]} ({d['id']}) is neither "
              f"a component nor in the no-spec list" for d in ctx["mod_decls"] if d["id"] not in covered]
    if ctx["components_yaml"] is None and detail:
        detail.insert(0, f"components source missing: {ctx['source_status']['components']['path']}")
    return warn_if(cid, detail)


def register_tags(reg):
    for key in ("assets", "threats", "adversary_models", "threat_actors", "attack_trees"):
        for x in as_list(reg.get(key)):
            if isinstance(x, dict):
                for tag in as_list(x.get("components")):
                    yield key, str(x.get("id")), str(tag)


def check_tags_known(ctx):
    cid = "tags-known"
    if ctx["register"] is None:
        return skipped(cid, "threat register missing")
    external_crates = [c.get("name") for c in ctx["profile"].get("crates") or []
                       if crate_external(c)]
    bad = []
    for key, item, tag in register_tags(ctx["register"]):
        if any(tag.startswith(f"{x}::") for x in external_crates):
            bad.append(f"{key} {item}: tag {tag} names a module of external crate "
                       f"{tag.split('::', 1)[0]} (tag the crate node only)")
        elif tag not in ctx["nodes"]:
            bad.append(f"{key} {item}: tag {tag} is not a known component id")
    return result(cid, "fail" if bad else "ok", bad)


def check_scope_vs_tags(ctx):
    """A threat's `scope` in the register vs its component tags. The tags decide
    the label; this reports a `scope` that says otherwise."""
    cid = "scope-vs-tags"
    if ctx["register"] is None:
        return skipped(cid, "threat register missing")
    nodes, detail = ctx["nodes"], []
    for t in as_list(ctx["register"].get("threats")):
        if not isinstance(t, dict) or t.get("scope") is None:
            continue
        tid, scope = str(t.get("id")), t.get("scope")
        tags = [str(c) for c in as_list(t.get("components"))]
        if scope == "out_of_scope" and not external_only(tags, nodes):
            inside = [c for c in tags if not is_external_component(c, nodes)]
            detail.append(f"{tid}: scope out_of_scope, but tagged with in-scope component(s) "
                          f"{', '.join(inside) or 'none (no tags)'}; not labelled outside")
        elif scope == "in_scope" and external_only(tags, nodes):
            detail.append(f"{tid}: scope in_scope, but every tag is external ({', '.join(tags)}); "
                          "not labelled outside")
        elif scope not in ("in_scope", "out_of_scope"):
            detail.append(f"{tid}: unknown scope value {scope!r} (in_scope or out_of_scope)")
    return warn_if(cid, detail)


def check_no_target_category(ctx):
    """The register's `no_target_category` / `no_target_reason` (design §8).
    Fail: an unknown category, or a threat with no `covers` link that is not
    outside the library and lacks a category or a reason. Warn: a category or
    reason on a threat that has a `covers` link, or a category on an outside
    threat (the outside label takes precedence); in both cases it is not shown."""
    cid = "no-target-category"
    if ctx["register"] is None:
        return skipped(cid, "threat register missing")
    bad, notes = [], []
    allowed = ", ".join(NO_TARGET_CATEGORIES)
    for th in ctx["reg"]["threats"]:
        tid, cat, reason = th["id"], th.get("no_target_category"), th.get("no_target_reason")
        has_reason = isinstance(reason, str) and reason.strip() != ""
        if cat is not None and cat not in NO_TARGET_CATEGORIES:
            bad.append(f"{tid}: no_target_category {cat!r} is not one of {allowed}")
            continue
        cov = th.get("coverage")
        if th.get("coverage_group") in ("covered", "partly", "no_proof"):
            if cat is not None or reason is not None:
                notes.append(f"{tid}: has a covers link, so its no_target_category/no_target_reason "
                             "is not shown; remove it")
        elif cov == "outside_scope":
            if cat is not None:
                notes.append(f"{tid}: every tag is external, so it is shown as outside the library; "
                             f"no_target_category {cat!r} is not shown")
        else:
            missing = [f for f, ok in (("no_target_category", cat is not None),
                                       ("no_target_reason", has_reason)) if not ok]
            if missing:
                bad.append(f"{tid}: no covers link and not outside the library; "
                           f"missing {' and '.join(missing)}")
    if bad:
        return result(cid, "fail", bad + notes)
    return warn_if(cid, notes)


def check_target_components(ctx):
    cid = "target-components"
    detail = [f"{t['id']} ({p['label'] or '-'}): where {p['where']!r} maps to no component"
              for t in ctx["targets"] for p in t["parts"] if not p["components"]]
    return warn_if(cid, detail)


def check_tag_vs_target(ctx):
    cid = "tag-vs-target"
    if ctx["register"] is None:
        return skipped(cid, "threat register missing")
    items = {}
    for key in ("threats", "attack_trees"):
        for x in as_list(ctx["register"].get(key)):
            if isinstance(x, dict):
                items[str(x.get("id"))] = [str(c) for c in as_list(x.get("components"))]
    targets = {t["id"]: t for t in ctx["targets"]}
    detail = []
    for l in ctx["reg"]["reg_links"]:
        if link_relation(l) != "covers":
            continue
        th, tid = str(l.get("threat")), l.get("target")
        tags = items.get(th)
        if tags is None or tid not in targets:
            continue
        for p in targets[tid]["parts"]:
            for comp in p["components"]:
                node = ctx["nodes"].get(comp)
                if node is None or node["kind"] == "external":
                    continue
                if not any(related(comp, tag) for tag in tags):
                    detail.append(f"{th} -> {tid} ({p['label'] or '-'}): part lives in {comp}; "
                                  f"{th} is tagged {', '.join(tags) or 'nothing'}")
    return warn_if(cid, detail)


# ---------------------------------------------------------------- diagrams

def check_diagram_nodes(ctx):
    cid = "diagram-nodes"
    diagrams = ctx["diagrams"]
    if not diagrams:
        return skipped(cid, f"diagrams source missing: {ctx['source_status']['diagrams']['path']}")
    detail, unknown_any = [], False
    arch = diagrams.get("architecture")
    if arch is None:
        detail.append("no architecture diagram (architecture.mmd)")
    else:
        present = {n["node"] for n in arch["nodes"]}
        want = [c.get("name") for c in ctx["profile"].get("crates") or []]
        want += [ctx["profile_component_ids"].get(c.get("name")) for c in ctx["profile"].get("components") or []]
        want += [tb.get("id") for tb in ctx["profile"].get("trust_boundaries") or []]
        missing = [w for w in want if w and node_id(w) not in present]
        arch["check"]["missing"] = [node_id(w) for w in missing]
        if missing:
            detail.append(f"architecture: missing nodes {', '.join(node_id(w) for w in missing)}")
    flows = {k: d for k, d in diagrams.items() if k.startswith("dataflow")}
    if not flows:
        detail.append("no dataflow diagrams (dataflow-*.mmd)")
    for key, d in diagrams.items():
        if d["check"]["unknown"]:
            unknown_any = True
            detail.append(f"{key}: nodes naming unknown ids {', '.join(d['check']['unknown'])}")
        d["check"]["status"] = ("fail" if d["check"]["unknown"]
                                else "warn" if d["check"]["missing"] else "ok")
    return result(cid, "fail" if unknown_any else "warn" if detail else "ok", detail)


# ---------------------------------------------------------------- status

def check_levels_vs_run(ctx):
    return warn_if("levels-vs-run", ctx["level_mismatches"])


def check_yaml_status_drift(ctx):
    detail = []
    for t in ctx["targets"]:
        if t["drift"]:
            levels = ", ".join(dict.fromkeys(p["level"] for p in t["parts"]))
            detail.append(f"{t['id']}: recommendations YAML proof_status {t['yaml_status']!r}; "
                          f"profile level {levels} (status source {ctx['status_source_doc']})")
    return warn_if("yaml-status-drift", detail)


# ---------------------------------------------------------------- proof runs

def check_results_equal_docs(ctx):
    cid = "results-equal-docs"
    proofs = ctx.get("proofs")
    if not proofs:
        return skipped(cid, "no proof runs (--no-verify or Verus missing)")
    detail, ran = [], {p["target"] for p in proofs}
    for p in proofs:
        if p["docs_match"] is None:
            detail.append(f"{p['target']}: run {p['result_line']!r}; the Proofs written table has no row")
        elif not p["docs_match"]:
            detail.append(f"{p['target']}: run {p['result_line']!r}; the Proofs written table says "
                          f"{p['docs_result_line']!r}")
    for tid in sorted(set(ctx.get("doc_proofs") or {}) - ran):
        detail.append(f"{tid}: the Proofs written table has a row but no proof file was run")
    return warn_if(cid, detail)


def check_failing_checks_expected(ctx):
    """A failing function must be one the cards expect, and every expected one must fail."""
    cid = "failing-checks-expected"
    proofs = ctx.get("proofs")
    if not proofs:
        return skipped(cid, "no proof runs (--no-verify or Verus missing)")
    bad, notes = [], []
    doc = ctx.get("targets_doc_text")
    for p in proofs:
        if p["unexpected"]:
            bad.append(f"{p['target']}: failing function(s) not expected: {', '.join(p['unexpected'])}")
        if p["missing_expected"]:
            bad.append(f"{p['target']}: expected failing function(s) did not fail: "
                       f"{', '.join(p['missing_expected'])}")
        if not p["located_matches_errors"]:
            bad.append(f"{p['target']}: Verus reported {p['errors']} error(s) but "
                       f"{len(p['failing'])} failing function(s) were located")
        if doc is not None:
            for name in p["expected_failures"]:
                if name not in doc:
                    notes.append(f"{p['target']}: expected failing check {name} is not named in the targets doc")
    if bad:
        return result(cid, "fail", bad + notes)
    return warn_if(cid, notes)


def check_no_stale_proofs(ctx):
    cid = "no-stale-proofs"
    proofs = ctx.get("proofs")
    if not proofs:
        return skipped(cid, "no proof runs (--no-verify or Verus missing)")
    bad = [f"{p['target']}: {p['file']} changed while it was being checked" for p in proofs if p["stale"]]
    return result(cid, "fail" if bad else "ok", bad)


def check_verus_version(ctx):
    cid = "verus-version"
    v = ctx.get("verus") or {}
    pin = (ctx["profile"].get("toolchain") or {}).get("verus_version")
    if not v.get("version"):
        return skipped(cid, "Verus did not run")
    if pin and pin != v["version"]:
        return result(cid, "warn", [f"profile toolchain.verus_version {pin}; verus --version says {v['version']}"])
    return result(cid, "ok", [])


# ---------------------------------------------------------------- ids, scores, cards, bugs

def check_ids_unique(ctx):
    cid = "ids-unique"
    groups = {
        "target": [t["id"] for t in ctx["targets"]],
        "threat": [t["id"] for t in ctx["reg"]["threats"]],
        "asset": [a["id"] for a in ctx["reg"]["assets"]],
        "boundary": [b.get("id") for b in ctx["profile"].get("trust_boundaries") or []],
        "bug": [b["id"] for b in ctx.get("bugs") or []],
        "proof": [p["file"] for p in ctx.get("proofs") or []],
    }
    detail, seen = [], {}
    for kind, ids in groups.items():
        for x in sorted({x for x in ids if ids.count(x) > 1}, key=natural_key):
            detail.append(f"{kind} id {x} appears {ids.count(x)} times")
        for x in set(ids):
            if x in seen and seen[x] != kind:
                detail.append(f"id {x} is used for a {seen[x]} and a {kind}")
            seen[x] = kind
    return result(cid, "fail" if detail else "ok", detail)


def check_scores_match_docs(ctx):
    """Scores and ranks are the section 1 table values. The profile and the
    descriptions must not carry any; the YAML priority_score is compared."""
    cid = "scores-match-docs"
    detail = []
    for t in ctx["profile"].get("targets") or []:
        for key in ("score", "rank", "priority_score"):
            if key in t:
                detail.append(f"profile target {t.get('id')} carries {key}; scores come from the section 1 table only")
    for d in entries_with_ids((ctx.get("descs") or {}).get("descriptions")):
        for key in ("score", "rank", "priority_score"):
            if key in d:
                detail.append(f"description {d['id']} carries {key}; scores come from the section 1 table only")
    ranked = ctx.get("ranked") or {}
    for t in ctx["targets"]:
        row = ranked.get(t["id"])
        if row is None:
            detail.append(f"{t['id']}: no row in the section 1 table")
            continue
        if (t["score"], t["rank"]) != (row["score"], row["rank"]):
            detail.append(f"{t['id']}: status score/rank {t['score']}/{t['rank']}; section 1 table "
                          f"{row['score']}/{row['rank']}")
        try:
            differs = t["yaml_score"] is not None and float(t["yaml_score"]) != float(row["score"])
        except ValueError:
            differs = t["yaml_score"] is not None and t["yaml_score"] != row["score"]
        if differs:
            detail.append(f"{t['id']}: YAML priority_score {t['yaml_score']}; section 1 table {row['score']}")
    return warn_if(cid, detail)


def check_descriptions_match_cards(ctx):
    cid = "descriptions-match-cards"
    descs, cards = ctx.get("descs"), ctx.get("cards")
    if descs is None:
        return skipped(cid, "target descriptions missing")
    if cards is None:
        return skipped(cid, "plain-language cards missing")
    entries = {d["id"]: d for d in entries_with_ids(descs.get("descriptions"))}
    detail = []
    for t in ctx["targets"]:
        d, card = entries.get(t["id"]), (cards.get("targets") or {}).get(t["id"])
        if d is None:
            detail.append(f"{t['id']}: no entry in the target descriptions")
            continue
        if card is None:
            detail.append(f"{t['id']}: no card in the plain-language cards")
            continue
        proof_card = (cards.get("proofs") or {}).get(t["id"]) or {}
        for field in DESCRIPTION_FIELDS:
            want = proof_card.get(field) if field == "failure_explanation" else card.get(field)
            if want is None and d.get(field) is None:
                continue
            if d.get(field) != want:
                detail.append(f"{t['id']}: description field {field} differs from the card")
    for tid in sorted(set(entries) - {t["id"] for t in ctx["targets"]}):
        detail.append(f"{tid}: description for an id that is not a profile target")
    return warn_if(cid, detail)


def check_bugs_agree(ctx):
    """The bug README table against the threat model's bug to threat table, the
    profile targets, the register threats and the register's own `bugs` lists."""
    cid = "bugs-agree"
    bugs = ctx.get("bugs")
    if not bugs:
        return skipped(cid, "bug index not read")
    detail = []
    target_ids = {t["id"] for t in ctx["targets"]}
    threat_ids = {t["id"] for t in ctx["reg"]["threats"]}
    mapping = ctx.get("bug_map") or {}
    reg_bugs = {}
    for th in ctx["reg"]["threats"]:
        for b in th.get("bugs") or []:
            reg_bugs.setdefault(b, set()).add(th["id"])
    has_reg_bugs = any(th.get("bugs") for th in ctx["reg"]["threats"])
    for b in bugs:
        for tid in b["targets"]:
            if tid not in target_ids:
                detail.append(f"{b['id']}: related target {tid} is not a profile target")
        for th in b["threats"]:
            if ctx["register"] is not None and th not in threat_ids:
                detail.append(f"{b['id']}: related threat {th} is not in the register")
        m = mapping.get(b["id"])
        if m is not None:
            if m["open"] != b["open"]:
                detail.append(f"{b['id']}: bug index says {'open' if b['open'] else 'fixed'}; the threat "
                              f"model table says {'open' if m['open'] else 'fixed'}")
            if set(m["threats"]) != set(b["threats"]):
                detail.append(f"{b['id']}: bug index threats {fmt_ids(b['threats'])}; the threat model "
                              f"table {fmt_ids(m['threats'])}")
        if has_reg_bugs and reg_bugs.get(b["id"], set()) != set(b["threats"]):
            detail.append(f"{b['id']}: register threats {fmt_ids(reg_bugs.get(b['id'], set()))}; "
                          f"bug index {fmt_ids(b['threats'])}")
    return warn_if(cid, detail)


def check_sources_present(ctx):
    detail = [f"source {st['status']}: {key} {st['path']} ({st['detail']})"
              for key, st in ctx["source_status"].items() if st["status"] != "ok"]
    return warn_if("sources-present", detail)


ALL_CHECKS = [
    check_sources_present, check_ids_markdown_register, check_register_baseline,
    check_threat_links_agree, check_link_targets_exist, check_components_exist,
    check_modules_covered, check_tags_known, check_scope_vs_tags, check_no_target_category,
    check_target_components,
    check_tag_vs_target,
    check_diagram_nodes, check_levels_vs_run, check_yaml_status_drift,
    check_results_equal_docs, check_failing_checks_expected, check_no_stale_proofs,
    check_ids_unique, check_scores_match_docs, check_descriptions_match_cards,
    check_bugs_agree, check_verus_version,
]


def run_checks(ctx):
    return [fn(ctx) for fn in ALL_CHECKS]
