"""Drift checks (design section 6.4). Each check returns
{id, status: ok|warn|fail, detail[]}. A `fail` stops the run: the generator
writes nothing and exits 1. A `warn` is shown in the page's warning bar.
"""
import os
import re
import tomllib

from dash_sources import (NO_TARGET_CATEGORIES, as_list, entries_with_ids, external_only,
                          is_claim_link, is_external_component, link_relation, node_id, norm_path,
                          related)

MD_ID_RE = re.compile(r"^(A\d+|TB\d+|[STRIDE]\d+|RR\d+)$")
ATTACK_TREE_RE = re.compile(r"^###\s+Attack Tree\s+(\d+)\b")
# Headings of the threat-model doc whose tables carry the ids
# (threat-model-generator output: assets, trust boundaries, STRIDE, residual risks).
# Example from the ESDK profile: these are docs/threat-model.md §4, §6, §8.1-8.6 and §13.
ID_SECTION_KEYWORDS = ("assets", "trust boundaries", "threat identification", "stride",
                       "residual risks")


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


def register_ids(reg):
    ids = set()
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
    reg = register_ids(ctx["register"])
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
                       if c.get("verus_enabled") is False]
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
    Fail: an unknown category, or a threat with no `mitigates` link that is not
    outside the library and lacks a category or a reason. Warn: a category or
    reason on a mitigated threat, or a category on an outside threat (the
    outside label takes precedence); in both cases it is not shown."""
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
        if cov == "mitigated":
            if cat is not None or reason is not None:
                notes.append(f"{tid}: has a mitigates link, so its no_target_category/no_target_reason "
                             "is not shown; remove it")
        elif cov == "outside_scope":
            if cat is not None:
                notes.append(f"{tid}: every tag is external, so it is shown as outside the library; "
                             f"no_target_category {cat!r} is not shown")
        else:
            missing = [f for f, ok in (("no_target_category", cat is not None),
                                       ("no_target_reason", has_reason)) if not ok]
            if missing:
                bad.append(f"{tid}: no mitigates link and not outside the library; "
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
        if link_relation(l) != "mitigates":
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
    tokens = [tok for g in ctx["profile"].get("typestate_gates") or [] for tok in as_list(g.get("tokens"))]
    if not flows:
        detail.append("no dataflow diagrams (dataflow-*.mmd)")
    else:
        present = {n["node"] for d in flows.values() for n in d["nodes"]}
        missing = ["g_" + t for t in tokens if "g_" + t not in present]
        for d in flows.values():
            d["check"]["missing"] = missing
        if missing:
            detail.append(f"dataflow diagrams: missing gate nodes {', '.join(missing)}")
    for key, d in diagrams.items():
        if d["check"]["unknown"]:
            unknown_any = True
            detail.append(f"{key}: nodes naming unknown ids {', '.join(d['check']['unknown'])}")
        d["check"]["status"] = ("fail" if d["check"]["unknown"]
                                else "warn" if d["check"]["missing"] else "ok")
    return result(cid, "fail" if unknown_any else "warn" if detail else "ok", detail)


def check_gate_tokens_in_code(ctx):
    cid = "gate-tokens-in-code"
    reader, profile = ctx["reader"], ctx["profile"]
    modules = {}
    for g in profile.get("typestate_gates") or []:
        for tok in as_list(g.get("tokens")):
            modules.setdefault(tok, []).append(g.get("module"))
    targets = {t["id"]: t for t in ctx["targets"]}
    for d in (ctx["diagrams"] or {}).values():
        for g in d.get("gates") or []:
            if g["token"] in modules:
                continue
            files = []
            for p in (targets.get(g["target"]) or {}).get("parts") or []:
                if g["part"] and p["label"] != g["part"]:
                    continue
                files += re.findall(r"[\w./-]+\.rs\b", p["where"])
            modules[g["token"]] = files
        for n in d.get("nodes") or []:
            if n.get("gate") and n["gate"] not in modules:
                modules[n["gate"]] = []
    bad = []
    for tok, files in modules.items():
        if not files:
            bad.append(f"{tok}: no module to look in (not in profile typestate_gates, no .rs in its target's where)")
            continue
        rx = re.compile(rf"struct\s+{re.escape(tok)}\b")
        found = False
        for f in files:
            f = norm_path(f)
            if reader.exists(f) and rx.search(reader.read_text(f, "code")):
                found = True
                break
        if not found:
            bad.append(f"{tok}: no `struct {tok}` in {', '.join(files)}")
    return result(cid, "fail" if bad else "ok", bad)


# ---------------------------------------------------------------- status

def check_levels_vs_oracle(ctx):
    return warn_if("levels-vs-oracle", ctx["oracle_mismatches"])


def check_yaml_status_drift(ctx):
    detail = []
    for t in ctx["targets"]:
        if t["drift"]:
            levels = ", ".join(dict.fromkeys(p["level"] for p in t["parts"]))
            detail.append(f"{t['id']}: recommendations YAML status {t['yaml_status']!r}; "
                          f"profile parts at {levels} (status oracle {ctx['status_source_doc']})")
    return warn_if("yaml-status-drift", detail)


def check_direct_deps(ctx):
    cid = "direct-deps"
    profile, reader = ctx["profile"], ctx["reader"]
    crates = profile.get("crates") or []
    rules = []
    for tb in profile.get("trust_boundaries") or []:
        what = tb.get("what") or ""
        m = re.match(r"^\s*([\w-]+)\b.*?reached (?:only )?through\s+([\w/.-]+)", what)
        if not m:
            continue
        via = m.group(2).rstrip("/.,")
        via_crate = next((c.get("name") for c in crates
                          if c.get("name") == via or norm_path(c.get("path")).rstrip("/") == via), via)
        # Files the boundary text names as direct users of the dependency.
        listed = {norm_path(f) for f in re.findall(r"[\w./-]+\.rs\b", what)}
        rules.append((tb.get("id"), m.group(1), via_crate, listed))
    detail = []
    for c in crates:
        root = norm_path(c.get("path")).rstrip("/")
        rel = root + "/Cargo.toml"
        if not reader.exists(rel):
            continue
        try:
            deps = (tomllib.loads(reader.read_text(rel, "code")).get("dependencies") or {})
        except tomllib.TOMLDecodeError:
            continue
        for tbid, dep, via, listed in rules:
            if c.get("name") == via or dep not in deps:
                continue
            ident = dep.replace("-", "_")
            used = set(files_naming(reader, root + "/src", ident))
            mine = {f for f in listed if f.startswith(root + "/")}
            where = f"profile trust_boundaries {tbid}"
            for f in sorted(used - mine):
                detail.append(f"{c.get('name')}: {f} names {ident}; {where} says {dep} is reached "
                              f"through {via} and does not list {f} as a direct use")
            for f in sorted(mine - used):
                detail.append(f"{c.get('name')}: {where} lists {f} as a direct use of {dep}; "
                              f"{f} does not name {ident}")
            if not used and not mine:
                detail.append(f"{c.get('name')}: {rel} [dependencies] names {dep}; {where} says {dep} "
                              f"is reached through {via}; no file in {root}/src names {ident}")
    return warn_if(cid, detail)


def files_naming(reader, src_dir, ident):
    """Repo-relative .rs files under src_dir that name the Rust crate `ident`."""
    rx = re.compile(rf"(?<![\w]){re.escape(ident)}(?![\w])")
    base = reader.abspath(src_dir)
    out = []
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames.sort()
        for name in sorted(filenames):
            if not name.endswith(".rs"):
                continue
            rel = os.path.relpath(os.path.join(dirpath, name), reader.repo).replace(os.sep, "/")
            with open(os.path.join(dirpath, name), encoding="utf-8", errors="replace") as f:
                if rx.search(f.read()):
                    reader.read_text(rel, "code")
                    out.append(rel)
    return out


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
    check_diagram_nodes, check_gate_tokens_in_code, check_levels_vs_oracle,
    check_yaml_status_drift, check_direct_deps,
]


def run_checks(ctx):
    return [fn(ctx) for fn in ALL_CHECKS]
