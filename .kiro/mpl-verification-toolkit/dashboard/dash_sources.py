"""Structured sources, the component tree, the threat register and the diagrams.

Paths come from profile artifacts.dashboard. A missing or unparsable source is
recorded in source_status ({status: missing|error, path, detail}); the page
then shows "source missing" instead of rendering as if there were no data.
Levels are never read from a source: they are copied from the status data.

MPL changes against the ESDK copy: a crate is expanded when its profile entry
says `expand: true` (else the old `verus_enabled` rule); the link relation is
`covers` and the coverage values are covered, partly, none, outside_scope.
Nothing here says a threat is mitigated.
"""
import hashlib
import os
import re
import tomllib

import yaml

from dash_oracle import LEVEL_KEYS, PROOF_LEVELS

MOD_RE = re.compile(r"^\s*(pub(\([a-z]+\))?\s+)?mod\s+(\w+)\s*([;{])")
WHERE_FILE_RE = re.compile(r"[\w./-]+\.(?:rs|toml)\b")
GATE_COMMENT_RE = re.compile(r"^\s*%%\s*gate:\s*(\w+)\s+(\S+)(?:\s+(\S+))?")
SKIP_KEYWORDS = {"flowchart", "graph", "direction", "end", "classDef", "class", "style",
                 "linkStyle", "click", "accTitle", "accDescr"}
ARROW_SPLIT_RE = re.compile(r"\s*(?:<?(?:-{2,}|={2,}|-\.+-)(?:>|o(?=\s)|x(?=\s))?|&|~~~)\s*")


# ---------------------------------------------------------------- file reading

class Reader:
    """Reads repo files and records each one in sources[] with its sha256."""

    def __init__(self, repo):
        self.repo = repo
        self.sources = []
        self._seen = {}

    def abspath(self, rel):
        return os.path.join(self.repo, rel)

    def exists(self, rel):
        return os.path.exists(self.abspath(rel))

    def read_text(self, rel, role):
        with open(self.abspath(rel), "rb") as f:
            data = f.read()
        if rel not in self._seen:
            entry = {"path": rel, "role": role, "sha256": hashlib.sha256(data).hexdigest()}
            self._seen[rel] = entry
            self.sources.append(entry)
        return data.decode("utf-8")

    def entry(self, rel):
        return self._seen.get(rel)


def load_yaml_source(reader, rel, role):
    """(data, status) for one YAML source; never raises for a missing file."""
    if not rel:
        return None, {"status": "missing", "path": rel, "detail": "no path in profile artifacts.dashboard"}
    if not reader.exists(rel):
        return None, {"status": "missing", "path": rel, "detail": "file not found"}
    try:
        data = yaml.safe_load(reader.read_text(rel, role))
    except (yaml.YAMLError, UnicodeDecodeError) as e:
        return None, {"status": "error", "path": rel, "detail": str(e).splitlines()[0]}
    if not isinstance(data, dict):
        return None, {"status": "error", "path": rel, "detail": "top level is not a mapping"}
    return data, {"status": "ok", "path": rel, "detail": ""}


def load_diagrams(reader, rel_dir):
    """(texts{key: (path, text)}, status) for every *.mmd in the diagrams dir."""
    if not rel_dir or not os.path.isdir(reader.abspath(rel_dir)):
        return {}, {"status": "missing", "path": rel_dir, "detail": "directory not found"}
    out = {}
    for name in sorted(os.listdir(reader.abspath(rel_dir))):
        if not name.endswith(".mmd"):
            continue
        rel = os.path.join(rel_dir, name)
        try:
            out[diagram_key(name)] = (rel, reader.read_text(rel, "diagram"))
        except UnicodeDecodeError as e:
            return out, {"status": "error", "path": rel, "detail": str(e)}
    if not out:
        return {}, {"status": "missing", "path": rel_dir, "detail": "no .mmd files"}
    return out, {"status": "ok", "path": rel_dir, "detail": ""}


def diagram_key(file_name):
    return os.path.splitext(os.path.basename(file_name))[0].replace("-", "_")


# ---------------------------------------------------------------- ids and paths


def node_id(any_id):
    """Mermaid node id rule: '::' -> '__', '-' -> '_'."""
    return str(any_id).replace("::", "__").replace("-", "_")


def as_list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def entries_with_ids(value, key="id"):
    """Accept a list of dicts with `id`, a list of ids, or a mapping id -> dict."""
    out = []
    if isinstance(value, dict):
        for k, v in value.items():
            d = dict(v) if isinstance(v, dict) else {"value": v}
            d.setdefault(key, k)
            out.append(d)
    elif isinstance(value, list):
        for v in value:
            if isinstance(v, dict) and v.get(key) is not None:
                out.append(dict(v))
            elif isinstance(v, str):
                out.append({key: v})
    return out


def norm_path(p):
    p = (p or "").strip()
    while p.startswith("./"):
        p = p[2:]
    return p


def path_to_component(path, roots, existing=None):
    """Map a repo path to a component id.

    roots: list of (root_path ending in '/', crate id, external flag).
    `<root>src/lib.rs` (or main.rs, or anything outside src/) -> the crate node;
    `<root>src/a/b.rs` or `<root>src/a/b/mod.rs` or `<root>src/a/b/` -> crate::a::b.
    An external crate is never expanded. With `existing`, walk up to the
    nearest known id. Returns None for a path outside every root.
    """
    p = norm_path(path)
    best = None
    for root, cid, external in roots:
        if p.startswith(root) or p + "/" == root:
            if best is None or len(root) > len(best[0]):
                best = (root, cid, external)
    if best is None:
        return None
    root, cid, external = best
    if external:
        return cid
    rel = p[len(root):]
    if not rel.startswith("src/"):
        return cid
    r = rel[4:].rstrip("/")
    if r in ("", "lib.rs", "main.rs"):
        return cid
    if r.endswith("/mod.rs"):
        r = r[:-len("/mod.rs")]
    elif r == "mod.rs":
        return cid
    elif r.endswith(".rs"):
        r = r[:-3]
    mid = cid + "::" + "::".join(s for s in r.split("/") if s)
    if existing is not None:
        while mid not in existing and "::" in mid:
            mid = mid.rsplit("::", 1)[0]
    return mid


def first_path_token(text):
    for tok in re.findall(r"[\w.-]+(?:/[\w.*-]*)+", text or ""):
        return tok
    return None


# ---------------------------------------------------------------- components


def new_node(cid, kind, parent, name, path, verus_enabled, in_profile, source):
    return {
        "id": cid, "kind": kind, "parent": parent, "name": name, "path": path,
        "verus_enabled": verus_enabled, "in_profile": in_profile,
        "spec": {"purpose": None, "inputs": [], "outputs": [], "trusts": [],
                 "spec_refs": [], "source": source},
        "gates": [], "unsafe": None, "targets": [], "threats": [],
        "assets": [], "no_spec": None, "inline": False,
    }


def read_cargo_package(reader, dir_rel):
    rel = os.path.join(dir_rel, "Cargo.toml")
    if not reader.exists(rel):
        return None
    try:
        data = tomllib.loads(reader.read_text(rel, "code"))
    except tomllib.TOMLDecodeError:
        return None
    pkg = data.get("package") or {}
    verus = ((pkg.get("metadata") or {}).get("verus") or {}).get("verify")
    return {"name": pkg.get("name"), "verus": bool(verus)}


def crate_external(crate):
    """A profile crate is external (never expanded) when `expand` is false; without
    `expand`, when it is not Verus-enabled (the ESDK rule)."""
    if "expand" in crate:
        return crate.get("expand") is False
    return crate.get("verus_enabled") is False


def build_components(profile, cy, reader, module_files, problems):
    """Return (nodes{id: node}, roots, mod_decls[], aliases[], direct_uses[])."""
    nodes, roots, mod_decls = {}, [], []
    cy = cy or {}

    # Crate nodes from profile crates[]. A crate is external (not expanded) when
    # `expand` is false; without `expand`, when it is not Verus-enabled.
    for c in profile.get("crates") or []:
        cid, path = c.get("name"), norm_path(c.get("path"))
        external = crate_external(c)
        if not path.endswith("/"):
            path += "/"
        roots.append((path, cid, external))
        node = new_node(cid, "external" if external else "crate", None, cid,
                        None if external else path, c.get("verus_enabled"), True,
                        f"profile crates[] {cid}")
        node["spec"]["purpose"] = c.get("role")
        node["unsafe"] = c.get("unsafe")
        nodes[cid] = node

    # Nested crates: profile components[] or components.yaml entries whose path
    # is a directory holding a Cargo.toml.
    crate_candidates = [(norm_path(c.get("path")), True, c) for c in profile.get("components") or []]
    crate_candidates += [(norm_path(c.get("path")), False, c)
                         for c in entries_with_ids(cy.get("components")) if c.get("path")]
    for path, in_prof, c in crate_candidates:
        if not path or not os.path.isdir(reader.abspath(path)):
            continue
        pkg = read_cargo_package(reader, path)
        if not pkg or not pkg["name"]:
            continue
        root = path if path.endswith("/") else path + "/"
        if any(r == root for r, _, _ in roots):
            continue
        cid = pkg["name"]
        roots.append((root, cid, False))
        node = new_node(cid, "crate", None, c.get("name") or cid, root, pkg["verus"], in_prof,
                        "profile components[]" if in_prof else "components.yaml")
        nodes[cid] = node

    # Modules from the `mod` lines of artifacts.dashboard.module_files.
    for f in module_files or []:
        f = norm_path(f)
        if not reader.exists(f):
            problems.append(f"module file {f} not found")
            continue
        text = reader.read_text(f, "code")
        parent = path_to_component(f, roots)
        if parent is None:
            problems.append(f"module file {f} is outside every crate path")
            continue
        base = os.path.dirname(f) if os.path.basename(f) in ("lib.rs", "main.rs", "mod.rs") else f[:-3]
        for lineno, line in enumerate(text.splitlines(), start=1):
            m = MOD_RE.match(line)
            if not m:
                continue
            name, inline = m.group(3), m.group(4) == "{"
            if inline:
                path = f
            elif reader.exists(os.path.join(base, name + ".rs")):
                path = os.path.join(base, name + ".rs")
            elif reader.exists(os.path.join(base, name, "mod.rs")):
                path = os.path.join(base, name) + "/"
            else:
                path = os.path.join(base, name + ".rs")
                problems.append(f"{f}:{lineno}: mod {name} has no file")
            cid = f"{parent}::{name}"
            crate = cid.split("::", 1)[0]
            node = new_node(cid, "module", parent, name, path,
                            nodes.get(crate, {}).get("verus_enabled"), False,
                            f"code (mod line {f}:{lineno})")
            node["inline"] = inline
            nodes.setdefault(cid, node)
            mod_decls.append({"file": f, "line": lineno, "id": cid})

    # Profile components[] entries: purpose from role, in_profile.
    for c in profile.get("components") or []:
        path = norm_path(c.get("path"))
        cid = path_to_component(path, roots)
        if cid is None:
            problems.append(f"profile component {c.get('name')!r} path {path} is outside every crate")
            continue
        if cid not in nodes:
            parent = cid.rsplit("::", 1)[0] if "::" in cid else None
            crate = cid.split("::", 1)[0]
            nodes[cid] = new_node(cid, "module", parent, cid.rsplit("::", 1)[-1], path,
                                  nodes.get(crate, {}).get("verus_enabled"), True,
                                  "profile components[]")
        node = nodes[cid]
        node["in_profile"] = True
        node["profile_name"] = c.get("name")
        if c.get("role"):
            node["spec"]["purpose"] = c.get("role")
        node["spec"]["source"] = "profile components[]"

    # components.yaml: specs, externals, no_spec.
    for c in entries_with_ids(cy.get("components")):
        cid = c["id"]
        if cid not in nodes:
            parent = c.get("parent") or (cid.rsplit("::", 1)[0] if "::" in cid else None)
            nodes[cid] = new_node(cid, c.get("kind") or "module", parent,
                                  c.get("name") or cid.rsplit("::", 1)[-1],
                                  c.get("path"), nodes.get(cid.split("::", 1)[0], {}).get("verus_enabled"),
                                  False, "components.yaml")
        apply_spec(nodes[cid], c)
    for c in entries_with_ids(cy.get("externals")):
        cid = c["id"]
        if cid not in nodes:
            nodes[cid] = new_node(cid, "external", None, c.get("name") or cid, None, None,
                                  False, "components.yaml externals")
        node = nodes[cid]
        node["kind"] = "external"
        node["path"] = None
        if c.get("name"):
            node["name"] = c["name"]
        apply_spec(node, c)
        if c.get("note"):
            node["note"] = c["note"]
    for c in entries_with_ids(cy.get("no_spec")):
        cid = c["id"]
        if cid in nodes:
            nodes[cid]["no_spec"] = c.get("reason") or c.get("value") or "no spec"
        else:
            problems.append(f"components.yaml no_spec id {cid} is not a component")

    # Gates and unsafe.
    for g in profile.get("typestate_gates") or []:
        cid = path_to_component(g.get("module"), roots, nodes)
        if cid in nodes:
            nodes[cid]["gates"].extend(as_list(g.get("tokens")))
    us = profile.get("unsafe_surface") or {}
    for e in us.get("elsewhere") or []:
        cid = path_to_component(e.get("path"), roots, nodes)
        if cid in nodes:
            text = "; ".join(x for x in (e.get("what"), e.get("status")) if x)
            nodes[cid]["unsafe"] = text
    aliases = []
    wa = cy.get("where_aliases")
    if isinstance(wa, dict):
        for k, v in wa.items():
            aliases.append((str(k), as_list(v)))
    elif isinstance(wa, list):
        for a in wa:
            if isinstance(a, dict):
                key = a.get("match") or a.get("alias") or a.get("from") or a.get("where")
                val = a.get("component") or a.get("components") or a.get("to")
                if key:
                    aliases.append((str(key), as_list(val)))
    direct_uses = [d for d in as_list(cy.get("direct_uses")) if isinstance(d, dict)]
    return nodes, roots, mod_decls, aliases, direct_uses


def apply_spec(node, c):
    spec = node["spec"]
    if c.get("purpose") and not spec["purpose"]:
        spec["purpose"] = c["purpose"]
    elif c.get("interface") and not spec["purpose"]:
        spec["purpose"] = c["interface"]
    for k in ("inputs", "outputs", "spec_refs"):
        if c.get(k):
            spec[k] = [str(x) for x in as_list(c[k])]
    explicit = [str(x) for x in as_list(c.get("trusts"))]
    for tb in explicit:
        if tb not in spec["trusts"]:
            spec["trusts"].append(tb)
    node["explicit_trusts"] = explicit
    if c.get("unsafe") and not node["unsafe"]:
        node["unsafe"] = c["unsafe"]
    if "components.yaml" not in (spec["source"] or ""):
        spec["source"] = (spec["source"] + " + " if spec["source"] else "") + "components.yaml"
    if c.get("source"):
        node["spec_source_detail"] = c["source"]


def related(a, b):
    """a and b are the same node, or one is an ancestor of the other."""
    return a == b or a.startswith(b + "::") or b.startswith(a + "::")


def attach_boundaries(profile, nodes, roots):
    """Computed trusts: a profile boundary trusts-relates a node when the
    boundary's `where` path maps to the node, an ancestor or a descendant."""
    tb_comp = {}
    for tb in profile.get("trust_boundaries") or []:
        w = first_path_token(tb.get("where"))
        cid = path_to_component(w, roots, nodes) if w else None
        tb_comp[tb.get("id")] = cid
        if cid is None:
            continue
        for n in nodes.values():
            if related(n["id"], cid) and tb["id"] not in n["spec"]["trusts"]:
                n["spec"]["trusts"].append(tb["id"])
    return tb_comp


def where_components(where, roots, nodes, aliases):
    """Components a part's `where` names: aliases first, then file/crate tokens."""
    where = (where or "").strip()
    out = []

    def add(x):
        if x and x not in out:
            out.append(x)

    for key, comps in aliases:
        if where == key or where.startswith(key):
            for c in comps:
                add(c)
    root_alt = "|".join(re.escape(r) for r, _, _ in sorted(roots, key=lambda x: -len(x[0])))
    tokens = WHERE_FILE_RE.findall(where)
    if root_alt:
        tokens += re.findall(rf"(?<![\w/.-])(?:{root_alt})[\w./-]*", where)
    for tok in tokens:
        alias = [c for k, c in aliases if tok == k]
        if alias:
            for c in alias[0]:
                add(c)
            continue
        add(path_to_component(tok, roots, nodes))
    return [c for c in out if c]


# ---------------------------------------------------------------- register


def level_summary(links, labels=None):
    """Levels of the parts of the `covers` links, strongest first, and a text.
    `labels` maps a level key to its display label (from the cards); without it
    the text shows the keys."""
    levels = []
    for link in links:
        if link_relation(link) != "covers":
            continue
        for p in link.get("parts") or []:
            if p.get("level") not in levels:
                levels.append(p.get("level"))
    order = list(LEVEL_KEYS)
    levels.sort(key=lambda x: order.index(x) if x in order else len(order))
    if not levels:
        return {"levels": [], "text": "no verification target"}

    def name(x):
        lab = (labels or {}).get(x)
        return re.sub(r"^\d+\s+", "", lab) if lab else str(x)
    return {"levels": levels, "text": " · ".join(name(x) for x in levels)}


# Threat coverage (computed from the `covers` links and the target levels, never typed):
#   covered       every active target the threat links to has a model-level proof
#   partly        at least one has a proof and at least one has not
#   none          the threat has `covers` links and no linked target has a proof,
#                 or it has no link at all (then the register gives a category)
#   outside_scope no link and every component tag is an external node
# A proof on `in_crate_other_branch` is not a proof on this branch. A model proof
# with an intentional failing check counts as a proof and carries a marker.
# None of these values says that a threat is mitigated or that the code is secure.
COVERAGE = ("covered", "partly", "none", "outside_scope")


# Why a threat with no `covers` link has no target: the register's explicit
# `no_target_category` (never inferred from text). Only `gap` is a real gap. The
# value is `trusted_dependency`, not `trusted`, so it never collides with a level.
NO_TARGET_CATEGORIES = {
    "gap": "No verification target",
    "by_design": "By design",
    "trusted_dependency": "Trusted to crypto and dependencies",
    "not_provable": "Cannot be proven by Verus",
    "not_applicable": "Not applicable",
}


# The display groups (`coverage_group`), in the order the summary shows them.
COVERAGE_GROUPS = ("covered", "partly", "no_proof", "gap", "by_design", "trusted_dependency",
                   "not_provable", "not_applicable", "outside_scope")


def outside_label(library):
    """The label for a threat outside the library, from profile library.short_name."""
    return f"Outside the {library}" if library else "Outside the library"


def is_external_component(cid, nodes):
    """The tag names an external node (or, defensively, a node under one). An
    unknown tag is not external: it never makes a threat look outside."""
    n, seen = nodes.get(cid), set()
    while n and n.get("parent") in nodes and n["id"] not in seen:
        seen.add(n["id"])
        n = nodes[n["parent"]]
    return bool(n) and n.get("kind") == "external"


def external_only(tags, nodes):
    """Every tag is an external node, and there is at least one tag."""
    return bool(tags) and all(is_external_component(c, nodes) for c in tags)


def declared_scopes(register):
    """Threat id -> the register's `scope` value as written (None when absent)."""
    return {str(t.get("id")): t.get("scope") for t in as_list((register or {}).get("threats"))
            if isinstance(t, dict)}


def link_has_proof(link):
    return any(p.get("level") in PROOF_LEVELS for p in link.get("parts") or [])


def link_has_failing_check(link):
    return any(p.get("level") == "model_partly" for p in link.get("parts") or [])


def apply_threat_coverage(threats, register, nodes, library, labels=None):
    """Set each threat's `coverage`, `coverage_group`, `outside_components`,
    `failing_check_targets` and `level_summary`, and return the counts plus the
    `groups`. See the comment on COVERAGE for the rules. A threat with no
    `covers` link is outside when every component tag is an external node and the
    register does not say `scope: in_scope`; else its group is its register
    `no_target_category` (a missing or unknown category is shown as a gap, and the
    no-target-category check fails the run in that case)."""
    declared = declared_scopes(register)
    label = outside_label(library)
    counts = {k: 0 for k in COVERAGE}
    groups = {k: 0 for k in COVERAGE_GROUPS}
    for th in threats:
        claims = [l for l in th["links"] if link_relation(l) == "covers"]
        outside = external_only(th["components"], nodes) and declared.get(th["id"]) != "in_scope"
        th["outside_components"] = list(th["components"]) if outside else []
        th["failing_check_targets"] = sorted({l["target"] for l in claims if link_has_failing_check(l)})
        summary = level_summary(th["links"], labels)
        proved = [l for l in claims if link_has_proof(l)]
        if claims and len(proved) == len(claims):
            th["coverage"], group = "covered", "covered"
        elif proved:
            th["coverage"], group = "partly", "partly"
        elif claims:
            th["coverage"], group = "none", "no_proof"
        elif outside:
            th["coverage"], group = "outside_scope", "outside_scope"
            names = [(nodes.get(c) or {}).get("name") or c for c in th["components"]]
            summary = {"levels": [], "text": label, "reason": ", ".join(names)}
        else:
            th["coverage"] = "none"
            cat = th.get("no_target_category")
            group = cat if cat in NO_TARGET_CATEGORIES else "gap"
            summary = {"levels": [], "text": NO_TARGET_CATEGORIES[group],
                       "reason": th.get("no_target_reason")}
        th["coverage_group"] = group
        th["level_summary"] = summary
        counts[th["coverage"]] += 1
        groups[group] += 1
    return {"total": len(threats), **counts, "outside_label": label, "groups": groups}


# Link relations that claim the target acts on the threat; these are compared
# with the recommendations YAML threat_references. A `related` link is context
# only. `covers` does not say the threat is handled: it says the target checks
# something about the code this threat concerns (see the target's card).
CLAIM_RELATIONS = ("covers", "limits")


def link_relation(link):
    return link.get("relation") or "covers"


def is_claim_link(link):
    return link_relation(link) in CLAIM_RELATIONS


def link_parts(target):
    return [{"label": p["label"], "level": p["level"]} for p in (target or {}).get("parts") or []]


def process_register(reg, profile, targets_by_id, recs, threat_doc, labels=None):
    """assets, adversary_models, threat_actors, attack_trees, threats,
    residual_risks and the register side of the trust boundaries."""
    reg = reg or {}
    rec_sets = {tid: set(t["threats"]) for tid, t in targets_by_id.items() if recs.get(tid) is not None}
    reg_links = [dict(l) for l in as_list(reg.get("target_links")) if isinstance(l, dict)]
    reg_sets = {}
    for l in reg_links:
        if is_claim_link(l):
            reg_sets.setdefault(l.get("target"), set()).add(str(l.get("threat")))
    tb_levels = {tb.get("id"): tb.get("ladder_level") for tb in profile.get("trust_boundaries") or []}

    def target_drift(tid):
        if tid not in rec_sets:
            return False
        return reg_sets.get(tid, set()) != rec_sets[tid]

    def links_for(item_id):
        out, seen = [], set()
        for l in reg_links:
            if str(l.get("threat")) != item_id:
                continue
            tid = l.get("target")
            seen.add(tid)
            out.append({"target": tid, "relation": l.get("relation") or "covers",
                        "parts": link_parts(targets_by_id.get(tid)), "in_register": True,
                        "in_recommendations": item_id in rec_sets.get(tid, set()),
                        "drift": target_drift(tid), "note": l.get("note"),
                        "relies_on_text": l.get("relies_on_text"), "source": l.get("source")})
        for tid, ids in rec_sets.items():
            if item_id in ids and tid not in seen:
                out.append({"target": tid, "relation": None,
                            "parts": link_parts(targets_by_id.get(tid)), "in_register": False,
                            "in_recommendations": True, "drift": True, "note": None,
                            "relies_on_text": None,
                            "source": "recommendations YAML threat_references"})
        return out

    rr = [r for r in as_list(reg.get("residual_risks")) if isinstance(r, dict)]

    def src(x, default):
        return x.get("source") or default

    assets = [{"id": a.get("id"), "name": a.get("name"),
               "type": a.get("type"), "confidentiality": a.get("confidentiality"), "integrity": a.get("integrity"),
               "availability": a.get("availability"), "components": as_list(a.get("components")),
               "scope": a.get("scope") or "in_scope", "scope_reason": a.get("scope_reason"),
               "source": src(a, threat_doc)} for a in as_list(reg.get("assets")) if isinstance(a, dict)]
    adversaries = [{"id": a.get("id"), "name": a.get("name"), "capabilities": a.get("capabilities"),
                    "relevant_attacks": a.get("relevant_attacks"),
                    "components": as_list(a.get("components")), "source": src(a, threat_doc)}
                   for a in as_list(reg.get("adversary_models")) if isinstance(a, dict)]
    actors = [{"id": a.get("id"), "name": a.get("name"), "kind": a.get("kind") or "threat",
               "adversary_model": a.get("adversary_model"), "capabilities": a.get("capabilities"),
               "components": as_list(a.get("components")), "source": src(a, threat_doc)}
              for a in as_list(reg.get("threat_actors")) if isinstance(a, dict)]
    trees = []
    for a in as_list(reg.get("attack_trees")):
        if not isinstance(a, dict):
            continue
        links = links_for(str(a.get("id")))
        trees.append({"id": a.get("id"), "name": a.get("name"), "stride_goal": a.get("stride_goal"),
                      "threats": [str(x) for x in as_list(a.get("threats"))],
                      "components": as_list(a.get("components")), "links": links,
                      "link_drift": any(l["drift"] for l in links), "source": src(a, threat_doc)})
    threats = []
    for t in as_list(reg.get("threats")):
        if not isinstance(t, dict):
            continue
        tid = str(t.get("id"))
        links = links_for(tid)
        rrs = [str(x) for x in as_list(t.get("residual_risks"))]
        for r in rr:
            if tid in [str(x) for x in as_list(r.get("threats"))] and r.get("id") not in rrs:
                rrs.append(r.get("id"))
        relies = []
        for r in as_list(t.get("relies_on")):
            if isinstance(r, dict):
                relies.append({"check": r.get("check"), "where": r.get("where"),
                               "boundary": r.get("boundary"),
                               "level": tb_levels.get(r.get("boundary"))})
        scope = t.get("scope") or "in_scope"
        threats.append({
            "id": tid, "stride": t.get("stride") or (tid[:1] if tid[:1] in "STRIDE" else None),
            "title": t.get("title"), "assets": [str(x) for x in as_list(t.get("assets"))],
            "impact_text": t.get("impact_text"),
            "boundaries": [str(x) for x in as_list(t.get("boundaries"))],
            "entry_point": t.get("entry_point"), "actors": t.get("actors"),
            "components": as_list(t.get("components")), "scope": scope,
            "scope_reason": t.get("scope_reason"), "severity": t.get("severity"),
            "likelihood": t.get("likelihood"), "residual_risks": rrs,
            "spec_note": t.get("spec_note"), "relies_on": relies,
            "risk": t.get("risk"), "bugs": [str(x) for x in as_list(t.get("bugs"))],
            "links": links, "link_drift": any(l["drift"] for l in links),
            "level_summary": level_summary(links, labels),
            "no_target_category": t.get("no_target_category"),
            "no_target_reason": t.get("no_target_reason"),
            "no_target_source": t.get("no_target_source"),
            "notes": t.get("notes"), "source": src(t, threat_doc),
        })
    residual = [{"id": r.get("id"), "risk": r.get("risk"), "severity": r.get("severity"),
                 "threats": [str(x) for x in as_list(r.get("threats"))], "source": src(r, threat_doc)}
                for r in rr]
    return {"assets": assets, "adversary_models": adversaries, "threat_actors": actors,
            "attack_trees": trees, "threats": threats, "residual_risks": residual,
            "reg_links": reg_links, "reg_sets": reg_sets}


def build_trust_boundaries(profile, reg, tb_comp, nodes):
    reg_tbs = {str(x.get("id")): x for x in as_list((reg or {}).get("trust_boundaries"))
               if isinstance(x, dict)}
    maps = {}
    for tid, x in reg_tbs.items():
        for m in as_list(x.get("maps_to")):
            maps.setdefault(tid, []).append(str(m))
            maps.setdefault(str(m), [])
            if tid not in maps[str(m)]:
                maps[str(m)].append(tid)
    out, profile_ids = [], []
    for tb in profile.get("trust_boundaries") or []:
        tid = tb.get("id")
        profile_ids.append(tid)
        comps = [tb_comp[tid]] if tb_comp.get(tid) else []
        for n in nodes.values():
            if tid in (n.get("explicit_trusts") or []) and n["id"] not in comps:
                comps.append(n["id"])
        out.append({"id": tid, "set": "profile", "what": tb.get("what"), "where": tb.get("where"),
                    "trusted_for": tb.get("trusted_for"), "ladder_level": tb.get("ladder_level"),
                    "maps_to": sorted(set(maps.get(tid, []))), "components": comps,
                    "note": (reg_tbs.get(tid) or {}).get("note"), "source": "profile trust_boundaries"})
    by_id = {b["id"]: b for b in out}
    for tid, x in reg_tbs.items():
        if tid in profile_ids:
            continue
        comps = as_list(x.get("components"))
        if not comps:
            for m in maps.get(tid, []):
                for c in (by_id.get(m) or {}).get("components") or []:
                    if c not in comps:
                        comps.append(c)
        out.append({"id": tid, "set": x.get("set") or "threat_model", "what": x.get("what"),
                    "where": x.get("where"), "trusted_for": x.get("trusted_for"),
                    "ladder_level": None, "from": x.get("from"), "to": x.get("to"),
                    "data_crossing": x.get("data_crossing"),
                    "maps_to": sorted(set(maps.get(tid, []))), "components": comps,
                    "note": x.get("note"), "source": x.get("source")})
    return out


# ---------------------------------------------------------------- diagrams


def strip_mermaid_labels(line):
    s = re.sub(r'"[^"]*"', '""', line)
    s = re.sub(r"(\w)>[^\]]*\]", r"\1", s)
    s = re.sub(r"(?:--|==|-\.)\s+[^-=.>|][^>|]*?\s+(-->|==>|\.->|---)", r" \1", s)
    prev = None
    while prev != s:
        prev = s
        s = re.sub(r"\[[^\[\]]*\]|\([^()]*\)|\{[^{}]*\}|\|[^|]*\|", "", s)
    return s


def mermaid_nodes(text):
    """Ordered unique node ids (and subgraph ids) of a Mermaid flowchart."""
    ids = []

    def add(x):
        if x and x not in ids:
            ids.append(x)

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("%%"):
            continue
        first = re.match(r"^(\w+)", line)
        kw = first.group(1) if first else None
        if kw in SKIP_KEYWORDS:
            continue
        if kw == "subgraph":
            m = re.match(r"^subgraph\s+([A-Za-z_]\w*)", line)
            if m:
                add(m.group(1))
            continue
        s = strip_mermaid_labels(line)
        for piece in ARROW_SPLIT_RE.split(s):
            m = re.match(r"^([A-Za-z_]\w*)", piece.strip())
            if m:
                add(m.group(1))
    return ids


def mermaid_gates(text):
    out = []
    for line in text.splitlines():
        m = GATE_COMMENT_RE.match(line)
        if m:
            label = (m.group(3) or "").strip("'\"")
            out.append({"token": m.group(1), "target": m.group(2), "part": label,
                        "node": "g_" + m.group(1)})
    return out


def classify_nodes(ids, nodes, boundary_ids, target_ids, gate_tokens):
    """Return (nodes_out[], unknown[]). A node 'names an id' when it starts with
    a top-level component node id, `ext__`, `g_`, or the letter prefix of a
    boundary or target id followed by '_' or a digit; such a node that
    resolves to nothing is unknown. Other nodes are free dataflow steps."""
    comp_map = {node_id(c): c for c in nodes}
    tb_map = {node_id(b): b for b in boundary_ids}
    tg_map = {node_id(t): t for t in target_ids}
    top_prefixes = sorted({node_id(c) for c, n in nodes.items() if n["parent"] is None}, key=len,
                          reverse=True)
    id_prefixes = set()
    for x in list(tb_map) + list(tg_map):
        m = re.match(r"^[A-Za-z]+", x)
        if m:
            id_prefixes.add(m.group(0))
    id_prefix_re = (re.compile(r"^(?:" + "|".join(sorted(map(re.escape, id_prefixes))) + r")[_\d]")
                    if id_prefixes else None)
    out, unknown = [], []
    for nid in ids:
        if nid in comp_map:
            out.append({"node": nid, "component": comp_map[nid]})
        elif nid in tb_map:
            out.append({"node": nid, "boundary": tb_map[nid]})
        elif nid in tg_map:
            out.append({"node": nid, "target": tg_map[nid]})
        elif nid.startswith("g_") and nid[2:] in gate_tokens:
            out.append({"node": nid, "gate": nid[2:]})
        elif (nid.startswith(("g_", "ext__")) or (id_prefix_re and id_prefix_re.match(nid))
              or any(nid == p or nid.startswith(p + "__") for p in top_prefixes)):
            unknown.append(nid)
        else:
            out.append({"node": nid, "step": True})
    return out, unknown


def module_diagram_crate(text, nodes):
    """The crate a per-crate module diagram draws: the component whose node id
    is the first subgraph id (or, failing that, the first node) and has no
    parent. None when the diagram is not about one crate."""
    crates = {node_id(c): c for c, n in nodes.items() if n["parent"] is None and n["kind"] == "crate"}
    for line in text.splitlines():
        m = re.match(r"^\s*subgraph\s+([A-Za-z_]\w*)", line)
        if m and m.group(1) in crates:
            return crates[m.group(1)]
    return None


def rekey_module_diagrams(diagrams, nodes):
    """Per-crate module diagrams (file stem containing 'modules') are keyed
    `modules_<crate id>`; other keys are kept."""
    out = {}
    for key, d in diagrams.items():
        crate = module_diagram_crate(d["mermaid"], nodes) if "modules" in key else None
        if crate:
            d["crate"] = crate
            out[f"modules_{crate}"] = d
        else:
            out[key] = d
    return out


def add_level_classes(diagrams, targets_by_id, colors):
    """Append Mermaid classDef/class lines that colour each gate node by the
    level of its target part, from the status data (never from the source).
    Diagrams without gates get a comment only: selection highlight is applied
    by the page in the browser."""
    used = set()
    for d in diagrams.values():
        lines = []
        for g in d.get("gates") or []:
            t = targets_by_id.get(g["target"])
            part = None
            if t:
                part = next((p for p in t["parts"] if p["label"] == g["part"]), None)
                if part is None and len(t["parts"]) == 1:
                    part = t["parts"][0]
            g["level"] = part["level"] if part else None
            if part and part["level"] in colors:
                lines.append(f"  class {g['node']} lvl_{part['level']}")
                used.add(part["level"])
        d["_class_lines"] = lines
    for d in diagrams.values():
        lines = d.pop("_class_lines")
        text = d["mermaid"].rstrip("\n")
        if lines:
            defs = [f"  classDef lvl_{lv} fill:{colors[lv]},stroke:#222,color:#fff"
                    for lv in colors if lv in used]
            text += "\n  %% level classes added by the generator from the status data\n"
            text += "\n".join(defs + lines) + "\n"
        else:
            text += "\n  %% no level classes; the page highlights the selected node\n"
        d["mermaid"] = text
    return diagrams
