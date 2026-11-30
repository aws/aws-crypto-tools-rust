"""Status, levels, targets and TCB rows.

Parts, labels and levels come from profile targets[].parts; the generator
cross-checks each level against the keywords of the target's row in the
status oracle (profile artifacts.status_oracle). The recommendations YAML
supplies metadata only; its `status` is compared, never used as a level.
"""
import re

# The honesty ladder (strongest first): key -> (display label, colour).
LEVELS = {
    "verus_in_crate":            ("1 Verus-proven, shipped code",  "#1b7f3b"),
    "verus_gate_compiler_order": ("2 Verus gate + compiler order", "#3c8f5a"),
    "compiler_lint":             ("3 Compiler / clippy",           "#8a6d1f"),
    "model_only":                ("4 Model only",                  "#2f6fb0"),
    "tested":                    ("5 Tested",                      "#6a5acd"),
    "code_reading":              ("6 Code reading",                "#8a8a8a"),
    "trusted":                   ("7 Trusted (TCB row)",           "#6b6b6b"),
    "assumed_labeled":           ("8 Labeled assumption",          "#a0522d"),
    "deferred":                  ("9 Deferred",                    "#9a3b3b"),
    "not_started":               ("9 Not started",                 "#9a3b3b"),
}
VERUS_LEVELS = {"verus_in_crate", "verus_gate_compiler_order"}

# Oracle keyword groups (case-insensitive) -> the levels each one supports.
# A level not in any group (tested, not_started) is not cross-checked.
# "**verus**:" is the oracle's bold label for a Verus-proven list ("**Verus**:
# the secret types' accessors ..."); a bare "verus" is not a keyword, since rows
# also say "not Verus-proven". "trust boundary" is how a row names a trusted
# half ("**prim half trust boundary**: the aws-lc-rs HKDF crypto").
KEYWORD_LEVELS = [
    (("in-crate", "**verus**:"), {"verus_in_crate", "verus_gate_compiler_order"}),
    (("model only",), {"model_only"}),
    (("trusted", "trust boundary"), {"trusted"}),
    (("code reading",), {"code_reading"}),
    (("a-open", "assumed"), {"assumed_labeled"}),
    (("deferred",), {"deferred"}),
    (("compiler", "clippy"), {"compiler_lint"}),
]

LABEL_RE = re.compile(r"^\((\w)\)\s*")


def oracle_location(status_oracle):
    """Split the profile text '<doc> section <n> (...)' into (doc, n)."""
    m = re.match(r"^(\S+)\s+section\s+([\w.]+)", (status_oracle or "").strip())
    if not m:
        return (status_oracle or "").strip() or None, None
    return m.group(1), m.group(2).rstrip(".")


def parse_oracle(md_text, section):
    """Rows `| <ID> <title> | <status> | <residual> |` of the `## <section>.` table."""
    rows, inside = {}, False
    head_re = re.compile(rf"^##\s+{re.escape(str(section))}\.(\s|$)")
    for line in md_text.splitlines():
        if head_re.match(line):
            inside = True
            continue
        if inside and line.startswith("## "):
            break
        if not inside or not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 3:
            continue
        m = re.match(r"^([A-Z][A-Z0-9]*-\d+)\b\s*(.*)$", cells[0])
        if not m:
            continue
        rows[m.group(1)] = {"title_text": m.group(2), "status_text": cells[1],
                            "residual_text": " | ".join(cells[2:])}
    return rows


def level_supported(level, row_text):
    """None when the level has no keyword group; else whether the row text names it."""
    text = (row_text or "").lower()
    groups = [kws for kws, levels in KEYWORD_LEVELS if level in levels]
    if not groups:
        return None
    return any(k in text for kws in groups for k in kws)


def part_labels(parts):
    """'(x) ' prefix gives label x; otherwise '' for one part, else a, b, c by position."""
    labels = []
    for i, p in enumerate(parts):
        m = LABEL_RE.match(p.get("part") or "")
        if m:
            labels.append(m.group(1))
        elif len(parts) == 1:
            labels.append("")
        else:
            labels.append(chr(ord("a") + i))
    return labels


def tcb_location(doc_section):
    """Profile tcb.doc_section '<doc>, section "<title>" (...)' -> (doc, title)."""
    text = (doc_section or "").strip()
    m = re.match(r'^([^,\s]+),?\s*section\s+"([^"]+)"', text)
    if m:
        return m.group(1), m.group(2)
    return (text.split(",")[0] or None), None


def read_tcb(md_text, title, source_label):
    """TCB rows from the table under the heading `title` (prototype read_tcb())."""
    rows, inside = [], False
    for line in md_text.splitlines():
        if re.match(r"^#+\s+" + re.escape(title) + r"\s*$", line):
            inside = True
            continue
        if inside and line.startswith("#"):
            break
        if inside and line.startswith("| ") and not line.startswith("| Id"):
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) < 4 or set(cells[0]) <= set("-"):
                continue
            kind_text = cells[-1]
            kind = ("labeled_assumption" if "LABELED ASSUMPTION" in kind_text
                    else "naming" if kind_text.startswith("naming") else "trusted")
            rows.append({"id": cells[0], "item": cells[1][:120], "kind": kind,
                         "source": source_label})
    return rows


def expand_ids(text, known_ids):
    """Known ids mentioned in text, with ranges like A1-A13 expanded to known ids."""
    found = []
    for x in known_ids:
        if re.search(rf"(?<![\w-]){re.escape(x)}(?![\w-])", text):
            found.append(x)
    range_re = r"([A-Za-z]+)(\d+)\s*[-–]\s*\1?(\d+)"
    for m in re.finditer(rf"(?<![\w-]){range_re}(?![\w-])", text):
        prefix, lo, hi = m.group(1), int(m.group(2)), int(m.group(3))
        for x in known_ids:
            if x in found:
                continue
            single = re.fullmatch(rf"{re.escape(prefix)}(\d+)", x)
            ranged = re.fullmatch(range_re, x)
            if single and lo <= int(single.group(1)) <= hi:
                found.append(x)
            elif (ranged and ranged.group(1) == prefix
                  and int(ranged.group(2)) <= hi and lo <= int(ranged.group(3))):
                found.append(x)
    return [x for x in known_ids if x in found]


def yaml_claims_verus(status):
    return status is not None and "in_crate" in str(status)


def threat_ids(rec):
    out = []
    for x in (rec or {}).get("threat_references") or []:
        tid = str(x.get("id") if isinstance(x, dict) else x).strip()
        if tid and tid != "(none)":
            out.append(tid)
    return out


def split_spec_refs(trace):
    if not trace:
        return []
    if isinstance(trace, list):
        return [str(x) for x in trace]
    return [s.strip() for s in str(trace).split(";") if s.strip()]


def build_targets(profile, recs, oracle_rows, tcb_rows, status_source):
    """targets[] plus the levels-vs-oracle and yaml-status-drift details."""
    tcb_ids = [r["id"] for r in tcb_rows]
    tcb_ids += [a.get("id") for a in ((profile.get("tcb") or {}).get("labeled_assumptions") or [])
                if a.get("id")]
    targets, mismatches = [], []
    profile_ids = set()
    for t in profile.get("targets") or []:
        tid = t["id"]
        profile_ids.add(tid)
        rec = recs.get(tid)
        meta = rec or {}
        row = oracle_rows.get(tid)
        row_text = (row["status_text"] + " " + row["residual_text"]) if row else ""
        prof_parts = t.get("parts") or []
        parts, t_mismatch = [], []
        for label, p in zip(part_labels(prof_parts), prof_parts):
            text, where = p.get("part") or "", p.get("where") or ""
            level = p.get("level")
            if level not in LEVELS:
                t_mismatch.append(f"part ({label or '-'}) level {level!r} is not a ladder level")
            elif row is not None and level_supported(level, row_text) is False:
                t_mismatch.append(f"part ({label or '-'}) level {level} has no matching keyword "
                                  f"in the oracle row")
            parts.append({"label": label, "text": text, "level": level,
                          "where": where, "evidence": [where] if where else [],
                          "trusted": expand_ids(text + " " + where, tcb_ids),
                          "components": []})
        if row is None:
            t_mismatch.append("no row in the status oracle")
        for m in t_mismatch:
            mismatches.append(f"{tid}: {m}")
        has_verus = any(p["level"] in VERUS_LEVELS for p in parts)
        yaml_status = meta.get("status")
        drift = None if rec is None else (yaml_claims_verus(yaml_status) != has_verus)
        origin = str(meta.get("origin") or "threat")
        targets.append({
            "id": tid,
            "title": t.get("title"),
            "origin": "capability" if origin.startswith("capability") else "threat",
            "origin_source": "recommendations YAML origin" if meta.get("origin")
                             else "default (no origin in the recommendations YAML)",
            "score": meta.get("priority_score"),
            "property": meta.get("property") or t.get("title"),
            "agent": t.get("agent") or meta.get("agent"),
            "threats": threat_ids(rec),
            "spec_refs": split_spec_refs(meta.get("trace_to_spec")),
            "yaml_id": meta.get("yaml_id"),
            "parts": parts,
            "findings": [],
            "mutations": {"count": None, "caught_by": {"verus": None, "compiler": None, "review": None}},
            "status_source": status_source,
            "oracle": row,
            "oracle_mismatch": t_mismatch,
            "yaml_status": yaml_status,
            "drift": drift,
            "components": [],
            "description": None,
        })
    for oid in oracle_rows:
        if oid not in profile_ids:
            mismatches.append(f"{oid}: oracle row with no profile target")
    return targets, mismatches
