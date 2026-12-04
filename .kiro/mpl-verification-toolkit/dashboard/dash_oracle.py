"""Status, levels and targets for the MPL.

The ladder has five levels. Their labels and meanings are read at generation
time from the plain-language cards (honesty_levels), never typed twice. A
level is written once, in profile targets[].parts[].level. The generator
cross-checks it against three other places:

  (a) the fresh Verus run of the target's proof file,
  (b) the "Proofs written" table of docs/mpl-verification-targets.md,
  (c) the section 1 ranked table of the same doc.

The recommendations YAML supplies metadata only; its proof_status text is
compared, never used as a level.
"""
import re

import dash_mpl

# The ladder, strongest first. Only `in_crate` is a Verus result on the shipped
# code, and it is the only green level. No target is at that level on this branch.
LEVEL_KEYS = ("in_crate", "in_crate_other_branch", "model_proved", "model_partly", "not_started")
LEVEL_COLORS = {
    "in_crate": "#1b7f3b",
    "in_crate_other_branch": "#0e7c86",
    "model_proved": "#2f6fb0",
    "model_partly": "#b7791f",
    "not_started": "#8a8a8a",
}
VERUS_LEVELS = {"in_crate"}
# Levels that count as a proof on this branch (a model proof, even with an intentional failing check).
PROOF_LEVELS = {"in_crate", "model_proved", "model_partly"}

LABEL_RE = re.compile(r"^\((\w)\)\s*")


def levels_from_cards(cards):
    """(levels, colors, meanings) from the cards' honesty_levels.

    levels:   key -> "<rank> <label>" (the renderer strips the number for chips)
    meanings: key -> the card text
    Raises dash_mpl.DocError when the keys differ from LEVEL_KEYS.
    """
    rows = {r.get("key"): r for r in cards.get("honesty_levels") or []}
    if set(rows) != set(LEVEL_KEYS):
        raise dash_mpl.DocError("honesty_levels keys " + ", ".join(sorted(map(str, rows)))
                                + " differ from the ladder " + ", ".join(LEVEL_KEYS))
    levels = {k: f"{rows[k].get('rank')} {rows[k].get('label')}" for k in LEVEL_KEYS}
    meanings = {k: rows[k].get("text") for k in LEVEL_KEYS}
    return levels, dict(LEVEL_COLORS), meanings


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


def run_level(proof):
    """The level a fresh run supports: errors > 0 is model_partly, else model_proved."""
    return "model_partly" if proof["errors"] > 0 else "model_proved"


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
    out, depth, cur = [], 0, ""
    for ch in str(trace):
        if ch == ";" and depth == 0:
            out.append(cur)
            cur = ""
            continue
        depth += (ch == "(") - (ch == ")" and depth > 0)
        cur += ch
    out.append(cur)
    return [x.strip() for x in out if x.strip()]


def score_key(text):
    try:
        return float(str(text).split()[0])
    except (ValueError, IndexError):
        return None


def build_targets(profile, recs, ranked, doc_proofs, proofs, status_source, mutations=None):
    """targets[] plus the levels-vs-run details.

    ranked: parse_ranked active rows. doc_proofs: parse_proofs_written rows.
    proofs: {target id: run record} (empty with --no-verify). Score, rank,
    origin, agent and effort are copied from the ranked table, never computed.
    """
    mutations = mutations or {}
    targets, mismatches, profile_ids = [], [], set()
    for t in profile.get("targets") or []:
        tid = t["id"]
        profile_ids.add(tid)
        rec = recs.get(tid)
        meta = rec or {}
        row = ranked.get(tid)
        doc_row = doc_proofs.get(tid)
        run = proofs.get(tid)
        prof_parts = t.get("parts") or []
        parts, t_mismatch = [], []
        for label, p in zip(part_labels(prof_parts), prof_parts):
            level = p.get("level")
            where = p.get("where") or ""
            if level not in LEVEL_KEYS:
                t_mismatch.append(f"level {level!r} is not a ladder level")
            else:
                if row is None:
                    t_mismatch.append("no row in the section 1 ranked table")
                else:
                    want = dash_mpl.doc_level(row["proof_status_doc"])
                    if want is None:
                        t_mismatch.append("section 1 status text is not a canonical status string")
                    elif want != level:
                        t_mismatch.append(f"level {level}, but the section 1 table says {want}")
                if doc_row is not None:
                    want = dash_mpl.doc_level(doc_row["status"])
                    if want != level:
                        t_mismatch.append(f"level {level}, but the Proofs written table says {want}")
                elif level in ("model_proved", "model_partly"):
                    t_mismatch.append(f"level {level}, but the Proofs written table has no row")
                if run is not None:
                    want = run_level(run)
                    if want != level:
                        t_mismatch.append(f"level {level}, but the fresh Verus run says {want} "
                                          f"({run['result_line']})")
                elif level in ("model_proved", "model_partly") and proofs:
                    t_mismatch.append(f"level {level}, but no proof file was run for {tid}")
            parts.append({"label": label, "text": p.get("part") or "", "level": level,
                          "where": where, "evidence": [where] if where else [],
                          "trusted": [], "components": []})
        for m in t_mismatch:
            mismatches.append(f"{tid}: {m}")
        yaml_status = meta.get("proof_status")
        yaml_level = dash_mpl.doc_level(yaml_status) if yaml_status else None
        levels = {p["level"] for p in parts}
        drift = None if rec is None or not yaml_status else (yaml_level not in levels)
        origin = (row or {}).get("origin") or str(meta.get("origin") or "threat-driven")
        origin = "capability" if origin.startswith("capab") else "threat"
        targets.append({
            "id": tid,
            "title": t.get("title"),
            "origin": origin,
            "origin_source": "section 1 ranked table (column T or C)" if row
                             else "default (no row in the section 1 ranked table)",
            "rank": (row or {}).get("rank"),
            "score": (row or {}).get("score"),
            "effort": (row or {}).get("effort"),
            "property": (row or {}).get("property_doc") or meta.get("property") or t.get("title"),
            "agent": (row or {}).get("agent") or t.get("agent") or meta.get("agent"),
            "refs_doc": (row or {}).get("refs_doc"),
            "threats": threat_ids(rec),
            "spec_refs": split_spec_refs(meta.get("trace_to_spec")),
            "yaml_id": meta.get("yaml_id"),
            "yaml_score": None if meta.get("priority_score") is None else str(meta.get("priority_score")),
            "parts": parts,
            "findings": [],
            "mutation_line": mutations.get(tid),
            "status_source": status_source,
            "oracle": None if row is None else {
                "status_text": row["proof_status_doc"],
                "proofs_written_status": (doc_row or {}).get("status"),
                "proofs_written_result": (doc_row or {}).get("result_line"),
            },
            "oracle_mismatch": t_mismatch,
            "yaml_status": yaml_status,
            "drift": drift,
            "components": [],
            "description": None,
            "proof": None,
            "bugs": [],
        })
    for oid in ranked:
        if oid not in profile_ids:
            mismatches.append(f"{oid}: row in the section 1 table with no profile target")
    return targets, mismatches
