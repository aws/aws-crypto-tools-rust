"""MPL data: doc parsers, the plain-language cards and the proof runs.

The table parsers (parse_ranked, parse_proofs_written, parse_bugs, section,
split_row, split_row_code, clean_md) are ported from the existing prototype
dashboard/generate_dashboard.py (parse_doc_proof_rows is renamed
parse_proofs_written). The prototype is not imported, so it stays untouched.

Every parser takes text and returns plain data. Nothing here writes a file.
A proof result is only ever taken from a Verus run made now (run_proofs).
"""
import hashlib
import json
import os
import re
import shutil
import subprocess

from dash_counts import CountError, ToolMissing

RESULT_RE = re.compile(r"verification results:: (\d+) verified, (\d+) errors")
PROOF_HEAD_RE = re.compile(r"^##\s+([TC]\d{2}):")


class DocError(Exception):
    """A doc table or section is not in the expected shape."""


# ---------------------------------------------------------------- table helpers

def split_row(line):
    """Split a Markdown table row on unescaped pipes."""
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|") and not line.endswith("\\|"):
        line = line[:-1]
    return [c.strip() for c in re.split(r"(?<!\\)\|", line)]


def split_row_code(line):
    """Like split_row, but a pipe inside a backtick code span does not split the row."""
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|") and not line.endswith("\\|"):
        line = line[:-1]
    cells, cur, in_code, i = [], "", False, 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line) and line[i + 1] == "|":
            cur += "\\|"
            i += 2
            continue
        if ch == "`":
            in_code = not in_code
        if ch == "|" and not in_code:
            cells.append(cur.strip())
            cur = ""
        else:
            cur += ch
        i += 1
    cells.append(cur.strip())
    return cells


def section(text, start, end=None):
    """The text after the first line matching `start`, up to the first match of `end`."""
    m = re.search(start, text, re.M)
    if not m:
        raise DocError(f"section not found: {start}")
    rest = text[m.end():]
    if end:
        e = re.search(end, rest, re.M)
        if e:
            rest = rest[:e.start()]
    return rest


def clean_md(s):
    s = s.replace("\\|", "|")
    s = re.sub(r"\*\*(.+?)\*\*", r"\1", s)
    return s.strip()


# ---------------------------------------------------------------- doc parsers

def parse_ranked(md):
    """Section 1 ranked table of docs/mpl-verification-targets.md.

    Returns (active, retired). Nine cells per row: rank, score, origin T/C,
    target, property, agent, ref, effort, proof status. The score and rank are
    recorded as the doc writes them; nothing is recomputed.
    """
    body = section(md, r"^## 1\. Combined ranked summary", r"^## 2\. ")
    active, retired = {}, {}
    for line in body.split("\n"):
        if not line.startswith("|"):
            continue
        cells = split_row(line)
        if len(cells) != 9:
            continue
        m = re.match(r"^([TC]\d{2})\b\s*(.*)$", cells[3])
        if not m:
            continue
        tid, name = m.group(1), m.group(2)
        origin = "threat" if cells[2] == "T" else "capability"
        if re.fullmatch(r"\d+", cells[0]):
            active[tid] = {
                "rank": int(cells[0]),
                "score": cells[1],
                "origin": origin,
                "technical_name": clean_md(name).replace("`", ""),
                "property_doc": clean_md(cells[4]),
                "agent": cells[5],
                "refs_doc": cells[6],
                "effort": cells[7],
                "proof_status_doc": clean_md(cells[8]),
            }
        elif cells[1] == "Retired":
            retired[tid] = {"technical_name": clean_md(name).replace("`", ""), "origin": origin}
    return active, retired


def parse_proofs_written(md):
    """The "Proofs written" table: target -> file, result line, status, assumptions."""
    body = section(md, r"^## Proofs written", r"^Canonical status strings")
    rows = {}
    for line in body.split("\n"):
        if not line.startswith("| "):
            continue
        cells = split_row_code(line)
        if len(cells) != 5 or not re.fullmatch(r"[TC]\d{2}", cells[0]) or not cells[1].startswith("[`"):
            continue
        fm = re.match(r"\[`([^`]+)`\]", cells[1])
        rm = RESULT_RE.search(cells[2])
        if not rm:
            continue
        rows[cells[0]] = {
            "file": fm.group(1),
            "result_line": cells[2].strip("`"),
            "verified": int(rm.group(1)),
            "errors": int(rm.group(2)),
            "status": clean_md(cells[3]),
            "assumptions_cell": clean_md(cells[4]),
        }
    return rows


def parse_bugs(readme):
    """BUG rows of docs/mpl-bug-reports/README.md. A bug is open unless its status starts with Fixed."""
    bugs = []
    for line in readme.split("\n"):
        if not line.startswith("| [BUG-"):
            continue
        c = split_row(line)
        if len(c) != 10:
            raise DocError(f"bug row has {len(c)} cells: {line[:60]}")
        status = clean_md(c[6])
        bugs.append({
            "id": re.match(r"\[(BUG-\d+)\]", c[0]).group(1),
            "title_doc": clean_md(c[1]),
            "component": clean_md(c[2]),
            "severity": clean_md(c[3]),
            "confidence": clean_md(c[4]),
            "spec_conflict": clean_md(c[5]),
            "status_doc": status,
            "open": not status.lower().startswith("fixed"),
            "threats": sorted(set(re.findall(r"TM-MPL-\d{3}", c[7]))),
            "targets": sorted(set(re.findall(r"\b([TC]\d{2})\b", c[8]))),
            "priority_doc": clean_md(c[9]),
        })
    return bugs


def parse_stride_tables(tm):
    """Threat id -> {title, component} from the three-cell STRIDE tables (first row per id)."""
    out = {}
    for line in tm.split("\n"):
        if not line.startswith("| TM-MPL-"):
            continue
        cells = split_row(line)
        if len(cells) == 3 and re.fullmatch(r"TM-MPL-\d{3}", cells[0]) and cells[0] not in out:
            out[cells[0]] = {"title": clean_md(cells[1]),
                             "component": clean_md(cells[2]).replace("`", "")}
    return out


def parse_risk_matrix(tm):
    """Appendix risk matrix. The last `Risk (...)` column is the current rating."""
    lines = tm.split("\n")
    for i, line in enumerate(lines):
        if line.startswith("| ID | STRIDE | Severity | Likelihood | Risk"):
            header = split_row(line)
            risk_idx = max(j for j, h in enumerate(header) if h.startswith("Risk"))
            out = {}
            for row in lines[i + 2:]:
                if not row.startswith("| TM-MPL-"):
                    break
                c = split_row(row)
                out[c[0]] = {"stride": c[1], "severity": clean_md(c[2]),
                             "likelihood": clean_md(c[3]), "risk": clean_md(c[risk_idx]),
                             "risk_column": header[risk_idx]}
            return out
    return {}


def parse_bug_threat_mapping(tm):
    """The "Bug to threat mapping" table of docs/mpl-threat-model.md.

    Returns {BUG-nn: {"open": bool, "threats": [TM-MPL-nnn]}}. Rows such as BUG-05(a)
    and BUG-05(b) are merged: the bug is open if any row is open, and the threats are
    joined. A bare three-digit number in the threats cell ("018, 023") is a threat id.
    """
    out = {}
    for line in tm.split("\n"):
        cells = split_row(line) if line.startswith("| BUG-") else None
        if not cells or len(cells) < 3:
            continue
        m = re.match(r"^(BUG-\d+)", cells[0])
        if not m:
            continue
        status = clean_md(cells[1]).lower()
        threats = set(re.findall(r"TM-MPL-\d{3}", cells[2]))
        threats |= {"TM-MPL-" + n for n in re.findall(r"(?<![\w-])(\d{3})(?![\w-])", clean_md(cells[2]))}
        rec = out.setdefault(m.group(1), {"open": False, "threats": set()})
        rec["open"] = rec["open"] or not status.startswith("fixed")
        rec["threats"] |= threats
    return {k: {"open": v["open"], "threats": sorted(v["threats"])} for k, v in out.items()}


def parse_mutation_lines(readme):
    """Per proof section `## Tnn:` of verus-proofs/README.md: the first line that starts
    `- Mutation checks`, verbatim without the list marker. None when the section has none."""
    out, cur = {}, None
    for line in readme.split("\n"):
        h = PROOF_HEAD_RE.match(line)
        if h:
            cur = h.group(1)
            out[cur] = None
        elif line.startswith("## "):
            cur = None
        elif cur and out[cur] is None and line.startswith("- Mutation checks"):
            out[cur] = line[2:].strip()
    return out


def doc_level(status_text):
    """The ladder level a docs status string names, or None when it is not a canonical string."""
    s = status_text or ""
    if s.startswith("None"):
        return "not_started"
    if s.startswith("Partly proved (model level"):
        return "model_partly"
    if s.startswith("Proved (model level"):
        return "model_proved"
    if s.startswith("Partly proved (in-crate") and "Mahnush_Verus" in s and "not on this branch" in s:
        return "in_crate_other_branch"
    return None


# ---------------------------------------------------------------- cards

CARD_KEYS = ("honesty_levels", "targets", "proofs", "hypotheses", "bugs", "glossary",
             "page_rules", "evidence_labels")


def load_cards(text):
    """dashboard/plain-english.json as a dict; raises DocError when a key is missing."""
    try:
        cards = json.loads(text)
    except ValueError as e:
        raise DocError(f"plain-english cards are not valid JSON: {e}") from e
    missing = [k for k in CARD_KEYS if k not in cards]
    if missing:
        raise DocError("plain-english cards lack: " + ", ".join(missing))
    return cards


# ---------------------------------------------------------------- Verus

def sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def find_verus(profile=None):
    """VERUS_BIN, else the profile's toolchain.verus_binary, else ~/verus/verus, else PATH."""
    cands = []
    if os.environ.get("VERUS_BIN"):
        cands.append(os.environ["VERUS_BIN"])
    prof = ((profile or {}).get("toolchain") or {}).get("verus_binary")
    if prof:
        cands.append(os.path.expanduser(prof))
    cands.append(os.path.expanduser("~/verus/verus"))
    w = shutil.which("verus")
    if w:
        cands.append(w)
    for c in cands:
        if c and os.access(c, os.X_OK):
            return c
    return None


def verus_version(binary):
    """(version, platform text) from `verus --version`; ('', '') when it cannot run."""
    try:
        p = subprocess.run([binary, "--version"], capture_output=True, text=True)
    except OSError:
        return "", ""
    ver, extra = "", []
    for line in p.stdout.split("\n"):
        line = line.strip()
        if line.startswith("Version:"):
            ver = line.split(":", 1)[1].strip()
        elif line.startswith(("Profile:", "Platform:", "Toolchain:")):
            extra.append(line.split(":", 1)[1].strip())
    return ver, ", ".join(extra)


def enclosing_fn(text, line_no):
    """Name of the nearest `fn` at or above a 1-based line, or '?'."""
    lines = text.split("\n")
    for i in range(min(line_no, len(lines)) - 1, -1, -1):
        m = re.search(r"\bfn\s+(\w+)\s*[(<]", lines[i])
        if m:
            return m.group(1)
    return "?"


def parse_verus_output(out, rel, source_text):
    """(verified, errors, failing function names) from one Verus run's output.

    The result line is the last `verification results::` line. A failing function
    is the nearest `fn` above the line of an `error` located in `rel`.
    """
    rm = None
    for m in RESULT_RE.finditer(out):
        rm = m
    if not rm:
        return None
    failing, kind = [], None
    for ln in out.split("\n"):
        km = re.match(r"^(error|warning|note)(\[[^\]]*\])?:\s*(.*)$", ln)
        if km:
            kind = km.group(1) if not km.group(3).startswith("aborting") else None
            continue
        am = re.match(r"^\s*-->\s+(\S+?):(\d+):\d+", ln)
        if am and kind == "error" and am.group(1) == rel:
            name = enclosing_fn(source_text, int(am.group(2)))
            if name not in failing:
                failing.append(name)
    return int(rm.group(1)), int(rm.group(2)), failing


def run_proof(binary, repo, rel, target, expected, doc_row=None):
    """Run Verus on one proof file (shell=False, from the repo root) and return its record.

    Raises CountError for a missing file or a missing result line, ToolMissing when the
    binary cannot start. A failing function that is not expected, or an expected one that
    did not fail, is recorded (unexpected, missing_expected); the failing-checks-expected
    check decides what to do with it.
    """
    path = os.path.join(repo, rel)
    if not os.path.isfile(path):
        raise CountError(f"proof file {rel} not found")
    sha_before = sha256_file(path)
    with open(path, encoding="utf-8") as f:
        source_text = f.read()
    try:
        p = subprocess.run([binary, rel], cwd=repo, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True)
    except (FileNotFoundError, PermissionError, OSError) as e:
        raise ToolMissing(f"{binary!r} could not start: {e}") from e
    out = p.stdout or ""
    parsed = parse_verus_output(out, rel, source_text)
    if parsed is None:
        raise CountError(f"{rel}: no 'verification results::' line from Verus (exit {p.returncode}); "
                         f"last output: {out[-300:]!r}")
    verified, errors, failing = parsed
    sha_after = sha256_file(path)
    expected = list(expected or [])
    rec = {
        "target": target,
        "file": rel,
        "command": f"verus {rel}",
        "verified": verified,
        "errors": errors,
        "exit_code": p.returncode,
        "result_line": f"verification results:: {verified} verified, {errors} errors",
        "failing": failing,
        "expected_failures": expected,
        "unexpected": sorted(set(failing) - set(expected)),
        "missing_expected": sorted(set(expected) - set(failing)),
        "located_matches_errors": len(failing) == errors,
        "sha256": sha_before,
        "stale": sha_before != sha_after,
    }
    rec["docs_result_line"] = (doc_row or {}).get("result_line")
    rec["docs_match"] = (None if doc_row is None
                         else (doc_row["verified"], doc_row["errors"]) == (verified, errors))
    return rec


def run_proofs(binary, repo, entries, log=print):
    """Run every entry {target, file, expected, doc_row} in order; return records."""
    out = []
    for e in entries:
        log(f"verus {e['file']}")
        rec = run_proof(binary, repo, e["file"], e["target"], e.get("expected"), e.get("doc_row"))
        log(f"  -> {rec['result_line']}")
        out.append(rec)
    return out


def models_summary(records, cmd, version, platform):
    return {"available": True, "files": len(records),
            "verified": sum(r["verified"] for r in records),
            "errors": sum(r["errors"] for r in records),
            "per_file": {r["file"]: r["verified"] for r in records},
            "cmd": cmd, "verus_version": version, "platform": platform}


def unavailable_models(reason, cmd):
    return {"available": False, "reason": reason, "cmd": cmd}
