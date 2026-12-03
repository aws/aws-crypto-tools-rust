#!/usr/bin/env python3
"""Independent checks of docs/mpl-verification-dashboard.html and docs/mpl-verification-status.json.

This script does not import the generator modules. It parses the docs itself
and compares the result with the generated files. Python 3 standard library only.

Run from anywhere:  python3 .kiro/mpl-verification-toolkit/dashboard/verify_mpl_dashboard.py
Add --no-verus to skip the fresh Verus runs (the docs result lines are used instead).
Exit code 0 when every check passes, 1 otherwise. One line per check.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
DOCS = REPO / "docs"
JSON_PATH = DOCS / "mpl-verification-status.json"
HTML_PATH = DOCS / "mpl-verification-dashboard.html"
TARGETS_MD = DOCS / "mpl-verification-targets.md"
THREAT_MD = DOCS / "mpl-threat-model.md"
BUGS_MD = DOCS / "mpl-bug-reports" / "README.md"
CARDS = REPO / "dashboard" / "plain-english.json"

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok)))
    print("%s  %s%s" % ("PASS" if ok else "FAIL", name, (": " + detail) if detail else ""))
    return ok


def read(path):
    return Path(path).read_text(encoding="utf-8")


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# ---- independent doc parsers -------------------------------------------------

def doc_ranked():
    text = read(TARGETS_MD)
    start = text.index("## 1. Combined ranked summary")
    end = text.index("## 2. Detailed recommendations")
    out = {}
    for line in text[start:end].split("\n"):
        m = re.match(r"^\| (\d+) \| ([0-9.]+) \| ([TC]) \| ([TC]\d\d) (.*)$", line)
        if m:
            cells = [c.strip() for c in m.group(5).split(" | ")]
            out[m.group(4)] = {"rank": int(m.group(1)), "score": m.group(2), "origin": m.group(3),
                               "status": cells[-1].rstrip("|").strip()}
    return out


def doc_proofs():
    text = read(TARGETS_MD)
    start = text.index("## Proofs written")
    out = {}
    for line in text[start:].split("\n"):
        m = re.match(r"^\| ([TC]\d\d) \| \[`([^`]+)`\]\([^)]*\) \| `verification results:: (\d+) verified, (\d+) errors` \|", line)
        if m:
            out[m.group(1)] = {"file": m.group(2), "verified": int(m.group(3)), "errors": int(m.group(4))}
        elif out and line.startswith("## "):
            break
    return out


def doc_risks():
    text = read(THREAT_MD)
    start = text.index("## Appendix: Threat Risk Matrix")
    out = {}
    head = None
    for line in text[start:].split("\n"):
        if head and line.startswith("## "):
            break
        if line.startswith("| ID | STRIDE"):
            head = [c.strip() for c in line.strip("|").split("|")]
            continue
        m = re.match(r"^\| (TM-MPL-\d{3}) \|", line)
        if m and head:
            cells = [c.strip().replace("*", "") for c in line.strip().strip("|").split("|")]
            col = [i for i, h in enumerate(head) if h.startswith("Risk (851977d)")][0]
            out[m.group(1)] = cells[col]
    return out


def doc_bugs():
    out = {}
    for line in read(BUGS_MD).split("\n"):
        m = re.match(r"^\| \[(BUG-\d\d)\]", line)
        if m:
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            out[m.group(1)] = cells[6]  # Status on main
    return out


def page_text(html):
    body = re.sub(r"<script.*?</script>", "", html, flags=re.S)
    import html as htmllib
    return body, htmllib.unescape(re.sub(r"<[^>]+>", "\x00", body))


def fresh_verus(files, verus):
    out = {}
    for tid, rel in files.items():
        p = subprocess.run([verus, rel], cwd=str(REPO), capture_output=True, text=True, timeout=600)
        m = re.search(r"verification results:: (\d+) verified, (\d+) errors", p.stdout + p.stderr)
        out[tid] = (int(m.group(1)), int(m.group(2))) if m else None
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-verus", action="store_true")
    args = ap.parse_args()

    status = json.loads(read(JSON_PATH))
    html = read(HTML_PATH)
    cards = json.loads(read(CARDS))
    body, text = page_text(html)

    # 1 targets
    ranked = doc_ranked()
    want = ({"T%02d" % i for i in range(1, 28)} - {"T08"}) | ({"C%02d" % i for i in range(1, 9)} - {"C06"})
    jt = {t["id"]: t for t in status["targets"]}
    nT = sum(1 for k in jt if k.startswith("T"))
    nC = sum(1 for k in jt if k.startswith("C"))
    check("targets-33", set(ranked) == want and set(jt) == want and len(jt) == 33 and (nT, nC) == (26, 7),
          "doc %d, json %d (%d T, %d C)" % (len(ranked), len(jt), nT, nC))

    # 2 score and rank
    bad = [k for k, v in ranked.items() if k in jt and (jt[k]["rank"], jt[k]["score"]) != (v["rank"], v["score"])]
    check("score-rank-equal-docs", not bad, "differ: %s" % bad if bad else "33 rows equal")

    # 3 threats
    risks = doc_risks()
    jth = {t["id"]: t for t in status["threats"]}
    ids = {"TM-MPL-%03d" % i for i in range(1, 27)}
    bad = [k for k in ids if jth.get(k, {}).get("risk") != risks.get(k)]
    check("threats-26-ratings", set(risks) == ids and set(jth) == ids and not bad,
          "differ: %s" % bad if bad else "26 ratings equal the Appendix")

    # 4 bugs
    bugs = doc_bugs()
    open_ids = sorted(k for k, v in bugs.items() if not v.startswith("Fixed"))
    jb = {b["id"]: b for b in status["bugs"]}
    jopen = sorted(k for k, b in jb.items() if b["open"])
    check("bugs-10-7-open-3-fixed", sorted(bugs) == ["BUG-%02d" % i for i in range(1, 11)] and
          len(open_ids) == 7 and len(bugs) - len(open_ids) == 3 and jopen == open_ids and set(jb) == set(bugs),
          "open %s" % ",".join(open_ids))

    # 5 proofs, docs and fresh run
    dp = doc_proofs()
    jp = {p["target"]: p for p in status["proofs"]}
    files = {t: dp[t]["file"] if "/" in dp[t]["file"] else "verus-proofs/" + dp[t]["file"] for t in dp}
    check("proofs-30", len(dp) == 30 and set(dp) == set(jp) and len(status["proofs"]) == 30,
          "docs %d, json %d" % (len(dp), len(jp)))
    jres = {t: (p["verified"], p["errors"]) for t, p in jp.items()}
    dres = {t: (v["verified"], v["errors"]) for t, v in dp.items()}
    check("json-results-equal-docs", jres == dres, "30 result lines equal" if jres == dres else "differ")
    if args.no_verus:
        fresh = dict(dres)
        print("SKIP  fresh Verus run (--no-verus), docs results used for the checks below")
    else:
        verus = os.environ.get("VERUS_BIN") or os.path.expanduser("~/verus/verus")
        if not (os.path.isfile(verus) or shutil.which(verus)):
            check("fresh-verus-run", False, "no Verus binary at %s" % verus)
            fresh = dict(dres)
        else:
            fresh = fresh_verus({t: files[t] for t in dp}, verus)
            check("fresh-verus-run-equals-json-and-docs", fresh == jres == dres,
                  "30 fresh results equal" if fresh == jres == dres else
                  "differ: %s" % [t for t in dp if fresh.get(t) != jres.get(t)])

    # 6 intentional failing checks
    exp = {t: v.get("expected_failures", []) for t, v in cards["proofs"].items()}
    total = sum(e for (_v, e) in fresh.values() if e is not None)
    failing_targets = sorted(t for t, r in fresh.items() if r and r[1] > 0)
    want_t = ["T02", "T06", "T09", "T10", "T11", "T13", "T14", "T17", "T26", "T27"]
    exp_total = sum(len(v) for v in exp.values())
    check("failing-checks-20-over-10-targets", total == 20 and failing_targets == want_t and exp_total == 20 and
          sorted(t for t, v in exp.items() if v) == want_t and status["summary"]["proofs"]["intentional_failing_checks"] == 20,
          "%d over %s" % (total, ",".join(failing_targets)))

    # 7 cards
    empty = []
    for t in want:
        c = cards["targets"].get(t)
        d = jt[t].get("description") or {}
        for f in ("title", "area", "risk", "checks", "not_shown"):
            if not c or not c.get(f) or not d.get(f):
                empty.append("%s.%s" % (t, f))
        if not c or "notes" not in c or d.get("notes") != c.get("notes"):
            empty.append("%s.notes" % t)
    check("no-empty-card", not empty, "empty: %s" % empty[:5] if empty else "33 cards, 5 text fields each; notes may be an empty list")
    t27 = jt["T27"]
    check("t27-provisional", "provisional" in (t27["description"]["title"].lower()) and
          re.search(r"T27[^\x00]*", text) is not None and "provisional" in text.lower(),
          "card title and page say provisional")

    # 8 levels, independently
    levels = {}
    for t, v in ranked.items():
        s = v["status"]
        if s.startswith("None yet"):
            levels[t] = "not_started"
        elif not re.match(r"(Partly proved|Proved) \(model level", s) and "Mahnush_Verus" in s:
            levels[t] = "in_crate_other_branch"
        elif t in fresh and fresh[t]:
            levels[t] = "model_partly" if fresh[t][1] > 0 else "model_proved"
        else:
            levels[t] = "unknown"
    counts = {k: sum(1 for x in levels.values() if x == k) for k in
              ("in_crate", "in_crate_other_branch", "model_proved", "model_partly", "not_started")}
    check("level-counts-0-1-20-10-2",
          [counts[k] for k in ("in_crate", "in_crate_other_branch", "model_proved", "model_partly", "not_started")] == [0, 1, 20, 10, 2]
          and counts == status["level_counts"] and all(jt[t]["parts"][0]["level"] == levels[t] for t in jt),
          str(counts))

    # 9 coverage counts from the links
    proof_levels = ("model_proved", "model_partly")
    cov = {"covered": 0, "partly": 0, "none": 0}
    for tid, th in jth.items():
        linked = [l["target"] for l in th["links"] if l["relation"] == "covers"]
        have = [levels.get(t) in proof_levels for t in linked]
        if linked and all(have):
            cov["covered"] += 1
        elif linked and any(have):
            cov["partly"] += 1
        else:
            cov["none"] += 1
    tc = status["threat_coverage"]
    check("coverage-consistent-with-links",
          cov == {"covered": tc["covered"], "partly": tc["partly"], "none": tc["none"]} and
          sum(cov.values()) == tc["total"] == 26, str(cov))

    # 10 hashes
    stale = []
    for t, p in jp.items():
        f = REPO / files[t]
        if not f.is_file() or sha256(f) != p["sha256"]:
            stale.append(t)
    check("sha256-not-stale", not stale and not any(p["stale"] for p in jp.values()),
          "STALE: %s" % stale if stale else "30 hashes equal, 0 stale")

    # 11 ids in the HTML
    ids_all = sorted(want) + sorted(ids) + sorted(bugs) + sorted(Path(files[t]).name for t in dp)
    missing = [i for i in ids_all if i not in body]
    check("html-has-all-ids", not missing, "missing: %s" % missing[:5] if missing else "%d ids found" % len(ids_all))

    # 12 offline
    scripts = re.findall(r"<script[^>]*>(.*?)</script>", html, flags=re.S)
    own = [s for s in scripts if len(s) < 200000 and not s.lstrip().startswith("{")]
    net = {
        "script src": len(re.findall(r"<script[^>]*\ssrc=", html)),
        "link stylesheet": len(re.findall(r"<link[^>]*stylesheet", html, flags=re.I)),
        "img src": len(re.findall(r"<img[^>]*\ssrc=", body)),
        "fetch( XMLHttpRequest import( in page script": sum(len(re.findall(r"fetch\(|XMLHttpRequest|\bimport\(", s)) for s in own),
        "http(s) in page script": sum(len(re.findall(r"https?://", s)) for s in own),
    }
    check("offline-no-network-use", not any(net.values()), str(net))
    stray = [m for m in re.findall(r"https?://[^\s\"'<>]+", body)]
    anchors = re.findall(r"<a [^>]*href=\"(https?://[^\"]+)\"", body)
    check("http-only-in-anchors", len(stray) == len(anchors), "%d urls, %d in anchors" % (len(stray), len(anchors)))

    # 13 words
    dashes = re.findall(r"[\u2014\u2013]", text)
    check("no-em-or-en-dash-in-page-text", not dashes, "%d found" % len(dashes))
    inc = re.findall(r"\b(master|slave|whitelist|blacklist)s?\b", text, flags=re.I)
    check("inclusive-language", not inc, "found %s" % sorted(set(inc)) if inc else "none")
    bad_claims = []
    for m in re.finditer(r"mitigat\w*", text, flags=re.I):
        window = text[max(0, m.start() - 300):m.start()].lower()
        if not re.search(r"\b(not|no|nor|never)\b", window):
            bad_claims.append(text[max(0, m.start() - 60):m.end() + 20].replace("\x00", " "))
    for m in re.finditer(r"\bsecure\b|\bsecurity (is )?(proved|guaranteed)\b", text, flags=re.I):
        bad_claims.append(text[max(0, m.start() - 40):m.end() + 20])
    for m in re.finditer(r"verified", text):
        ctx = text[max(0, m.start() - 12):m.end() + 12]
        if not re.search(r"(\d+|N) verified, (\d+|M) errors", ctx):
            bad_claims.append(ctx.replace("\x00", " "))
    check("no-banned-claim-words", not bad_claims, "%d bad: %s" % (len(bad_claims), bad_claims[:3]) if bad_claims else
          "mitigated only after a negation, verified only in a Verus result line, no secure")
    check("model-level-statement-present", status["scope_statement"] in text, status["scope_statement"][:60])

    # 14 git state
    def git(*a):
        return subprocess.run(["git", "-C", str(REPO)] + list(a), capture_output=True, text=True)
    d = git("diff", "--quiet", "HEAD", "--", "mpl", "prim", "esdk", "verus-proofs", "dashboard")
    check("git-diff-empty-mpl-prim-esdk-verus-proofs-dashboard", d.returncode == 0)
    names = [n for n in git("diff", "--name-only", "HEAD", "--", "docs").stdout.split() if n]
    new = {"docs/mpl-verification-dashboard.html", "docs/mpl-verification-status.json"}
    untracked = [n for n in git("ls-files", "--others", "--exclude-standard", "docs").stdout.split() if n]
    check("docs-changes-only-the-two-new-files", set(names) <= new and set(untracked) <= new,
          "diff %s, untracked %s" % (names, untracked))

    failed = [n for n, ok in RESULTS if not ok]
    print("\n%d checks, %d failed" % (len(RESULTS), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
