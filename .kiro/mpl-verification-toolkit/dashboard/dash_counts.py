"""Live verification counts, read through the profile.

Every command comes from the profile: crates[].cache_bust, crates[].verify_cmd
(run once; it runs every feature set) and models.verify_cmd. A count is only
ever taken from the raw log of a run made now; never from a doc or an old run.
"""
import re
import shlex
import subprocess

FEATURE_RE = re.compile(r"cargo verus verify\s*(.*)$")
RESULT_RE = re.compile(r"^verification results:: (\d+) verified, (\d+) errors$")
MODEL_RE = re.compile(r"^== Verifying (\S+) ==$")


class CountError(Exception):
    """A missing result line or a non-zero error count (hard failure)."""


class ToolMissing(Exception):
    """The command could not start (toolchain missing)."""


def trim_cache_bust(text):
    """The cache-bust command is the profile text up to the first ' (' if any.

    Example from the ESDK profile: "touch prim/src/lib.rs (or the changed
    prim/src/*.rs file)" -> "touch prim/src/lib.rs".
    """
    text = (text or "").strip()
    i = text.find(" (")
    return (text[:i] if i >= 0 else text).strip()


def run_cmd(cmd, cwd):
    """Run one profile command with shell=False; return (returncode, output)."""
    argv = shlex.split(cmd)
    if not argv:
        raise ToolMissing(f"empty command {cmd!r}")
    try:
        # One stream, in order: cargo prints `Checking` on stderr and Verus
        # prints its result line on stdout.
        p = subprocess.run(argv, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    except (FileNotFoundError, PermissionError, OSError) as e:
        raise ToolMissing(f"{cmd!r} could not start: {e}") from e
    return p.returncode, p.stdout or ""


def parse_crate_log(log, crate_name, feature_sets, cmd):
    """Apply the result-line rule to one crate's raw log.

    A line matching `cargo verus verify ...` (not starting with '#') starts a
    feature set; the first `verification results::` line after
    `Checking <crate_name> v` is that set's count. Raises CountError unless
    there is exactly one 0-error entry per feature set.
    """
    entries, feature_args, want = [], None, False
    for i, raw in enumerate(log.splitlines(), start=1):
        line = raw.strip()
        m = FEATURE_RE.search(line)
        if m and not line.startswith("#"):
            feature_args, want = m.group(1).strip(), False
            continue
        if line.startswith(f"Checking {crate_name} v"):
            want = True
            continue
        r = RESULT_RE.match(line)
        if r and want:
            entries.append({
                "crate": crate_name, "feature_args": feature_args or "",
                "verified": int(r.group(1)), "errors": int(r.group(2)),
                "cmd": cmd, "cache_busted": True,
                "raw_line": line, "line_index": i,
            })
            want = False
    expected = len(feature_sets)
    if len(entries) != expected:
        raise CountError(f"{crate_name}: expected {expected} result lines after "
                         f"'Checking {crate_name} v', found {len(entries)}")
    bad = [e for e in entries if e["errors"]]
    if bad:
        raise CountError(f"{crate_name}: non-zero errors: " +
                         "; ".join(f"[{e['feature_args'] or 'default'}] {e['raw_line']}" for e in bad))
    return entries


def parse_models_log(log, expected_files, cmd):
    """Map each `== Verifying <file> ==` to its next result line and sum."""
    per_file, current = {}, None
    for raw in log.splitlines():
        line = raw.strip()
        m = MODEL_RE.match(line)
        if m:
            current = m.group(1)
            continue
        r = RESULT_RE.match(line)
        if r and current:
            if int(r.group(2)):
                raise CountError(f"model {current}: {line}")
            per_file[current] = int(r.group(1))
            current = None
    if set(per_file) != set(expected_files):
        missing = sorted(set(expected_files) - set(per_file))
        extra = sorted(set(per_file) - set(expected_files))
        raise CountError(f"models: result files differ from profile models.files[] "
                         f"(missing {missing}, not in profile {extra})")
    return {"verified": sum(per_file.values()), "errors": 0, "files": len(per_file),
            "per_file": per_file, "cmd": cmd}


def unavailable_counts(profile, reason):
    out = []
    for c in profile.get("crates") or []:
        if not (c.get("verify_cmd") or "").strip():
            continue
        for fs in c.get("feature_sets") or [{"args": ""}]:
            out.append({"crate": c.get("name"), "feature_args": fs.get("args", ""),
                        "available": False, "reason": reason, "cmd": c.get("verify_cmd")})
    return out


def run_counts(profile, repo, no_verify=False, log=print):
    """Return (counts[], models{}) for the profile; raise CountError on a hard failure."""
    models_prof = profile.get("models") or {}
    models_cmd = models_prof.get("verify_cmd") or ""
    if no_verify:
        reason = "skipped (--no-verify)"
        return (unavailable_counts(profile, reason),
                {"available": False, "reason": reason, "cmd": models_cmd})
    counts = []
    for c in profile.get("crates") or []:
        cmd = (c.get("verify_cmd") or "").strip()
        if not cmd:
            continue
        name = c.get("name")
        feature_sets = c.get("feature_sets") or []
        try:
            bust = trim_cache_bust(c.get("cache_bust"))
            if bust:
                log(f"cache bust: {bust}")
                run_cmd(bust, repo)
            log(f"run: {cmd}")
            rc, out = run_cmd(cmd, repo)
        except ToolMissing as e:
            for fs in feature_sets:
                counts.append({"crate": name, "feature_args": fs.get("args", ""),
                               "available": False, "reason": str(e), "cmd": cmd})
            continue
        try:
            counts.extend(parse_crate_log(out, name, feature_sets, cmd))
        except CountError as e:
            raise CountError(f"{e} (command exit status {rc})") from e
    models = {"available": False, "reason": "no models.verify_cmd in profile", "cmd": models_cmd}
    if models_cmd.strip():
        try:
            log(f"run: {models_cmd}")
            rc, out = run_cmd(models_cmd, repo)
        except ToolMissing as e:
            models = {"available": False, "reason": str(e), "cmd": models_cmd}
        else:
            files = [f.get("file") for f in models_prof.get("files") or []]
            try:
                models = parse_models_log(out, files, models_cmd)
            except CountError as e:
                raise CountError(f"{e} (command exit status {rc})") from e
    return counts, models
