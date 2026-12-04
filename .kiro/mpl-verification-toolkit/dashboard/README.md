# MPL verification dashboard generator

`gen_dashboard.py` reads the MPL verification profile, the files the profile names and a few
code files. It runs Verus once on each proof file, runs the drift checks, and writes two files:
- a status JSON (schema v3: the ESDK v2 plus MPL additions), the contract between extraction and rendering;
- a self-contained HTML page with four tabs (Verification Targets, Components, Threat model, Verus runs).
  The page has no external assets and makes no network request. It works from `file://`.

The HTML reads only the status JSON. It never parses prose. Every library fact comes from the
profile or the files it names.

## Where this code comes from

This directory is a copy of the ESDK dashboard generator.
- Source: `/Users/mahnush/Desktop/ESDK-Rust-Verus/aws-crypto-tools-rust`, branch `Mahnush_Verus`,
  commit `29c47cd8`, path `.kiro/verification-toolkit/dashboard/`.
- The files were copied with `cp`. The ESDK clone was not changed.
- The ESDK tests (90) all passed in the copy before any change.

Two other things in this repository are related and stay as they are:
- `dashboard/` is the earlier MPL prototype. It is not imported, edited or replaced.
  The parsers of `dash_mpl.py` are ported from its `generate_dashboard.py` (the comment in `dash_mpl.py` names it).
- `docs/mpl-verification-dashboard.html` is the page this generator writes (6.7 MB, Mermaid inlined) with `docs/mpl-verification-status.json` (0.55 MB).

## What changed from the ESDK copy

| Area | ESDK | MPL |
|---|---|---|
| Honesty ladder | 10 levels | 5 levels: `in_crate`, `in_crate_other_branch`, `model_proved`, `model_partly`, `not_started`. Labels and meanings are read from `dashboard/plain-english.json` (`honesty_levels`) at run time. Only `in_crate` is green, and no target is at that level. |
| Level source | Profile level cross-checked against keywords in a status doc | Profile `targets[].parts[].level`, cross-checked against the fresh Verus run, the "Proofs written" table and the section 1 table (`levels-vs-run`). |
| Counts | Runs each crate's verify command | No crate has Verus here. The generator runs `verus <file>` once per proof file (`shell=False`, from the repo root). `dash_counts.run_counts` is not called. |
| Failing checks | A non-zero error count is a hard failure | A failing check the cards list in `expected_failures` is intentional and shown with its explanation. An unexpected failing check, or an expected one that passes, is exit 2. |
| Link relation | `mitigates` | `covers`. `limits` and `related` are kept. |
| Threat coverage | `mitigated`, `none`, `outside_scope` | `covered`, `partly`, `none`, `outside_scope`, computed from the links and the target levels. A model proof with a failing check counts as a proof and carries a marker. A threat whose every linked proof has a failing check gets the label "Proof found a gap (failing check)" and is counted in the covered group. The page never says a threat is mitigated. |
| Ids | `A1`, `TB1`, `S1`, `RR1` | Also `TM-MPL-nnn`. `VR-2026-T01` maps to `T01` (`ids.yaml_id_format: "VR-2026-<id>"`, `ids.target_format: "<id>"`). |
| Recommendations | One doc | Every maintained doc whose role contains "recommendations" (`01-threat-driven.md`, `02-capability-driven.md`). An unparsable chunk is a warning in `generator-notes`. |
| Crates | Expanded when Verus-enabled | Expanded when the profile entry says `expand: true`. Without `expand`, the old rule applies. |
| Dirty tree | Any `git status` line | Tracked files only (`--untracked-files=no`). The generator's own outputs are left out of the list. |
| Page | Four tabs | Same four tabs plus a summary strip, scope sentence, rank and score columns, plain-language cards, bug section and per-proof rows. |

Decisions D1 to D16 of the plan (`.agents/tasks/mpl-esdk-style-dashboard/plan.md`, not committed) are
applied as follows in this directory:
D2 copy layout and new module `dash_mpl.py`; D3 five-level ladder; D4 levels from the profile,
cross-checked; D5 one Verus run per file; D6 stale means the file hash changed during the run
(`no-stale-proofs`); D7 `covers` and the four coverage values; D9 two sources for threat links;
D10 the check table below; D11 Mermaid kept in git; D12 dirty rule; D13 one nondeterministic
field, `generated`; D14 tabs; D16 `dashboard/` stays untouched.

Deviation from D5: the per-proof record has no `run_at`. The run time is the status `generated`
field, so `generated` stays the only varying field (D13).

## Setup

The generator needs Python 3.11 or later (it uses `tomllib`) and PyYAML, pinned in `requirements.txt`.
YAML is loaded with `yaml.safe_load` only. Everything else is the standard library.
Create a virtual environment next to the generator. The network is needed only here, and only if
the wheel is not already cached:

```sh
cd .kiro/mpl-verification-toolkit/dashboard
python3 -m venv .venv
.venv/bin/pip install --no-index --find-links /tmp/pyy -r requirements.txt   # cached wheel
.venv/bin/pip install -r requirements.txt                                    # or from the index
```

`.venv/` is git-ignored. Never run `pip` inside the ESDK clone.

Verus: the binary comes from `VERUS_BIN`, else profile `toolchain.verus_binary`, else `~/verus/verus`,
else `PATH`. If none works, the proofs are marked unavailable and nothing is written over the
committed outputs without `--write-default-outputs`.

## Running

From the repository root, with `PY=.kiro/mpl-verification-toolkit/dashboard/.venv/bin/python`:

| Command | What it does |
|---|---|
| `$PY .kiro/mpl-verification-toolkit/dashboard/gen_dashboard.py` | Full run: one Verus run per proof file, then the checks, then the JSON and the HTML. |
| `... gen_dashboard.py --no-verify --out-json <j> --out-html <h>` | Skips Verus. No proof result is shown. With `--no-verify` the generator refuses (exit 2) to write the profile's output paths unless `--write-default-outputs` is given. |
| `... gen_dashboard.py --profile <path>` | Uses another profile. Default `.kiro/mpl-verification-profile/verification-profile.yaml`. |
| `... gen_dashboard.py --repo <dir>` | Uses another repository root. Default: the git toplevel of the current directory. |

Unit tests (Verus is replaced by a shell script that prints canned output):

```sh
$PY -m unittest discover -s .kiro/mpl-verification-toolkit/dashboard -p 'test_*.py' -v
```

Regenerate the page and the status JSON (from the repo root; runs Verus on the 28 proof files, about 30 seconds):

```bash
.kiro/mpl-verification-toolkit/dashboard/.venv/bin/python .kiro/mpl-verification-toolkit/dashboard/gen_dashboard.py
```

Check the committed outputs against the docs with a separate script that does not import the generator
(add `--no-verus` to use the docs result lines instead of a fresh Verus run):

```bash
.kiro/mpl-verification-toolkit/dashboard/.venv/bin/python .kiro/mpl-verification-toolkit/dashboard/verify_mpl_dashboard.py
```

Open the page by double-clicking `docs/mpl-verification-dashboard.html`. It needs no network.
The page shows the commit the generator ran at, so regenerate after committing generator or profile changes.

Exit status: 0 ok (warnings allowed); 1 a `fail` check, nothing written; 2 a hard failure, nothing
written: a proof file that is missing or has no Verus result line, an unexpected or missing failing
check, a proof file that changed during the run, a Mermaid checksum mismatch, the offline guard,
cards that do not match the ladder, or `--no-verify` aimed at the committed outputs.

## Inputs (profile keys the generator reads)

| Profile key | Used for |
|---|---|
| `library.short_name` | Page title and the "Outside the ..." label. |
| `crates[]` (`name`, `path`, `role`, `expand`, `unsafe`) | Crate nodes. `expand: false` makes a crate an external node. |
| `models.path`, `models.files[]` (`file`, `target`) | The proof files to run. The path of a file is `models.path` plus `file`. `models.verify_cmd` is display text only. |
| `toolchain.verus_version`, `toolchain.verus_binary` | Version pin check and the binary lookup. |
| `ids.yaml_id_format`, `ids.target_format` | Id mapping. |
| `targets[]` (`id`, `title`, `parts[]` with `part`, `level`, `where`) | One part per target. This is the only place a level is written. |
| `trust_boundaries[]`, `components[]` | Boundaries and component nodes. |
| `artifacts.maintained[]` | The threat doc (role contains "threat") and the recommendation docs (role contains "recommendations"). |
| `artifacts.status_oracle` | Starts with the targets doc path. Its section 1 table and its "Proofs written" table are read. |
| `artifacts.baseline_markers[]` | The baseline commit line of the threat doc. |
| `artifacts.dashboard.output_json`, `output_html` | Output paths. |
| `artifacts.dashboard.plain_cards` | `dashboard/plain-english.json`: ladder text, expected failing checks, hypotheses, bug text, glossary, page rules, evidence labels. |
| `artifacts.dashboard.bug_index` | `docs/mpl-bug-reports/README.md`. |
| `artifacts.dashboard.verus_readme` | `verus-proofs/README.md` (the `Mutation checks` line of each proof section). |
| `artifacts.dashboard.scope_source` | `dashboard/verification-status.json`, key `scope_statement`. |
| `artifacts.dashboard.threat_register`, `components`, `target_descriptions`, `diagrams_dir`, `module_files` | The structured sources. |

Recorded scores and ranks are copied from the section 1 table. The profile and the descriptions must not
carry one (`scores-match-docs` warns if they do).

## Outputs

The status JSON keeps the ESDK v2 keys and adds `summary`, `level_counts`, `level_meanings`,
`scope_statement`, `verus`, `proofs[]`, `bugs[]`, `retired_targets`, `glossary`, `evidence_labels`,
`page_rules` and `declared_nondeterministic_fields` (`["generated"]`). Each target gains `rank`,
`effort`, `bugs`, `proof`, `mutation_line` and `oracle` (the doc status texts). Each threat gains
`risk`, `bugs`, `coverage_group`, `failing_check_targets` and `spec_note`. Each asset gains `type`.
`counts` is an empty list (no crate is checked here).

A `proofs[]` record holds the target, file, command (`verus <file>`), verified and error counts, exit
code, result line, failing function names, expected failing names, `unexpected`, `missing_expected`,
the file `sha256` taken before the run, `stale`, the docs result line and `docs_match`, hypotheses,
the failure explanation and the mutation-check line.

Everything that varies between two runs on the same commit is the `generated` field and its copies in
the page header and footer.

## Drift checks

`fail` stops the run and writes nothing. A fail in `failing-checks-expected` or `no-stale-proofs` is exit 2.

| Check | Status vs ESDK | What it compares |
|---|---|---|
| `sources-present` | kept | every structured source is present |
| `ids-markdown-register` | changed | ids in the threat doc tables (`TM-MPL-nnn`, `A1`, `TB1`) against the register and the profile boundaries |
| `register-baseline` | kept | register baseline against the threat doc baseline line |
| `threat-links-agree` | kept (`covers`) | register links against the recommendations YAML threat references |
| `link-targets-exist`, `components-exist`, `modules-covered`, `tags-known`, `target-components`, `tag-vs-target`, `scope-vs-tags`, `no-target-category` | kept | structure |
| `diagram-nodes` | changed | no gate nodes; the architecture diagram has every crate, component and boundary |
| `levels-vs-run` | replaces `levels-vs-oracle` | profile level against the run, the Proofs written table and the section 1 table |
| `yaml-status-drift` | changed | YAML `proof_status` text against the profile level |
| `results-equal-docs` | new | each fresh result against the Proofs written result line |
| `failing-checks-expected` | new, hard | failing function names against the cards' `expected_failures`, and each name appears in the targets doc |
| `no-stale-proofs` | new, hard | no proof file changed during the run |
| `ids-unique` | new | ids of targets, threats, assets, boundaries, bugs and proof files |
| `scores-match-docs` | new | status score and rank against the section 1 table; YAML `priority_score`; no score in the profile or descriptions |
| `descriptions-match-cards` | new | each description field against the card |
| `bugs-agree` | new | bug index against the threat model bug table, the targets and the register `bugs` lists |
| `generator-notes` | kept | notes the generator collected while it ran (for example an unparsable chunk); shown as warn when there are any |
| `verus-version` | new | profile pin against `verus --version` |
| `gate-tokens-in-code`, `direct-deps` | dropped | the MPL has no typestate gates and its boundary text has no "reached only through" rule |

## Honesty rules

- Every proof on this branch checks a hand-written model. None checks the shipped code. The header says so.
- A target is shown at its own level. The ladder lists every level with its count, so `in_crate` shows 0.
- Only `covers` links count toward a threat's coverage. A covered threat is not said to be handled or the code safe.
- The word "verified" appears only inside a quoted Verus result line.
- A level is never an upgrade of the one below it.

## What the MPL page does not show, and why

| Omitted | Reason |
|---|---|
| Attack trees | The MPL threat model has none. The renderer still prints a tree id as plain text if a link names one. |
| Adversary-model table | The MPL doc has no such table. The actors are listed as threat actors. The heading is left out when the list is empty. |
| Typestate gates and gate colours | The MPL has no typestate gates. |
| TCB table and TCB rows | The MPL docs have no TCB table. |
| Crate-level Verus counts | No crate has Verus here. C03 is a level-2 target on branch `Mahnush_Verus`, shown with the docs text and no run. |
| Per-crate module diagrams | Not requested. The module tree is still shown. |
| Residual-risk cards | The MPL residual risk rows have no unique ids. |
| "Relies on" boundary text | Not present in the MPL docs. |

## Mermaid pin

The Mermaid copy under `vendor/mermaid/` is kept in git, as in the ESDK. It is 5,537,838 bytes (5.5 MB).
`VENDOR.md` holds its sha256 (`336df803d87a38b70a01e736e666c8f7601d2ce42f5e47c8fafe5d721074b9a3`).
The generator checks the hash on every run and refuses to render if it differs. Each generated page is
about 6.7 MB because Mermaid is inlined. The diagram text comes from `.kiro/mpl-verification-profile/diagrams/`.

## Tests

167 tests (116 in `test_dashboard.py`, 51 in `test_render.py`). The ESDK copy had 90.
Kept unchanged: `CountsTest` and the tests of `path_to_component`, `node_id`, the Mermaid node parser,
the offline guard, the escaping and the Mermaid pin.

Dropped from the ESDK tests, with the reason:

| Dropped | Reason |
|---|---|
| `OracleTest.test_rows`, `test_keyword_cross_check`, `test_expand_ids` | The status-doc row parser, the keyword table and the TCB id expansion are gone. `levels-vs-run` and `LadderTest` replace them. |
| `OracleKeywordTest` (3 tests) | Same keyword table. |
| `DirectDepsTest` (3 tests), `ChecksTest.test_direct_deps` | `direct-deps` is dropped. |
| `ChecksTest.test_gate_tokens_in_code` | `gate-tokens-in-code` is dropped. |
| `ChecksTest.test_levels_vs_oracle` | Replaced by `test_levels_vs_run_ok_when_profile_matches_docs_and_runs` and `OracleTest`. |
| `LevelTwoLabelTest` | There is no level 2 "gate" label. `ChipTest` covers the colour rule. |
| Tests about `mitigates` and `mitigated` (`ThreatCoverageTest`, `LevelSummaryTest`, `RelationChecksTest`, `PathTest.test_level_summary_counts_only_mitigates`) | The relation and the value are renamed. They are rewritten for `covers`, `covered`, `partly` and `no_proof`; the gap-count, outside-scope and category cases are kept under new names. |
| `LadderTableTest`, `DiagramClassesTest.test_gate_class_from_status_and_module_rekey` | Rewritten as `TargetsTabTest` and `DiagramClassesTest` for the five levels and no gates. |
| `VerusRunsTabTest.test_counts_only_in_verus_tab` | Counts per crate are gone. Replaced by per-proof row tests. |
