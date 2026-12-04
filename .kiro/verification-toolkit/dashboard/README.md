# Verification dashboard generator

`gen_dashboard.py` reads a library's verification profile, the files the profile names, the
structured sources next to the profile and a few code files. It runs the profile's verify
commands for live counts, runs the drift checks, and writes two files:

- a status JSON (schema v2), the contract between extraction and rendering;
- a self-contained HTML page with four tabs (Verification Targets, Components, Threat model, Verus runs). The page
  has no external assets and makes no network requests. It works from `file://`.

The HTML reads only the status JSON. It never parses prose. Every library fact comes from the
profile or the files it names; the generator code holds no library literal.

No CI job runs the generator. Whether the Verus toolchain runs in CI is open (PR #103 Q2), so
the dashboard is regenerated locally.

## Setup

The generator needs Python 3.11 or later (it uses `tomllib`) and PyYAML, pinned in
`requirements.txt`. YAML is loaded with `yaml.safe_load` only. Everything else is the
standard library. Create a virtual environment next to the generator:

```sh
cd .kiro/verification-toolkit/dashboard
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
```

`.venv/` is git-ignored (see `.gitignore` here) and never committed.

## Running

From the repository root:

| Command | What it does |
|---|---|
| `.kiro/verification-toolkit/dashboard/.venv/bin/python .kiro/verification-toolkit/dashboard/gen_dashboard.py` | Full run: busts each crate's cache, runs every verify command once, then writes the JSON and the HTML. Takes minutes. |
| `... gen_dashboard.py --no-verify --out-json <j> --out-html <h>` | Skips the verify commands. Every count is `available: false` with the reason `skipped (--no-verify)`; no number is shown, old numbers are never reused. Such a build must not replace the committed outputs, so with `--no-verify` the generator refuses (exit 2, nothing written) to write the profile's `output_json` / `output_html` unless `--write-default-outputs` is given; pass paths elsewhere, for example into profile `artifacts.task_notes_dir`. |
| `... gen_dashboard.py --profile <path>` | Uses another profile (relative to the repo). Default `.kiro/verification-profile/verification-profile.yaml`. |
| `... gen_dashboard.py --repo <dir>` | Uses another repository root. Default: the git toplevel of the current directory. |
| `--out-json`, `--out-html` | Override the output paths from the profile. |

Exit status: `0` written (warn checks allowed); `1` a `fail` check (nothing written; the
`FAIL` and `WARN` lines are printed); `2` a hard failure with nothing written (a missing count
line or non-zero errors in a verify run, a vendored Mermaid checksum mismatch, the offline guard
below, or `--no-verify` aimed at the profile's output paths without `--write-default-outputs`).

Unit tests (temp files only, never run the verify commands):

```sh
.kiro/verification-toolkit/dashboard/.venv/bin/python -m unittest discover \
    -s .kiro/verification-toolkit/dashboard -p 'test_*.py' -v
```

## Inputs

Profile fields it reads:

| Field | Used for |
|---|---|
| `library.short_name` | page title, JSON `profile`, and the "Outside the <name>" label |
| `artifacts.dashboard` | `generator`, `output_json`, `output_html`, `threat_register`, `components`, `target_descriptions`, `diagrams_dir`, `module_files` |
| `crates[]` | crate nodes, `verify_cmd`, `feature_sets`, `cache_bust`, `role`, `verus_enabled`, `unsafe` |
| `models` | `verify_cmd` and `files[]` for the model counts |
| `artifacts.status_oracle` | the status oracle (doc and section) with one row per target; part levels are cross-checked against its text |
| `artifacts.maintained[]` | the recommendations doc (role naming recommendations: YAML metadata, `threat_references`) and the threat model doc (role naming the threat model: id columns for the drift checks) |
| `artifacts.baseline_markers` | where the threat model doc records its baseline sha |
| `tcb.doc_section`, `tcb.modules` | the TCB table rows and the TCB rows per file |
| `targets[]` | ids, parts, part labels, levels, `where` |
| `components[]`, `trust_boundaries[]`, `typestate_gates[]`, `unsafe_surface`, `scope.out_of_scope`, `ids` | the component tree, boundaries with `ladder_level`, gate tokens, unsafe text, id formats |

Structured sources (next to the profile; paths from `artifacts.dashboard`). They hold facts the
profile does not hold, and never a level:

| Source | Holds, in brief |
|---|---|
| threat register (YAML) | `baseline`, assets (C/I/A, component tags, scope), adversary models, threat actors (threat and legitimate), both trust-boundary id sets with `maps_to`, threats (STRIDE letter, assets, boundaries, entry point, component tags, scope, severity, likelihood, residual risks, spec mitigation text, `relies_on` with a boundary), attack trees, residual risks, and `target_links` (`target`, `threat`, `relation`: `mitigates` / `limits` / `related`) |
| components (YAML) | per component id: purpose (when the profile has no role), inputs, outputs, explicit trusts, spec references; externals; `no_spec` modules with a reason; `where_aliases` (part `where` text to component); `direct_uses` |
| target descriptions (YAML) | per target: `protects` and `proven`, one or two plain sentences each |
| diagrams (`*.mmd`) | Mermaid flowcharts: `architecture`, `dataflow-*`, and per-crate module diagrams (`*-modules.mmd`, keyed by the crate of their first subgraph). Structure only: no `classDef`, `class`, `style` or `click` lines. Node ids follow one rule: `::` becomes `__` and `-` becomes `_`. A gate node is `g_<Token>` with a comment line `%% gate: <Token> <target id> <part label>` |

Code it reads: the `mod` lines of `artifacts.dashboard.module_files` (the component tree), each
crate's `Cargo.toml` (package name and `[dependencies]`), and the `struct <Token>` definitions of
the gate tokens. A missing or unparsable source is recorded in `source_status`; the page then
shows "source missing" with the path.

## Outputs

**Status JSON, schema v2.** Every v1 field (`generated`, `toolkit_version`, `profile`,
`repo_sha`, `snapshot_note`, `counts[]`, `models`, `levels`, `targets[]` with `parts[]`, `tcb[]`,
`packaging_decisions[]`) plus `sources[]` (path, role, sha256; the register's baseline),
`source_status`, `checks[]`, `components[]`, `trust_boundaries[]`, `diagrams{}` (the Mermaid
text after the generator adds level classes, its nodes, gates and check), `assets[]`,
`adversary_models[]`, `threat_actors[]`, `attack_trees[]`, `threats[]` (each link carries the
target's parts and levels copied from the status data, and a `level_summary`) and
`residual_risks[]`. Each threat also has `coverage` (`mitigated` / `none` / `outside_scope`),
`coverage_group` (`mitigated` / `gap` / `by_design` / `trusted_dependency` / `not_provable` /
`not_applicable` /
`outside_scope`), the register's `no_target_category`, `no_target_reason` and `no_target_source`,
`outside_components[]`, and a `level_summary` whose `reason` names the external components when
it is outside, or holds the `no_target_reason` (with the category label as `text`) when it is
`none`; the top-level `threat_coverage` holds the three counts (`total`, `mitigated`, `none`,
`outside_scope`, `outside_label`) and `groups`, the seven counts by `coverage_group`. These are
additions within v2. The authoritative field list is the design doc's schema section.

**HTML.** One file: inline CSS, the status JSON in a `<script type="application/json">` block
(`<`, `>` and `&` written as `\u003c`, `\u003e`, `\u0026`), the vendored Mermaid inlined after
its licence comment, and a small script. Tables are rendered by the generator with every value
HTML-escaped; the script only filters, expands, keeps the view in `location.hash` (for example
`#tab=threats&component=<id>&origin=threat`) and renders diagrams. No cookies, no storage. With
scripts off, the four panels show one after another, with each diagram's Mermaid source as text.

- Header: library name, generated time, commit, snapshot note, the warning bar (every check that
  is not `ok`, with its detail lines), the tab bar and the selected-component chip. Tab labels
  carry no numbers.
- Verification Targets tab: the honesty ladder table (`#ladder`; level number, chip, key,
  meaning, and the number of target parts at that level; every level has a row, a level with no
  parts shows 0; the page's only copy of the ladder table and the tab's only list of the level
  names, with no separate chip legend), the origin filter, one row per target with its plain-language
  description, linked threats, one chip per part, components, score, YAML status with a drift
  marker, and a details row.
- Components tab: the tree (crates expand into modules; externals in their own group), the spec
  panel of the selected node, and the diagrams (architecture always, the per-crate module diagram
  when a crate or one of its modules is selected, both dataflows).
- Threat model tab: assets, adversary models, threat actors (legitimate actors collapsed), the
  threat coverage summary table (Status, Group, Count, What it means: Covered /
  Mitigated; Open / No verification target, real gaps only, on a red row; Accepted, no
  "mitigates" link / By design, Trusted to crypto and dependencies, Cannot be proven by Verus,
  Not applicable; Out of scope / outside the library; then a Total equal to the number of
  threats), the STRIDE
  register as cards (a threat with no `mitigates` link shows its category and reason, with its
  `limits` and `related` links still listed), and a Targets sub-view listing each target with its
  threats.
- Verus runs tab: a short plain-language description of the counts (verified and errors, proven
  only at 0 errors, in-crate rows vs the model-only models row, why each crate runs under both
  feature sets, the number is not a count of threats or targets, what "log line N" points to),
  then the count tiles (one per crate and feature set, plus models; "unavailable" and the reason
  when a count was not run).

**Threat categories.** In the register, every threat with no `mitigates` link that is not outside
the library needs `no_target_category` (`gap`, `by_design`, `trusted_dependency`, `not_provable`,
`not_applicable`), a plain-language `no_target_reason` and a `no_target_source`.
`trusted_dependency` ("Trusted to crypto and dependencies") is for a defense that rests on the
crypto library or a trusted dependency; it is not the ladder level `trusted`, which a category
value of `trusted` would be confused with, so `trusted` is rejected as a category. Check `no-target-category` fails the
run when one is missing or unknown, and warns when a mitigated (or outside) threat carries one.

The page rejects itself (exit 2) when, outside the Mermaid script and its licence comment, it
contains `http://`, `https://`, `<script src`, `<link`, `@import`, `fetch(`, `XMLHttpRequest` or
`import(`.

## Drift checks

Each check writes `{id, status, detail[]}` to `checks[]`. A `fail` stops the run: nothing is
written and the generator exits 1. A `warn` shows in the warning bar.

| Id | Compares | Result on mismatch |
|---|---|---|
| `sources-present` | the four structured sources exist and parse | warn |
| `ids-markdown-register` | id column of the threat model doc's tables (assets, boundaries, STRIDE, residual risks, attack-tree headings) vs the register ids | warn |
| `register-baseline` | register `baseline` vs the last baseline sha on the threat model doc's baseline line | warn |
| `threat-links-agree` | per target: threat ids of the register's `mitigates` and `limits` links vs the recommendations YAML `threat_references` (a `related` link is context, not a claim, and is not compared) | warn |
| `link-targets-exist` | every linked target is in profile `targets[]` | fail |
| `components-exist` | every component path in the profile and the components source exists | fail |
| `modules-covered` | every `mod` in the module files is a component or in `no_spec` | warn |
| `tags-known` | every register component tag is a known component, and none is a module of an external crate | fail |
| `scope-vs-tags` | a threat's register `scope` vs its tags: `out_of_scope` with an in-scope tag, `in_scope` with only external tags, or another value. The tags decide the label | warn |
| `no-target-category` | a threat with no `mitigates` link, not outside the library, has a known `no_target_category` and a non-empty `no_target_reason`; a mitigated or outside threat carries none | fail (missing or unknown); warn (category on a mitigated or outside threat) |
| `target-components` | every target part's `where` maps to a component | warn |
| `tag-vs-target` | a threat linked by a `mitigates` link to a target part that lives in a component the threat is not tagged with (`limits` and `related` links are skipped) | warn |
| `diagram-nodes` | every crate, profile component and boundary is in the architecture diagram; every profile gate token is in a dataflow diagram; no node names an unknown id | warn for missing, fail for unknown |
| `gate-tokens-in-code` | each gate token in a dataflow diagram has a `struct <Token>` in its module | fail |
| `levels-vs-oracle` | each part level vs the keywords of its status-oracle row (`in-crate` or the bold label `**Verus**:` for levels 1-2, `trusted` or `trust boundary` for level 7, and so on; see `KEYWORD_LEVELS` in `dash_oracle.py`); targets missing on either side | warn |
| `yaml-status-drift` | targets whose YAML `status` disagrees with their parts | warn |
| `direct-deps` | for a boundary whose `what` reads "<dep> ..., reached (only) through <crate>": the `.rs` files under each other crate's `src/` that name the dependency (`<dep>` with `-` as `_`) vs the `.rs` files the boundary text names; also a `[dependencies]` entry with no use and no listed file. The components source's `direct_uses` is not consulted | warn |

## Honesty rules

- Counts come only from a live run at generation time, with the command and log line. When a
  count was not run, the page says "unavailable" and why.
- Levels come from the profile parts, cross-checked against the status oracle; the sources never
  hold levels. Each part is shown at its own level; a split target shows every part.
- Only levels 1 and 2 are coloured as Verus results. Level 2 reads "Verus gate + compiler order",
  never "Verus-proven" alone.
- A threat's level summary is the set of levels over its `mitigates` links only. `limits` and
  `related` links are shown on their own lines and not counted. A threat with no `mitigates`
  link, unless it is outside the library, shows its register category and reason: "No
  verification target" (real gaps only, red badge), "By design", "Trusted to crypto and
  dependencies", "Cannot be proven by Verus" or "Not applicable".
- A threat is outside the library when it has at least one component tag and every tag is an
  external node (a profile crate with `verus_enabled: false` or a components-source
  `externals` entry), never from a list of threat ids. With no `mitigates` link it shows
  "Outside the <library.short_name>" (for the ESDK, "Outside the ESDK") and the external
  components, in a badge distinct from the red gap badge. One in-scope tag (or an unknown tag)
  keeps it in the categorised groups. The register's `scope` does not override the tags;
  `scope: in_scope` on an all-external threat keeps it in the categorised groups, and a
  disagreement warns (`scope-vs-tags`). An outside threat with a `mitigates` link shows the link
  and counts as mitigated. The page and the JSON count the seven groups separately. A spec
  mitigation is labelled as text, not a level. Reliance on a dependency shows the boundary's
  `ladder_level`.
- A link the register and the recommendations YAML disagree on shows a drift marker with both lists.
  The marker compares the same sets as `threat-links-agree` and the JSON `link_drift`: the
  register's `mitigates` and `limits` links against `threat_references`; `related` links are not
  compared.
- Component specs are labelled as agent-written descriptions, not proofs; a module without one
  shows "no spec".
- Diagram gate colours are added by the generator from the status data.

## Mermaid pin

`vendor/mermaid/` holds one pinned Mermaid build (`mermaid.min.js`), its `LICENSE`, and
`VENDOR.md` with the version, source URL, checksums and the refresh procedure. On every run the
generator checks the file's sha256 against `VENDOR.md` and that it contains no `</script`, and
stops otherwise. The page calls `mermaid.initialize({startOnLoad: false, securityLevel: 'strict'})`,
renders each diagram when it first becomes visible, and uses no Mermaid `click` directives; the
page attaches its own click handlers to the rendered nodes. To refresh, follow `VENDOR.md`,
update its table, regenerate, and open the page to check that the diagrams render.

## How another library uses it

1. Fill `artifacts.dashboard` in the library's profile (the template lists the keys).
2. Write the structured sources: the threat register, the components file, the target
   descriptions and the diagrams, from the library's threat model, code and profile.
3. Set up the venv and run the generator. Fix every `fail` check; each remaining `warn` is drift
   to resolve in the sources or the docs.
4. Commit the generated JSON and HTML if the library keeps them in the repo.

**Example from the ESDK profile:** `artifacts.dashboard` names
`.kiro/verification-profile/threat-register.yaml`, `components.yaml`, `target-descriptions.yaml`
and `diagrams/` (architecture, `esdk-modules`, `prim-modules`, `dataflow-decrypt`,
`dataflow-encrypt`), with module files `esdk/src/lib.rs`, `esdk/src/message/mod.rs`,
`esdk/src/message/body/mod.rs` and `prim/src/lib.rs`, and writes
`docs/verification-status.json` and `docs/verification-dashboard.html`. The module diagrams are
keyed `modules_aws-esdk` and `modules_aws-mpl-primitives`. The MPL crate (`verus_enabled` false)
is one external node and is never expanded. `TB-aws-lc-rs` names `esdk/src/message/header.rs`
as the one direct use of aws-lc-rs outside prim, so `direct-deps` passes. The register keeps
VR-001 -> E1 as a `related` link (`docs/threat-model.md` §14 lists E3, T8 and notes E1 as related),
so `threat-links-agree` no longer warns on VR-001.
