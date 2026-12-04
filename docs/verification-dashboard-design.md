# ESDK Verification Dashboard — Design

**Status:** built. The generator is
`.kiro/verification-toolkit/dashboard/gen_dashboard.py` (setup, commands and
checks in `.kiro/verification-toolkit/dashboard/README.md`). It reads the
structured sources in `.kiro/verification-profile/` (`threat-register.yaml`,
`components.yaml`, `target-descriptions.yaml`, `diagrams/*.mmd`) and writes the
committed `docs/verification-dashboard.html` and `docs/verification-status.json`.
The throwaway prototype in `.agents/tasks/dashboard-proto/` is superseded. This
doc remains the design reference for the built version.
**Revised:** November 2026: the ladder (§3) now follows the verus skill's nine
levels, and §4.1 defines `verification-status.json` schema v1 (per-feature-set
counts, `parts[]` per target, the drift flag, TCB rows), with counts read
through the library profile (§4.2). Revised again at `932a08b5` (branch
`Mahnush_Verus`): the dashboard gets three tabs (Targets, Components, Threat
model; §5), schema v2 (§4.1), machine-readable sources for components, diagrams
and the threat register with drift checks (§6), honesty rules for the new tabs
(§8), new open questions (§9) and an updated build plan (§10).

## Decisions (do not re-decide)

These are the user's decisions. They are recorded as given; the design below
follows them.

- The dashboard gets tabs. The existing per-target view stays as the Targets tab.
- New tab 'Components': the list of components and a simple spec for each
  component in the code, including an Architecture Diagram and a Dataflow
  Diagram. Components at BOTH levels, with crates expanding into modules.
- Diagrams are Mermaid text in the HTML, rendered in the browser.
- Specs and diagrams are GENERATED from the profile, the code, and the output of
  the pipeline agents, with diagram sources kept in a source file so they do not
  drift.
- New tab 'Threat model': Assets, Adversary Models, Threat Actors and Threat
  Identification (STRIDE), separated or tagged for each component.
- "Keep this in the tab 3: Each verification targets links to its threat and
  their proof level. The source is the threat model and the
  threat-model-generator's output."
- "Keep MPL seperate".
- "For targets outside the ESDK, show "Outside the ESDK" message instead of the no verification target."
  Applied as: on the Threat model tab (and wherever the same summary appears:
  the threat summary counts, the Components tab, the JSON), a threat with no
  `mitigates` link whose component tags are all external nodes shows
  "Outside the ESDK" with the external components it is tagged with, instead of
  "no verification target" (§5.4, §8). This follows "Keep MPL seperate": the
  MPL is one external node here, with its own pipeline and future dashboard.
- "Do the following: 1) Add the reason to the "no verification target" message in the dashboard.  2)Do not count the ones that are by design like I2 and I3 since they are not going to have a proof. or are not applicable 3) Add the three more categories "By Design" and "Cannot be proven by verus" and "Not Applicable" 3) For S2 Forged message (impersonating the encryptor), it is Possible missing link: for signed suites, VR-015 proves the signature is verified before release, so it may deserve a "limits" or "mitigates" link. It wasn't part of the last check."
  Applied as: every threat with no `mitigates` link that is not outside the
  library carries an explicit register `no_target_category` (`gap`,
  `by_design`, `not_provable`, `not_applicable`) and a plain-language
  `no_target_reason`, never inferred from text. The dashboard shows the
  category label ("No verification target" for real gaps only, "By design",
  "Cannot be proven by Verus", "Not applicable") with the reason wherever the
  threat's coverage appears (§5.4, §8). The summary counts six groups
  separately; "No verification target" counts real gaps only, and those are
  shown most prominently. "Outside the ESDK" keeps precedence.
  S2 decision: "limits (recommended)." Applied as a VR-015 `limits` S2 link;
  S2 has no `mitigates` link and is in "Trusted to crypto and dependencies"
  (see the next decision).
- "Add one more category: " trusted to crypto and dependencies""
  Applied as: a fifth register category `trusted_dependency`, shown as
  "Trusted to crypto and dependencies" (a grey "accepted" badge, like By design,
  never the red "No verification target"). The value is not `trusted`, which is
  already the honesty-ladder level for target parts. It holds threats whose
  defense rests on aws-lc-rs or a trusted MPL keyring/CMM: S2 (AES-GCM tags and
  ECDSA in aws-lc-rs; VR-015 limits), S3 (the keyring is a trusted caller
  component; VR-011 limits) and I4 (constant-time compare in aws-lc-rs; Verus
  does not model timing). I6 stays in "Cannot be proven by Verus" (a
  code-review question; VR-011 limits). The summary now counts seven groups.
- "I like the first table. Change the dashboard to look like that."
  The table the user approved (numbers at the time; the page computes them
  from the data):

  | Status | Group | Count | What it means |
  |---|---|---:|---|
  | ✅ Covered | Mitigated | 14 | At least one "mitigates" link to a verification target |
  | ⚠️ Open | No verification target | 3 | A real gap: a proof or a code change could close it |
  | Accepted, no "mitigates" link | By design | 4 | The message format or the spec accepts it |
  | | Trusted to crypto and dependencies | 3 | The defense rests on the crypto library or a trusted dependency, not on proven code |
  | | Cannot be proven by Verus | 1 | A property Verus doesn't check, such as a code-review question |
  | | Not applicable | 1 | The threat can't happen in this code |
  | Out of scope | Outside the ESDK | 5 | No "mitigates" link, and every component it's tagged with is an external node |
  | | Total | 31 | |

  Applied as: the threat coverage summary above the STRIDE register is this
  four-column table, with the user's wording. The Status cell spans its groups
  (the accepted Status cell spans four rows). Counts are the seven
  `coverage_group` counts (the same values as the JSON
  `threat_coverage.groups`); the Total row is their sum, which is the number of
  threats. "Outside the ESDK" keeps the profile's library short name. The
  "Open / No verification target" row keeps the red highlight and red badge.
  The per-threat cards are unchanged.
- Generator language and location: "Go with the easiest option for you." Applied
  as: a standalone Python 3 script (standard library only, like the prototype),
  kept with the toolkit at `.kiro/verification-toolkit/dashboard/`, so any
  library that adopts the toolkit can run it without an `xtask`. It writes its
  output to `docs/`. This answers open question 1.
- YAML parsing: "pick option 3, PyYAML." Applied as: "standard library only"
  above now means the standard library plus PyYAML. PyYAML is pinned in
  `.kiro/verification-toolkit/dashboard/requirements.txt` (`PyYAML==6.0.4`),
  is called only through `yaml.safe_load`, and is installed in a git-ignored
  `.venv` next to the generator
  (`python3 -m venv .venv && .venv/bin/pip install -r requirements.txt`). The
  recommendations doc's repeated `recommendation:` keys are parsed one
  document at a time: its `yaml` fence is split at each `recommendation:` line
  and each chunk is loaded on its own.
- Mermaid 12.3.0 is the pinned version, vendored next to the generator and
  inlined in the page (5,537,838 bytes of script); the generated
  `docs/verification-dashboard.html` is about 6.0 MB.
- "Yes, commit generated HTML and JSON for in my branch": the generated
  `docs/verification-dashboard.html` and `docs/verification-status.json` are
  committed on the working branch (`Mahnush_Verus`). This answers open
  question 2.
- Target details shown by default: "the verification target tab. Add simple
  descryption of them to that tab." Applied as: the Targets tab shows every
  target with a short plain-language description of what it protects and what
  is proven, next to its level, threats and evidence. This answers open
  question 4.
- Q1, component id scheme: "Rust module path (aws-esdk::message::header). It's unique and matches the code." Component ids are the crate name plus the Rust module path, e.g. `aws-esdk::message::header`; a crate node is just the crate name, e.g. `aws-esdk`.
- Q2, trust-boundary ids: "Keep what we used so far, no need to change." Both id sets stay as they are: TB1-TB6 in `docs/threat-model.md` and the profile's `TB-*`. Neither file is renamed or merged. The dashboard relates them with a `maps_to` list in its structured source only.
- Q3, where the structured sources live: "Next to the profile in .kiro/verification-profile/, moving with the package later." `threat-register.yaml`, `components.yaml` and the `diagrams/*.mmd` files go in `.kiro/verification-profile/`, and move with the profile when the package location is decided.
- Q4, the C++ shim: "Its own component, since it holds the only shipped unsafe." `esdk/shims/aws-esdk-cpp/` (package `aws-esdk-cpp`) is a crate-level component with its own spec, its `unsafe` surface (profile `unsafe_surface.elsewhere`) and its trust boundary `TB-shim`.
- Q5-Q9: "For the rest of the questions, go with your suggested answers." Applied as:
  - Q5, adversary and actor ids: `AM-*` for adversary models and `TA-*` for threat actors. Naming actors per threat is optional at first (`actors` may be `null`).
  - Q6, module-level tagging: a crate tag is required for every in-scope threat and asset; module tags are optional at first and tightened later. The `tags-known` check fails on unknown ids; `modules-covered` reports but does not fail.
  - Q7, attack trees: attack trees from `docs/threat-model.md` §9 (e.g. `AT1`) are their own items in the threat register, and targets can link to them.
  - Q8, Mermaid: pin one Mermaid version, vendored with the generator in `.kiro/verification-toolkit/dashboard/`, with its checksum and licence file.
  - Q9, architecture diagram depth: one crate-level diagram, plus a per-crate module diagram shown when a crate is selected.

How the design applies the "tab 3" and "MPL" decisions (adjust here if the user's intent differs):

- **Tab 3 links.** The tab order is fixed: tab 1 Targets, tab 2 Components,
  tab 3 Threat model. Inside tab 3 itself (not only in the Targets tab) the link
  between threats and targets is shown both ways: each threat lists the targets
  that mitigate it with each target part's proof level, and each target lists
  the threats it traces to. The threat side and the links come from
  `docs/threat-model.md` and the threat-model-generator's structured output
  (§6.1); the proof level comes from `docs/verus-proofs-report.md` section 3
  through the status data (§4.2).
- **MPL separate.** The ESDK dashboard does not expand the MPL (`mpl/`, crate
  `aws-crypto-mpl`) into modules and does not tag ESDK threats to MPL modules.
  In the Components tab and both diagrams, the MPL is one external dependency
  node behind its trust boundary (profile `trust_boundaries` `TB-mpl`), like
  aws-lc-rs, with the interface esdk uses (keyrings, CMMs, materials) and a note
  that it is not Verus-checked here (profile `crates[]` `aws-crypto-mpl`,
  `verus_enabled: false`) and that facts resting on it are `code_reading`.
  Threats inside the MPL are out of scope for this dashboard. An ESDK threat
  whose mitigation relies on an MPL check shows that reliance at its real level
  (`code_reading` or `trusted`). The intended path for the MPL is its own
  profile and its own dashboard instance from the same toolkit; it has its own
  verification pipeline on the `MPL-Verus` branch (profile `ids.external_ids`).

## 1. Purpose

Give ESDK engineers one view of the formal-verification state: the components,
the threats, the verification targets, what is verified, and, critically,
**at what level**. The dashboard answers, at a glance:

- Which threats are backed by a proof, and how strong is it?
- Which targets are proven in shipped code vs on a model vs enforced by the
  compiler/clippy vs merely trusted?
- Which targets came from the threat model vs the capability-driven sweep?
- What are the current `make … verus` / `verify` numbers?
- Which component does each target and threat belong to, what does that
  component trust, and where are the verified gates on the encrypt and decrypt
  paths?

It is a **reporting** surface over existing artifacts, not a new source of
truth and not a verifier. It never runs or re-interprets proofs beyond reading
the tool's pass/fail output.

## 2. Non-goals

- Not a live service. No server, no hosting, no on-demand re-verification.
  (Live status overlaps the still-open "proofs in CI" question, PR #103 Q2, and
  is deliberately out of scope here.)
- Not an editor. It does not modify the threat model, targets, proofs, component
  specs or diagram sources.
- Not a replacement for `docs/verus-proofs-report.md`, which remains the
  authoritative prose record, or for `docs/threat-model.md`. The dashboard is a
  generated view *of* them.
- Does not re-derive targets, threats or component specs. That is the
  pipeline/update agents' job.
- Does not cover the MPL's internals (see Decisions).

## 3. The honesty ladder (the core concept)

Every target part carries a **level**, and the dashboard's one job is to show it
truthfully. The levels are the honesty ladder of the verus skill
(`.kiro/skills/verus/SKILL.md`, "Honesty ladder"), strongest first. The same
labels are used in the library profile (`targets[].parts[].level`):

| # | Level key | Meaning | Example (profile `targets[]`) |
|---|---|---|---|
| 1 | **verus_in_crate** | Verus-proven in shipped `esdk`/`prim` code (0 errors) | VR-003 decoders, VR-006, VR-012, VR-020 core |
| 2 | **verus_gate_compiler_order** | Verus proves the gate that mints a token; the compiler enforces the order | VR-001 (b), VR-002, VR-015, VR-016, VR-019 |
| 3 | **compiler_lint** | Enforced by Rust privacy or clippy, not Verus | VR-011 confinement |
| 4 | **model_only** | Proven on a standalone model in `verification/`, not the shipped path | VR-003 EDK list loop, VR-005 `ct ‖ tag` append |
| 5 | **tested** | Tests exercise it; they sample, they do not prove | — (no target part is at this level today) |
| 6 | **code_reading** | Someone read the code; no tool checks it | VR-020 adapter |
| 7 | **trusted** | A TCB assumption with a written-down row | VR-001 (c) constant time, T-cmp |
| 8 | **assumed_labeled** | A trusted assumption about third-party behavior its docs do not fully state | VR-014 BUG-07(b) under A-OPEN |
| 9 | **deferred** / **not_started** | No current evidence | VR-010 (deferred), VR-007 caller-side ordering (not started) |

**Rule the dashboard must obey:** a level is never rendered as an upgrade of the
one below it. Only levels 1 and 2 may be coloured or labelled as Verus-proven,
and level 2 only for its gate part. A single target may split across levels
(VR-001 is level 1 for (a), level 2 for (b), level 7 for (c)); the dashboard
shows every part, it does not collapse a target to its best level. The same rule
applies in every tab (§8).

*History:* an earlier version of this table had six levels (in_crate,
model_only, compiler_lint, trusted, deferred, not_started) and showed VR-001 (b)
and VR-002 as model-only. Both moved to level 2 with the decrypt-order tokens.

## 4. Architecture

A two-stage static pipeline. No runtime component.

```
docs/*.md  +  live `make … verus/verify`
  + profile + structured sources (§6) + code (paths, mod lists, token names)
        │  (generator reads, checks + runs)
        ▼
verification-status.json      ← structured intermediate (the "API")
        │  (renderer)
        ▼
verification-dashboard.html   ← self-contained, open in any browser
```

### 4.1 The intermediate: `verification-status.json`

A single structured file, the contract between extraction and rendering. The
dashboard HTML reads **only** this; it never parses prose.

**Schema v1.** Top-level fields:

| Field | What it holds |
|---|---|
| `schema_version` | `1` |
| `generated` | ISO timestamp of the run |
| `toolkit_version` | version of the verification toolkit the generator used |
| `profile` | library name from the profile (`library.short_name`) |
| `repo_sha` | the commit the counts and levels were read on |
| `snapshot_note` | the "this is a snapshot" caveat shown in the header |
| `counts[]` | one entry per crate and feature set: `crate`, `feature_args`, `verified`, `errors`, `cmd`, `cache_busted`, `raw_line` (the matched line), `line_index` (its line number in the raw log). When the toolchain is missing: `available: false` and a `reason`, never old numbers |
| `models` | `verified`, `errors`, `files`, `per_file{}` (file name → verified count) |
| `levels` | the ladder keys of §3 → display labels |
| `targets[]` | per target: `id`, `origin` (`threat` / `capability`), `score` (or `null`), `property`, `agent`, `threats[]`, `spec_refs[]`; `parts[]` with `label`, `level`, `evidence[]`, `trusted[]` (TCB row ids); `findings[]` (`id` as `VR-0NN Fk`, `summary`, `behavior_change`); `mutations` (`count`, `caught_by` with `verus`, `compiler`, `review`); `status_source`, `yaml_status`, `drift` |
| `tcb[]` | per TCB row: `id`, `item`, `kind` (`naming` / `trusted` / `labeled_assumption`), `source` |
| `packaging_decisions[]` | optional; shown in the footer |

Example (abridged; the counts are a snapshot of a live run at `9964b20b`, not
current values):

```json
{
  "schema_version": 1,
  "generated": "2026-11-22T17:00:00",
  "toolkit_version": "<toolkit version>",
  "profile": "ESDK",
  "repo_sha": "9964b20b",
  "snapshot_note": "Counts are a snapshot of one live run; re-run the commands for current numbers.",
  "counts": [
    {"crate": "aws-esdk", "feature_args": "", "verified": 99, "errors": 0,
     "cmd": "make -C esdk verus", "cache_busted": true,
     "raw_line": "verification results:: 99 verified, 0 errors", "line_index": 6},
    {"crate": "aws-esdk", "feature_args": "--no-default-features --features aws-lc-sys",
     "verified": 99, "errors": 0, "cmd": "make -C esdk verus", "cache_busted": true,
     "raw_line": "verification results:: 99 verified, 0 errors", "line_index": 14},
    {"crate": "aws-mpl-primitives", "feature_args": "", "verified": 18, "errors": 0,
     "cmd": "make -C prim verus", "cache_busted": true,
     "raw_line": "verification results:: 18 verified, 0 errors", "line_index": 3}
  ],
  "models": {"verified": 78, "errors": 0, "files": 11,
             "per_file": {"io_stream_aligned.rs": 24, "frame_layout_proofs.rs": 7}},
  "levels": {"verus_in_crate": "Verus-proven in shipped code",
             "verus_gate_compiler_order": "Verus-proven gate, compiler-enforced order",
             "trusted": "Trusted (TCB row)"},
  "targets": [
    {
      "id": "VR-001",
      "origin": "threat",
      "score": 16.0,
      "property": "Key-commitment accept/reject decision and its order",
      "agent": "verus-header-parsing-proofs",
      "threats": ["E3", "T8"],
      "spec_refs": ["spec/client-apis/decrypt.md", "spec/client-apis/key-derivation.md#hkdf-commit-key"],
      "parts": [
        {"label": "a", "level": "verus_in_crate",
         "evidence": ["esdk/src/message/header.rs:suite_data_check"], "trusted": []},
        {"label": "b", "level": "verus_gate_compiler_order",
         "evidence": ["esdk/src/decrypt_gate.rs:CommitmentAccepted"], "trusted": []},
        {"label": "c", "level": "trusted",
         "evidence": ["aws-lc-rs (Verus does not model timing)"], "trusted": []}
      ],
      "findings": [],
      "mutations": {"count": null, "caught_by": {"verus": null, "compiler": null, "review": null}},
      "status_source": "docs/verus-proofs-report.md section 3",
      "yaml_status": "in_crate_a_and_b",
      "drift": false
    }
  ],
  "tcb": [
    {"id": "A20", "item": "LessSafeKey::open_separate_gather", "kind": "labeled_assumption",
     "source": "docs/verus-proofs-report.md, TCB table (trusted specs and laws)"},
    {"id": "T-cmp", "item": "obeys_cmp::<String>()", "kind": "trusted",
     "source": "docs/verus-proofs-report.md, TCB table (trusted specs and laws)"}
  ]
}
```

Unknown values are `null`, not guessed (for example a target with no
`priority_score` in the recommendations YAML, or a mutation count the
generator could not read).

*History:* the first prototype used a flat `counts` object (one number per
crate, no feature sets) and one `level` per target, with the split only in a
`notes` string. Schema v1 replaces both: one count per crate and feature set,
and `parts[]` for every target that splits.

**Schema v2.** `schema_version` becomes `2`. Every v1 field stays with the same
meaning. v2 adds the data for the Components and Threat model tabs:

| Field | What it holds |
|---|---|
| `sources[]` | every input file the run read: `path`, `role` (`profile`, `status_oracle`, `recommendations`, `components`, `diagram`, `threat_register`, `code`), `sha256`, and for the threat register its `baseline` sha (§6.4) |
| `checks[]` | the drift checks of §6.4: `id`, `status` (`ok` / `warn` / `fail`), `detail[]`. The HTML shows a warning bar when any check is not `ok` |
| `components[]` | one entry per node of the component tree (§5.3): `id`, `kind` (`crate` / `module` / `external`), `parent` (id or `null`), `name`, `path` (`null` for external nodes), `verus_enabled` (`true` / `false` / `null`), `in_profile` (listed in profile `components` or `crates`), `spec` (`purpose`, `inputs[]`, `outputs[]`, `trusts[]` (boundary ids), `spec_refs[]`, `source`), `gates[]` (token names from profile `typestate_gates`), `unsafe` (text from profile `unsafe_surface`, or `null`), `tcb_rows[]`, `targets[]` (computed: `target`, `part`, `level`), `threats[]` (computed from the threat tags), `assets[]` (computed) |
| `trust_boundaries[]` | both id sets (§6.2): `id`, `set` (`profile` / `threat_model`), `what`, `where`, `trusted_for`, `ladder_level`, `maps_to[]` (ids in the other set), `components[]`, `source` |
| `diagrams{}` | keyed `architecture`, `dataflow_encrypt`, `dataflow_decrypt`: `source` (path), `sha256`, `mermaid` (the text the HTML renders, after the generator adds level classes, §6.3), `nodes[]` (`node`, `component` or `boundary` or `target`), `check` (`status`, `missing[]`, `unknown[]`) |
| `assets[]` | `id`, `name`, `confidentiality`, `integrity`, `availability`, `components[]`, `source` |
| `adversary_models[]` | `id`, `name`, `capabilities`, `relevant_attacks`, `components[]` (may be empty), `source` |
| `threat_actors[]` | `id`, `name`, `kind` (`threat` / `legitimate`), `adversary_model` (id or `null`), `capabilities`, `components[]`, `source` |
| `threats[]` | `id`, `stride` (`S`/`T`/`R`/`I`/`D`/`E`), `title`, `assets[]`, `boundaries[]`, `entry_point`, `actors[]` (or `null` when the register does not say), `components[]`, `scope` (`in_scope` / `out_of_scope` with `scope_reason`; the register's value, cross-checked against the tags by `scope-vs-tags`), `coverage` (`mitigated` / `none` / `outside_scope`, §8), `coverage_group` (`mitigated` / `gap` / `by_design` / `trusted_dependency` / `not_provable` / `not_applicable` / `outside_scope`; for a `none` threat its category), `no_target_category`, `no_target_reason` and `no_target_source` (the register's values, or `null`), `outside_components[]` (the tags when every tag is an external node, else empty), `level_summary` (`levels[]`, `text`, and for `outside_scope` a `reason` naming the external components; for `none` the category label as `text` and the `no_target_reason` as `reason`), `severity`, `likelihood` (or `null`), `residual_risks[]` (`RR1`…), `spec_mitigation` (text; a design mitigation, never a level), `relies_on[]` (dependency checks the mitigation rests on, each with `boundary` and `level`), `links[]` (each `target`, `relation` (`mitigates` / `limits` / `related`), `parts[]` with `label` and `level` copied from the target, `in_register`, `in_recommendations`), `link_drift`, `source` |

Targets gain one computed field, `components[]` (from the `where` of each part,
§5.3). A top-level `threat_coverage` holds the three-way threat counts:
`total`, `mitigated`, `none`, `outside_scope` and `outside_label`
("Outside the <library short name>"), and `groups`, the seven counts keyed by
`coverage_group` (they sum to `total`; `groups.gap` counts real gaps only).
These fields are additions within v2: no v2 field changes meaning (the threat
`scope` and `coverage` keep their values; `level_summary.text` stays the label
shown), so `schema_version` stays `2`.

Example (abridged; one entry of each new array; component ids use the Rust
module path, as decided for §9 Q1):

```json
{
  "schema_version": 2,
  "sources": [
    {"path": ".kiro/verification-profile/threat-register.yaml", "role": "threat_register",
     "sha256": "<hash>", "baseline": "932a08b5"},
    {"path": ".kiro/verification-profile/diagrams/dataflow-decrypt.mmd", "role": "diagram",
     "sha256": "<hash>"}
  ],
  "checks": [
    {"id": "threat-links-agree", "status": "warn",
     "detail": ["VR-001: docs/threat-model.md §14 lists E1/E3, T8; the recommendations YAML VR-2026-001 lists E3, T8"]}
  ],
  "components": [
    {"id": "aws-esdk", "kind": "crate", "parent": null, "name": "aws-esdk", "path": "esdk/",
     "verus_enabled": true, "in_profile": true,
     "spec": {"purpose": "<profile crates[].role>", "inputs": [], "outputs": [],
              "trusts": ["TB-mpl", "TB-stream", "TB-A", "TB-zeroize"],
              "spec_refs": [], "source": "profile crates[] aws-esdk"},
     "gates": [], "unsafe": "none in esdk/src", "tcb_rows": ["T-cmp"],
     "targets": [], "threats": [], "assets": []},
    {"id": "aws-esdk::decrypt_gate", "kind": "module", "parent": "aws-esdk",
     "name": "decrypt_gate", "path": "esdk/src/decrypt_gate.rs",
     "verus_enabled": true, "in_profile": true,
     "spec": {"purpose": "decrypt typestate tokens",
              "inputs": ["<written by spec-analyzer>"], "outputs": ["<written by spec-analyzer>"],
              "trusts": [], "spec_refs": [], "source": "profile components + components.yaml"},
     "gates": ["CommitmentAccepted", "HeaderVerified", "SignaturePresence",
               "SignatureRequired", "SignatureVerified", "HeldFinalPlaintext"],
     "unsafe": null, "tcb_rows": [],
     "targets": [{"target": "VR-001", "part": "b", "level": "verus_gate_compiler_order"},
                 {"target": "VR-002", "part": "", "level": "verus_gate_compiler_order"}],
     "threats": ["E3", "T8", "T1", "T6", "R3"], "assets": []},
    {"id": "aws-crypto-mpl", "kind": "external", "parent": null, "name": "MPL (aws-crypto-mpl)",
     "path": null, "verus_enabled": false, "in_profile": true,
     "spec": {"purpose": "keyrings, CMMs and material types, called as contracts",
              "inputs": [], "outputs": [], "trusts": [], "spec_refs": [],
              "source": "profile crates[] aws-crypto-mpl, trust_boundaries TB-mpl"},
     "gates": [], "unsafe": null, "tcb_rows": [], "targets": [], "threats": [], "assets": []}
  ],
  "trust_boundaries": [
    {"id": "TB-mpl", "set": "profile", "what": "MPL keyrings, CMMs and material types",
     "where": "mpl/src/", "trusted_for": "materials and their invariants (called as contracts)",
     "ladder_level": "trusted contract; facts resting on mpl invariants are code_reading",
     "maps_to": ["TB2", "TB3", "TB5"], "components": ["aws-crypto-mpl"],
     "source": "profile trust_boundaries"},
    {"id": "TB4", "set": "threat_model", "what": "Encrypt Host ↔ Decrypt Host",
     "where": null, "trusted_for": null, "ladder_level": null,
     "maps_to": ["TB-stream"], "components": ["aws-esdk"],
     "source": "docs/threat-model.md §6"}
  ],
  "diagrams": {
    "dataflow_decrypt": {"source": ".kiro/verification-profile/diagrams/dataflow-decrypt.mmd",
      "sha256": "<hash>", "mermaid": "flowchart TD\n ...",
      "nodes": [{"node": "g_commitment", "target": "VR-001"}],
      "check": {"status": "ok", "missing": [], "unknown": []}}
  },
  "assets": [
    {"id": "A2", "name": "Plaintext data key", "confidentiality": "Critical",
     "integrity": "Critical", "availability": "High",
     "components": ["aws-esdk::secret", "aws-esdk::key_derivation"],
     "source": "docs/threat-model.md §4"}
  ],
  "adversary_models": [
    {"id": "AM-network", "name": "Network (Dolev-Yao)",
     "capabilities": "Intercept, inject, replay messages on untrusted channel",
     "relevant_attacks": "Frame reordering, EDK substitution, message replay",
     "components": ["aws-esdk::message", "aws-esdk::decrypt"],
     "source": "docs/threat-model.md §5"}
  ],
  "threat_actors": [
    {"id": "TA-ciphertext", "name": "Ciphertext Attacker", "kind": "threat",
     "adversary_model": "AM-network", "capabilities": "Can modify, reorder, splice ciphertexts",
     "components": ["aws-esdk::message"], "source": "docs/threat-model.md §5 Threat Actors"}
  ],
  "threats": [
    {"id": "E3", "stride": "E", "title": "Non-committing suite allows multi-plaintext attack",
     "assets": ["A1"], "boundaries": [], "entry_point": "Legacy compatibility",
     "actors": null, "components": ["aws-esdk::message::header", "aws-esdk::decrypt_gate"],
     "scope": "in_scope", "severity": "Critical", "likelihood": "Medium",
     "residual_risks": ["RR1"], "spec_mitigation": "<from the register>",
     "relies_on": [],
     "links": [
       {"target": "VR-001", "relation": "mitigates", "in_register": true, "in_recommendations": true,
        "parts": [{"label": "a", "level": "verus_in_crate"},
                  {"label": "b", "level": "verus_gate_compiler_order"},
                  {"label": "c", "level": "trusted"}]}
     ],
     "link_drift": false, "source": "docs/threat-model.md §8.6"}
  ]
}
```

Keeping this as a committed artifact gives three things: the HTML stays dumb,
the data is diffable in review, and other tools (CI badges, future pages) can
consume it.

### 4.2 The generator

A script that produces `verification-status.json` by combining:

1. **Live counts, read through the library profile**
   (`.kiro/verification-profile/verification-profile.yaml`), not hard-coded:
   - for each crate, run profile `crates[].cache_bust` (for example
     `touch esdk/src/lib.rs`), then profile `crates[].verify_cmd` once per
     entry of profile `crates[].feature_sets`; keep the raw log;
   - pick the line with profile `crates[].result_line`: the first
     `verification results::` line after `Checking <crate> v...`, never a line
     by position (vstd and dependency crates print their own lines first only
     when they are not cached);
   - key each count by the crate that printed it: the aws-mpl-primitives line
     inside esdk's run is not the standalone prim count;
   - run profile `models.verify_cmd` and sum the per-file lines;
   - fail the run if any error count is non-zero or an expected line is
     missing. Profile `artifacts.counts_source` names these runs as the only
     source of counts.
2. **Status and levels**: each part's level comes from the status oracle,
   profile `artifacts.status_oracle` (`docs/verus-proofs-report.md` section 3,
   "Target coverage"), with the parts and their labels from profile
   `targets[].parts`. The `status:` fields in the YAML blocks of
   `docs/verification-recommendations.md` are metadata, not status: they are
   known to lag (the pipeline re-derivation once found VR-001 still marked
   `not_started` there).
3. **Metadata**: property, score, agent, `origin`, threat links and spec
   references come from the recommendations YAML (`id`, `origin`,
   `priority_score`, `property`, `agent`, `threat_references`,
   `trace_to_spec`). A field that is missing there is `null`.
4. **TCB rows**: from the TCB table that profile `tcb.doc_section` names.
5. **Components** (schema v2): the tree and specs of §5.3, from the profile,
   the structured component source (§6.1) and the code (paths and `mod` lists
   only).
6. **Diagrams** (schema v2): the Mermaid sources of §6.3, checked and given
   level classes.
7. **Threat register** (schema v2): assets, adversary models, threat actors,
   threats and their target links from the structured register (§6.1); each
   link's part levels are copied from step 2, never from the register.
8. **Checks** (schema v2): the drift checks of §6.4.

When the YAML `status` disagrees with the oracle, the generator sets
`drift: true` on that target and shows both, rather than silently picking one
(this is the same drift the `ai-verification-update` agent catches).

Implementation: language and location are open packaging decisions (§9). A
Rust `xtask` subcommand runs in the repo's own toolchain and needs no extra
runtime in CI. A standalone Python script (as the prototype is) is cheaper and
easier to reuse for another library that has no `xtask` crate. A profile field
such as `dashboard_cmd` could name the per-repo entry point; that field is a
proposal and is not in the profile.

### 4.3 The renderer

Emits a **self-contained** `verification-dashboard.html`: inline CSS and JS, no
external assets, no network. Opens by double-click. Contents:

- **Header (all tabs):** generation timestamp, the snapshot caveat, the check
  warning bar (§6.4), the tab bar and the selected-component chip (§5.1).
- **Count tiles:** esdk / prim / verification-models, each showing `N verified,
  0 errors` and the command that produced it.
- **Tab 1, Targets:** the v1 view (§5.2).
- **Tab 2, Components:** the component tree, the per-node spec and the two
  diagrams (§5.3).
- **Tab 3, Threat model:** assets, adversary models, threat actors, the STRIDE
  register and the threat ↔ target links (§5.4).
- **Footer:** restates the ladder and the snapshot caveat.

**Mermaid in a file with no network.** The decision is Mermaid text rendered in
the browser. With no network, the Mermaid library itself must be inlined into
the HTML from a vendored, pinned copy (version, checksum and licence file kept
with the generator; where is §9 Q8). The renderer:

- puts each diagram's text in a `<pre class="mermaid">`, so a browser with
  scripts off, or a failed render, still shows the readable source;
- initialises Mermaid with `securityLevel: 'strict'` (labels come from docs and
  must not inject HTML) and `startOnLoad: false`, and renders a diagram only
  when its tab is first shown (Mermaid measures text, so rendering in a hidden
  tab can lay out wrongly);
- does not use Mermaid `click` callbacks (they need a looser security level);
  instead, after render, the dashboard's own JS attaches click handlers to the
  SVG nodes whose ids are in `diagrams{}.nodes[]`;
- HTML-escapes every value it writes, as the prototype's `esc()` does.

The inlined library adds its size to the HTML; measure it when the version is
pinned.

## 5. Tabs

### 5.1 Navigation and the component filter

- **Tab order:** 1 Targets, 2 Components, 3 Threat model. Tab buttons are plain
  `<button>`s; the panels are all in the DOM and only shown or hidden, so the
  page works from `file://` with no loading.
- **State in the URL hash**, for example
  `#tab=threats&component=aws-esdk::decrypt_gate&origin=threat`. Opening that
  URL restores the view; the browser back button steps through views. No
  cookies, no storage, no network.
- **One selected component for the whole page.** Selecting a component in any
  place (a tree node in tab 2, a diagram node, a component tag on a threat or
  target) sets the selection; the chip in the header shows it with a clear
  button. Every tab filters on it:
  - Tab 1 shows the targets whose `components[]` contain the selection or a
    descendant of it.
  - Tab 2 expands the tree to the selection, shows its spec and highlights it in
    both diagrams.
  - Tab 3 shows the threats, assets, adversary models and actors tagged with the
    selection or a descendant. When a module is selected, items tagged only at
    its crate are shown in a separate group "tagged at crate level", so the user
    sees them without them being claimed for the module.
- **Selecting a crate includes its modules.** Selecting the MPL node or
  aws-lc-rs (external nodes) shows the threats whose `relies_on[]` or
  `boundaries[]` name that boundary.
- The tab 1 origin filter (All / Threat-driven / Capability-driven) stays and
  combines with the component filter.
- **Cross-links:** inside tab 3 a target id scrolls to its entry in the tab 3
  target list, and elsewhere it opens its row in tab 1; a threat id opens its
  card in tab 3; a component tag sets the selection.
- **Without scripts:** all three panels show one after another, with diagram
  sources as text.

### 5.2 Tab 1: Targets

The existing view, unchanged in content:

- **Level tiles:** how many target parts sit at each level.
- **Origin filter:** All / Threat-driven / **Capability-driven** buttons.
- **Target table:** one row per target: id, origin badge, linked threat(s),
  property, one colour-coded **level chip per part** (with the part label and
  its evidence), score, and a drift marker when the YAML status disagrees with
  the oracle.

New: a component column (the target's `components[]` as tags), and the
component filter of §5.1.

### 5.3 Tab 2: Components

**The tree.** Crates expand into modules. Nodes and where each comes from:

| Node | Kind | Source |
|---|---|---|
| `aws-esdk` (`esdk/`) | crate | profile `crates[]` |
| its modules: `client`, `encrypt`, `decrypt`, `message` (expanding into `header`, `header_auth`, `header_types`, `v1_header_body`, `v2_header_body`, `encrypted_data_keys`, `encryption_context`, `footer`, `serialize_functions`, `serializable_types`, and `body` with `body_encrypt`, `body_aad`, `body_decrypt`), `key_derivation`, `secret`, `decrypt_gate`, `encrypt_gate` | module | profile `components` (paths `esdk/src/client.rs` … `esdk/src/encrypt_gate.rs`, `esdk/src/message/`), checked against the `mod` lines of `esdk/src/lib.rs`, `esdk/src/message/mod.rs` and `esdk/src/message/body/mod.rs` |
| other esdk modules in code but not in profile `components`: `builder`, `config`, `error`, `operation`, `shapes`, `suites`, `types`, `materials` | module | `esdk/src/lib.rs` `mod` lines; shown as "no spec in profile" until §9 Q6 is answered |
| `aws-mpl-primitives` (`prim/`) | crate | profile `crates[]` |
| its modules: `aws_lc_specs`, `ecdsa`, `hkdf`, `error`, and the crate root `lib.rs` (holds the AES, digest, HMAC, KBKDF, random and constant-time cores) | module | `prim/src/lib.rs` `mod` lines; specs from §6.1 (prim modules are not in profile `components` today) |
| C++ shim (`esdk/shims/aws-esdk-cpp/`, Cargo package `aws-esdk-cpp`) | crate or external (§9 Q4) | profile `components` "C++ shim", `unsafe_surface.elsewhere`, `trust_boundaries` `TB-shim` |
| MPL (`aws-crypto-mpl`) | external, not expanded | profile `crates[]`, `trust_boundaries` `TB-mpl` (Decisions) |
| aws-lc-rs, zeroize, AWS KMS, DynamoDB key store, the caller's `Source` / `Sink` | external | profile `trust_boundaries` (`TB-aws-lc-rs`, `TB-zeroize`, `TB-kms`, `TB-stream`); KMS and DynamoDB also from `docs/threat-model.md` §6 (TB2, TB5) |

`mpl/` modules are not listed (Decisions). The MPL's own dashboard instance
lists them.

**The simple spec per node.** Each field and its source:

| Field | Source |
|---|---|
| Purpose | crate: profile `crates[].role`; module: profile `components[].role`, else the structured component source (§6.1) written by spec-analyzer |
| Inputs / outputs | the structured component source, written by spec-analyzer from its "Map the Architecture" step (interfaces between components) |
| What it trusts | computed: every profile `trust_boundaries[]` whose `where` path contains or equals the node's path, plus `tcb.modules` rows for that file; plus boundaries the component source names explicitly. Shown with each boundary's `ladder_level` |
| Verus-checked | profile `crates[].verus_enabled`; for a module, the crate's value, with the reminder from profile `crates[].role` that only code inside `verus! { }` is verified |
| Gates | profile `typestate_gates[]` where `module` equals the node path (for example `esdk/src/decrypt_gate.rs` → `CommitmentAccepted`, `HeaderVerified`, `SignaturePresence`, `SignatureRequired`, `SignatureVerified`, `HeldFinalPlaintext`) |
| Unsafe | profile `crates[].unsafe` and `unsafe_surface` |
| Targets and levels | computed: each profile `targets[].parts[]` whose `where` names a file at or below the node; the level is the status-oracle level of that part (§4.2). Parts whose `where` names no repo path (for example VR-001 (c) "aws-lc-rs") attach to the matching external node |
| Threats | computed from the threat register's `components[]` tags (§5.4) |
| Spec references | the structured component source, from the spec documents in profile `spec.tracked_documents` |

A spec is a description written by an agent (spec-analyzer extraction), not a
proof; the panel says so.

**The Architecture Diagram.** Shows the crates, their modules (collapsed to the
crate box when the reader has not expanded it, §9 Q9), the external dependencies
(aws-lc-rs, zeroize, the MPL as one node, AWS KMS, DynamoDB, the caller's
`Source` / `Sink`, the C++ shim and its C++ callers), and the trust boundaries
as labelled edges or subgraph borders (`TB-aws-lc-rs` between prim and
aws-lc-rs, `TB-mpl` between esdk and the MPL, `TB-kms` beyond the MPL,
`TB-shim` at the shim, `TB-A` and `TB-zeroize` inside `esdk/src/secret.rs`,
`TB-stream` at the caller's I/O). Edges are "uses" relations from the
dependency sections of `esdk/Cargo.toml` and `prim/Cargo.toml` (esdk → prim,
esdk → mpl, prim → aws-lc-rs, esdk → zeroize). `esdk/Cargo.toml` also lists
aws-lc-rs directly, while profile `trust_boundaries` `TB-aws-lc-rs` said the
safe API is reached only through prim; the diagram draws that esdk edge only if
the spec-analyzer source names a direct use, and the generator warns when the
code and the boundary text disagree. (The dashboard follow-ups corrected the
boundary text to name the direct use in `esdk/src/message/header.rs`.)

**The Dataflow Diagram.** Two flows, encrypt and decrypt, from the caller's
input to its output, with each verified gate as a marked node that names its
target. The generator colours each gate by the level of its target part (§6.3).

Decrypt (order from `esdk/src/decrypt.rs` `decrypt_steps` and
`docs/threat-model.md` §7.2; the agent that writes the source checks it):

1. Read header from the caller's `Source` (TB-stream): header parsing cores,
   VR-003 (in-crate parts; EDK list loop model-only).
2. EDK count check, VR-007: decision in-crate; "before any KMS call" ordering
   `not_started`.
3. Decryption materials from the MPL (TB-mpl → TB-kms): code reading / trusted.
4. Key derivation, VR-009.
5. **Commitment gate**: `suite_data_check` → `CommitmentAccepted`
   (`esdk/src/decrypt_gate.rs`), VR-001 (a) and (b); (c) constant time trusted.
6. **Header tag gate**: `header_auth_gate` → `HeaderVerified`, VR-002.
7. **Signature presence gate**: `SignaturePresence` / `SignatureRequired`,
   VR-015 (b).
8. Frames through `step_decrypt_body` (needs `&HeaderVerified`): frame sequence
   VR-004; **buffer sizing gate** `open_buffers` → `OpenBuffers`
   (`esdk/src/secret.rs`), VR-016, with the body of `secret::open` trusted
   (TB-A); AES-GCM in prim, VR-006 and VR-014 (BUG-07(b) under A-OPEN);
   aws-lc-rs (TB-aws-lc-rs).
9. **Signature before final release gate**: `HeldFinalPlaintext` →
   `SignatureVerified` → `release`, VR-015. Regular non-final frames are
   released early, as the spec allows; the diagram shows that edge too.
10. Plaintext to the caller's `Sink` (TB-stream).

Encrypt (from `esdk/src/encrypt.rs` `encrypt_steps` and `docs/threat-model.md`
§7.1): encryption materials from the MPL (TB-mpl); header length checks
`check_v2_suite_data`, `data_key_len_ok` (VR-018); key derivation (VR-009);
header and header auth tag; body frames with `PlaintextBudget` and
`EncryptFrameSeq` (VR-017), body AAD, IV and frame prefix (VR-005; the
`ct ‖ tag` append model-only); AES-GCM in prim (VR-006, VR-014); **signing-key
gate** `signing_key_gate` → `SigningKeyPresent` (`esdk/src/encrypt_gate.rs`),
VR-019, labelled "one direction (finding VR-019 F1)"; ECDSA signing in prim
(VR-008); footer to the caller's `Sink`.

The dataflow stops at the MPL node (Decisions). Data-key handling inside esdk is
shown as a note on `secret` (VR-011: confinement `compiler_lint`, accessors
`verus_in_crate`).

### 5.4 Tab 3: Threat model

Four sections, each a table whose rows carry component tags, plus the link view.
All rows come from the structured threat register (§6.1), which mirrors
`docs/threat-model.md`.

- **Assets** (`docs/threat-model.md` §4, A1–A10): id, name, C/I/A ratings,
  component tags. Assets held only outside the ESDK (A7 KMS CMK / wrapping keys,
  A8 branch keys, A9 AWS credentials) are tagged to the external node that holds
  them (MPL, KMS) and marked out of scope for this dashboard.
- **Adversary models** (§5: Network (Dolev-Yao), Local, Insider, Supply Chain):
  capabilities, relevant attacks, component tags where the register gives them.
  The doc has no ids for these; the register adds them (§9 Q5).
- **Threat actors** (§5 "Threat Actors": Network Attacker, Malicious Insider,
  Compromised Keyring, Ciphertext Attacker, Supply Chain Attacker), each with its
  adversary model; the legitimate actors (Encryptor, Decryptor, KMS
  Administrator, SDK Operator) in a separate, collapsed list.
- **STRIDE register** (§8: S1–S4, T1–T8, R1–R3, I1–I6, D1–D5, E1–E5), grouped by
  category. Per threat: title, assets, trust boundaries (both id sets, §6.2),
  entry point, component tags, severity and likelihood (from the §10 analysis
  and Appendix A matrix, `null` when the doc does not rate it), residual risks
  (§13, RR1–RR7), the spec mitigation as text, `relies_on[]`, and the target
  links.

**Threat ↔ target links (Decisions, tab 3).** Shown both ways inside tab 3:

- Each threat card lists its linked targets. Each link shows the target id, the
  relation (`mitigates`, `limits`, `related`) and **one level chip per target
  part**, with the part label. A threat with no `mitigates` link shows its
  register category with its `no_target_reason`: "No verification target"
  (real gaps only, a solid red badge), "By design", "Trusted to crypto and
  dependencies", "Cannot be proven by Verus" or "Not applicable" (grey
  badges). Its `limits` and `related` links
  stay visible in their own lines. The exception is a threat outside the
  library (every component tag is an external node, §8), which shows "Outside
  the ESDK" (library short name from the profile) with the names of those
  external components (for example "MPL (aws-crypto-mpl), AWS KMS") and the
  register's `scope_reason`, in a blue-grey badge. The card heading carries
  the same badge.
- Above the STRIDE register, the summary is a table with four columns
  (Status, Group, Count, What it means) giving the seven groups separately,
  then a Total row (the sum, equal to the number of threats). The Status
  column groups the rows: "✅ Covered" (Mitigated); "⚠️ Open" (No verification
  target, a red-highlighted row with the red badge); "Accepted, no "mitigates"
  link" (By design, Trusted to crypto and dependencies, Cannot be proven by
  Verus, Not applicable, grey badges); "Out of scope" (Outside the ESDK). The
  status markers are plain Unicode characters, so they render offline. "No verification
  target" counts real gaps only, so accepted threats never inflate it and gaps
  are never folded into another group. The JSON has the same counts in
  `threat_coverage.groups`. In the Components tab, each threat listed under a
  component carries the same marker (its category label with the reason as a
  tooltip, or "Outside the ESDK"; nothing when mitigated).
- A "targets" sub-view lists each target with the threats it traces to and the
  same per-part chips, so the reader can go from a target to its threats without
  leaving tab 3.
- A per-threat summary row shows the set of levels present among its
  `mitigates` links (for example "Verus in shipped code · trusted"), so the
  reader can see which threats are backed by a Verus proof in shipped code, a
  compiler-enforced order, a model, a trusted assumption, code reading, or
  nothing. It is never one "mitigated" badge (§8).
- `relies_on[]` shows checks in a dependency the mitigation rests on, for
  example a commitment-policy check in the MPL default CMM
  (`mpl/src/cmm/default_cmm.rs`, named in `docs/threat-model.md` §7.2 step 3),
  at level `code_reading` behind TB-mpl.

Where the links come from: the threat side and the links are the register's
(Decisions); the register is written with `docs/threat-model.md`, whose §14
table lists a threat id per target. The recommendations YAML `threat_references`
(the recommender's output) is the other direction; the generator compares the
two (§6.4) and marks a disagreement on the threat card rather than choosing one.
At `932a08b5` the two already differ for VR-001: `docs/threat-model.md` §14 says
"E1/E3, T8", the YAML block VR-2026-001 says E3 and T8. Also at `932a08b5`:
VR-011's YAML reference to S3 says VR-011 "cannot protect against" a malicious
keyring, which is a `limits` relation, not `mitigates`; VR-017 references `AT1`
(Attack Tree 1), not a STRIDE id (§9 Q7); VR-012, VR-013, VR-014, VR-016,
VR-018 and VR-020 have no threat reference (VR-008 has no YAML block, profile
`ids.known_gaps`), and `docs/threat-model.md` says VR-020 "bears on T1 and T5",
which the register records as `related`.

## 6. Sources and anti-drift

### 6.1 Machine-readable sources

Today `docs/threat-model.md` and the pipeline agents' outputs are prose
markdown. The generator does not scrape them for content. Instead, the agents
that write the markdown also write structured files next to the profile (where
exactly is §9 Q3). Proposed files:

| File | Holds | Written by | Updated by |
|---|---|---|---|
| `.kiro/verification-profile/threat-register.yaml` | `baseline` sha, assets, adversary models, threat actors (threat and legitimate), both trust-boundary sets with `maps_to`, threats with STRIDE category, assets, boundaries, entry point, component tags, scope, severity, likelihood, residual risks, spec mitigation, `relies_on`, and target links with `relation` | `threat-model-generator`, in the same run that writes `docs/threat-model.md` | `ai-verification-update`, after approval, in the same edit as the markdown |
| `.kiro/verification-profile/components.yaml` | per component id: purpose (when not in the profile), inputs, outputs, explicitly trusted boundaries, spec references; the list of code modules deliberately left without a spec | `spec-analyzer` (its "Component Inventory" and "Map the Architecture" output) | `ai-verification-update`, when the delta touches a component |
| `.kiro/verification-profile/diagrams/architecture.mmd`, `dataflow-encrypt.mmd`, `dataflow-decrypt.mmd` | Mermaid text for the two diagrams (§6.3) | `spec-analyzer` (its "Architecture Overview" and "Data Flows" output) | `ai-verification-update` |

The profile stays the inventory: crates, `components` (name, path, role),
`trust_boundaries`, `typestate_gates`, `targets`, `tcb`, `unsafe_surface`. The
new files add only what the profile does not hold; a fact in both is a drift
check, not a second source.

Neither `spec-analyzer` nor `threat-model-generator` has the `write` tool today
(both list `tools: ["read", "web"]`), so either they gain it or the pipeline
saves their output (§10).

### 6.2 Two sets of trust-boundary ids

`docs/threat-model.md` §6 uses TB1–TB6 (Application ↔ ESDK, ESDK ↔ AWS KMS,
ESDK ↔ Local Keys, Encrypt Host ↔ Decrypt Host, ESDK ↔ DynamoDB, Process Memory
↔ OS), and its STRIDE tables cite them. The profile uses `TB-aws-lc-rs`,
`TB-mpl`, `TB-kms`, `TB-shim`, `TB-A`, `TB-stream`, `TB-zeroize`, which the
architecture diagram draws. The register keeps both and a `maps_to` list per id,
written by threat-model-generator and reviewed by a person; the generator checks
that every id it sees is in one of the two sets. Whether to merge them into one
set is §9 Q2.

### 6.3 Diagram sources

- Each Mermaid node that stands for a component, boundary or target uses an id
  derived from it by one fixed rule (for example `::` and `-` replaced by `_`),
  so the generator can map node ↔ component without a side table.
- The source holds structure only. Level colours are not written in it: the
  generator appends Mermaid `class` lines that give each gate node the class of
  its target part's level from the status data. A level change never needs a
  diagram edit, and a diagram cannot show a level the status oracle does not.
- Gate nodes name the token (`CommitmentAccepted`, `HeaderVerified`,
  `SignaturePresence`, `SignatureVerified`, `HeldFinalPlaintext`, `OpenBuffers`,
  `SigningKeyPresent`) and the target id.
- The generator embeds the checked text in `diagrams{}` and the HTML.

### 6.4 Drift checks

The generator runs these on every run and writes them to `checks[]`; a `fail`
stops the run, a `warn` is shown in the HTML warning bar. `ai-verification-update`
runs the same checks in its drift pass and reports them in
`verification-drift.md` (profile `artifacts.task_notes_dir`).

| Check | Compares | Result on mismatch |
|---|---|---|
| `ids-markdown-register` | the id column only of the tables in `docs/threat-model.md` §4, §6, §8 and §13 (first cell of each row: `A1`…, `TB1`…, `S1`…, `RR1`…) vs the register's ids. This reads ids, not content | warn, listing ids in one but not the other |
| `register-baseline` | the register's `baseline` vs the baseline marker of `docs/threat-model.md` (profile `artifacts.baseline_markers`) | warn |
| `threat-links-agree` | register links vs the recommendations YAML `threat_references` | warn per target, both shown on the card |
| `link-targets-exist` | every linked target id is in profile `targets[]` | fail |
| `components-exist` | every component path in the profile and `components.yaml` exists in the repo | fail |
| `modules-covered` | every `mod` in `esdk/src/lib.rs`, `esdk/src/message/mod.rs`, `esdk/src/message/body/mod.rs` and `prim/src/lib.rs` is a component or in the "no spec" list | warn |
| `tags-known` | every component tag in the register is a known component id (and none is an MPL module) | fail |
| `scope-vs-tags` | a threat's register `scope` vs its tags: `out_of_scope` with any in-scope tag, or `in_scope` with only external tags (the tags decide the label) | warn |
| `no-target-category` | each threat's register `no_target_category` / `no_target_reason` vs its coverage (§8) | fail for an unknown category, or a threat with no `mitigates` link, not outside, missing a category or reason; warn for a category or reason on a mitigated threat, or a category on an outside threat |
| `target-components` | every target part's `where` path maps to a component | warn |
| `tag-vs-target` | a threat linked to a target whose part lives in a component the threat is not tagged with (at module or crate level) | warn |
| `diagram-nodes` | every crate, profile `components` entry and profile `trust_boundaries` id appears in the architecture diagram; every gate in profile `typestate_gates` appears in the dataflow diagrams; no node names an unknown id | warn for missing, fail for unknown |
| `gate-tokens-in-code` | each token named in a dataflow diagram has a `struct <Token>` in its profile `typestate_gates[].module` | fail |

## 7. Where it lives and how it runs

Where the generator and its output live is an open packaging decision (§9);
record the choice in profile `packaging_decisions` when it is made. The
proposal below is one option, not a decision.

- Output: `docs/verification-dashboard.html` + `docs/verification-status.json`
  (co-located with the other verification docs). A reviewer suggested a page
  on `aws.github.io/aws-crypto-tools-commons/` instead.
- Trigger: `make dashboard` (a new target that runs the generator). Regenerate
  on demand; the HTML and JSON are committed so a reader needs no toolchain.
- Later, optional: hook the generator into the `ai-verification-update` drift
  flow (so a status refresh updates the dashboard) and/or a CI job. The CI hook
  depends on PR #103 Q2 (whether the Verus toolchain runs in CI); until that is
  decided, the dashboard is regenerated locally.
- The MPL gets its own profile and dashboard instance from the same toolkit
  (Decisions); this design does not build it.

## 8. Honesty and staleness rules

- Every count is from a **live run** at generation time, cited with its command;
  never inferred from code, never hand-edited in the JSON.
- The JSON records `generated` and a snapshot note; the HTML shows both. The
  dashboard never implies the numbers are live.
- If the generator cannot run the `make` targets (no Verus toolchain), it must
  **fail or clearly mark counts as unavailable**, not fall back to stale numbers.
- Level is taken from the report oracle; YAML/report disagreements are surfaced,
  not hidden.
- The dashboard inherits the no-overclaim rule: it must not present a
  model-only, compiler/clippy, or trusted result as a Verus proof of shipped
  code.

Rules for the Components and Threat model tabs:

- **A threat is never shown as mitigated beyond its targets' actual level.** Its
  summary is the set of levels of its linked target parts, taken from the status
  oracle at this run; the register holds links, never levels.
- **Split targets show every part.** VR-001 shows (a) `verus_in_crate`, (b)
  `verus_gate_compiler_order`, (c) `trusted`; VR-019 shows its one part labelled
  "one direction (finding VR-019 F1)"; VR-007 shows the `not_started` ordering
  part next to the in-crate decision. A threat card never shows only the best
  part.
- Level 2 is labelled "Verus gate + compiler order", never "Verus-proven" alone.
- Only `mitigates` links count toward the summary. `limits` (VR-011 for S3) and
  `related` (VR-020 for T1 and T5) are shown in their own lines and do not
  count.
- A threat with no `mitigates` link is never shown as mitigated, even when
  `docs/threat-model.md` lists a spec mitigation; the spec mitigation is text,
  not a level. Unless it is outside the library, it shows its register
  category and reason:
  - `gap`, "No verification target": a real gap that a proof or a code change
    could close (ESDK: E1, D2, D4).
  - `by_design`, "By design": the message format or the spec accepts it
    (ESDK: I2, I3, R1, R2).
  - `trusted_dependency`, "Trusted to crypto and dependencies": the defense
    rests on aws-lc-rs or a trusted MPL keyring/CMM, not on code this library
    proves (ESDK: S2, S3, I4). The value is not `trusted`, the ladder level.
  - `not_provable`, "Cannot be proven by Verus": a property Verus does not
    check, such as a code-review question (ESDK: I6).
  - `not_applicable`, "Not applicable": the threat cannot happen in this code
    (ESDK: E5).
  The category and reason are explicit register data with a
  `no_target_source`, never inferred from text. Check `no-target-category`
  (§6.4): an unknown category, or a missing category or reason on a threat
  with no `mitigates` link that is not outside, fails the run; a category or
  reason on a mitigated threat, or a category on an outside threat, warns and
  is not shown. A `limits` link (for example VR-015 for S2, VR-011 for S3 and
  I6, VR-019 for R1) never moves a threat out of its category.
- **Outside the library.** A threat is outside when it has at least one
  component tag and every tag is an external node of the component tree
  (profile `crates[]` with `verus_enabled: false`, or `components.yaml`
  `externals`), not a crate or module of this library (for the ESDK: not
  `aws-esdk`, `aws-mpl-primitives` or the C++ shim `aws-esdk-cpp`). The rule
  reads the tags and the component kinds, never a list of threat ids. Such a
  threat with no `mitigates` link shows "Outside the <library short name>"
  (profile `library.short_name`; "Outside the ESDK" here) with its external
  components, never "no gap". The register's `scope` is a cross-check only: the
  label follows the tags, `scope: in_scope` on an all-external threat keeps it
  in the gap group, and a disagreement warns (`scope-vs-tags`).
- A threat with ANY in-scope tag (for example D4, tagged
  `aws-esdk::message::header` and `aws-crypto-mpl`) is never labelled outside;
  with no `mitigates` link it shows its category (D4: "No verification
  target"), even when the register says `out_of_scope`. An unknown tag counts
  as in scope.
- An outside threat that has a `mitigates` link shows the link and its levels
  normally and counts as mitigated; its card heading still carries the outside
  badge.
- The summary counts keep seven groups: mitigated, No verification target
  (real gaps only, shown most prominently), By design, Trusted to crypto and
  dependencies, Cannot be proven by Verus, Not applicable, and outside the
  library. They sum to the threat
  count, which the summary table shows as its Total row (§5.4).
- Reliance on the MPL, aws-lc-rs or another trusted dependency is shown at the
  boundary's `ladder_level` from the profile (`code_reading` for facts resting on
  MPL invariants, `trusted` / `assumed_labeled` for aws-lc-rs).
- A link the register and the recommendations YAML disagree on is shown with a
  drift marker and both values.
- A component spec is labelled as agent-written description, not proof. A module
  with no spec shows "no spec", not an empty spec.
- Diagram gate colours come only from the status data (§6.3).
- When a structured source is missing or fails to parse, the tab shows "source
  missing" with the path; it does not render as if there were no threats or
  components.

## 9. Open questions

Earlier questions:
1. **Generator language and location: answered** (see Decisions). A standalone
   Python 3 script in `.kiro/verification-toolkit/dashboard/`, writing to `docs/`.
2. **Commit the generated HTML/JSON: answered** (see Decisions). Both are
   committed on the working branch.
3. **CI integration**, tied to PR #103 Q2. Still open; defer until that is answered.
4. **Which target details the page shows by default: answered** (see Decisions).
   The Targets tab shows each target with a short plain-language description,
   its level (per part), threats and evidence. Other schema v1 details (agent,
   spec references, findings, mutation counts, per-file model counts) stay in
   the JSON and appear in an expandable row.

New questions for the tabs (numbered Q1–Q9 in the text above):

- **Q1. Component id scheme: answered** (see Decisions): Rust module path, `aws-esdk::message::header`. Options that were considered: (a) Rust path, `aws-esdk::message::header`
  (matches the crate and `mod` names; the examples use it as a placeholder);
  (b) file path, `esdk/src/message/header.rs` (matches profile `where` fields
  directly); (c) the profile's short names (`decrypt_gate`, `C++ shim`), which
  are not unique across crates.
- **Q2. Trust-boundary ids: answered** (see Decisions): keep both sets unchanged, related by `maps_to`. Options that were considered: Keep the threat model's TB1–TB6 and the profile's
  `TB-*` side by side with a `maps_to` list (no doc change), or merge into one
  set (changes `docs/threat-model.md` §6 and §8, or the profile).
- **Q3. Where the structured sources live: answered** (see Decisions): next to the profile in `.kiro/verification-profile/`, moving with the package later. Options that were considered: Next to the profile in
  `.kiro/verification-profile/` (proposed above), but `.kiro` location is on hold
  (profile `packaging_decisions` `kiro-location`; PR #103 comment 4605348906
  suggests internal packages); alternatives are `docs/` next to the markdown,
  or the toolkit package once its location is decided.
- **Q4. The C++ shim: answered** (see Decisions): its own component. Options that were considered: Show `esdk/shims/aws-esdk-cpp/` (package `aws-esdk-cpp`)
  as its own crate component with a spec and its `unsafe` (profile
  `unsafe_surface.elsewhere`), or only as an external caller node at `TB-shim`.
- **Q5. Ids for adversary models and threat actors: answered** (see Decisions): `AM-*` / `TA-*`; actors optional per threat at first. Options that were considered: `docs/threat-model.md` §5
  gives none. Choose a scheme (for example `AM-network`, `TA-ciphertext`), and
  whether the register must name actors per threat (the doc does not today) or
  leaves `actors` as `null`.
- **Q6. Module-level tagging: answered** (see Decisions): crate tag required, module tags optional at first. Options that were considered: Require a module tag for every in-scope threat,
  asset and esdk module (strict; `tags-known` and `modules-covered` become
  fail), or require only a crate tag with module tags optional (looser; the
  "tagged at crate level" group carries the rest). Same choice for the esdk
  modules in code that have no profile entry (`builder`, `config`, `error`,
  `operation`, `shapes`, `suites`, `types`, `materials`).
- **Q7. Attack-tree ids: answered** (see Decisions): attack trees are their own register items. Options that were considered: VR-017 references `AT1` (Attack Tree 1,
  `docs/threat-model.md` §9). Add attack trees to the register as items that
  targets can link to, or map each attack tree to the STRIDE threats it
  decomposes and link those.
- **Q8. Mermaid vendoring: answered** (see Decisions): one pinned version vendored with the generator, with checksum and licence. Options that were considered: Which Mermaid version to pin, where the vendored
  copy and its checksum and licence live (with the generator, or in the toolkit),
  and whether the size it adds to the committed HTML is acceptable.
- **Q9. Architecture diagram depth: answered** (see Decisions): crate-level diagram plus a per-crate module diagram on selection. Options that were considered: One diagram with every esdk and prim
  module, or a crate-level diagram with a per-crate module diagram shown when a
  crate is selected.

## 10. Build plan

*Done.* This plan has been carried out; it is kept as the record of what was
planned. There is no `make dashboard` target: the generator is run directly
(see `.kiro/verification-toolkit/dashboard/README.md`). The prototype is
superseded.

The prototype proves the shape of tab 1; the production version is a
multi-file build (generator + status schema + HTML renderer + `make dashboard`
target) and warrants the full plan → implement → review loop, run in a worktree
(the standing default for this project). The throwaway prototype in
`.agents/tasks/dashboard-proto/` is the reference for the rendered layout and
the v1 JSON schema, and is discarded once the production version lands.

What the tabs add (built after the §9 answers):

- **Generator.**
  - Schema v2 output (§4.1) with `sources[]` hashes and `checks[]`.
  - Read the profile's `components`, `trust_boundaries`, `typestate_gates`,
    `unsafe_surface`, `tcb.modules`; read `components.yaml`, the register and
    the `.mmd` files; read the code only for paths, `mod` lines and token
    `struct` names.
  - Compute the component tree, each component's targets, trusts, threats and
    assets, and each target's `components[]`.
  - Copy target part levels onto threat links from the status-oracle levels.
  - Run the §6.4 checks; add level classes to the Mermaid text.
- **Renderer.** Tab bar and URL-hash state; the selected-component filter across
  tabs; the tree and spec panel; the threat tables and the two-way link view;
  inlined, pinned Mermaid with `securityLevel: 'strict'`, lazy render per tab and
  JS click handlers on SVG nodes; the no-script fallback.
- **threat-model-generator** (`.kiro/agents/threat-model-generator.md`): write
  `threat-register.yaml` with the markdown in the same run, with ids for every
  item, component tags (crate and, per Q6, module), both boundary sets with
  `maps_to`, links with `relation`, and `relies_on`; no levels in the register.
  Needs the `write` tool or the pipeline saves its output.
- **spec-analyzer** (`.kiro/agents/spec-analyzer.md`): write `components.yaml`
  and the three `.mmd` sources from its Component Inventory, Architecture
  Overview and Data Flows sections, following the node-id rule of §6.3. Same
  `write` tool question.
- **verification-recommender** (`.kiro/agents/verification-recommender.md`): no
  format change; keep `threat_references` ids in the register's id set (STRIDE
  ids, or attack-tree ids per Q7).
- **ai-verification-update** (`.kiro/agents/ai-verification-update.md`): add the
  §6.4 checks to its drift checklist; after approval, update the register,
  `components.yaml` and the diagram sources in the same edit as the markdown,
  and move the register's `baseline` with the doc's baseline marker.
- **Profile** (`.kiro/verification-profile/verification-profile.yaml`): list the
  new structured files (under `artifacts.maintained` or a new field) once Q3 is
  answered; add the prim modules to `components` if Q6 requires specs for them.
- **First fill.** A one-time pass writes the register from the current
  `docs/threat-model.md` and the component and diagram sources from the profile
  and code, reviewed by a person before the first generated tab is committed.
