# Architecture — `aegis-ledger`

`aegis-ledger` is a local-first SOC L2 decision pipeline that fuses multi-source security alerts into correlated incidents, binds portable Markdown+YAML investigative runbooks, performs deterministic or LLM-assisted triage with guaranteed offline fallback, and seals every stage in a SHA-256 hash-chained decision ledger.

## Pipeline Flowchart

```mermaid
flowchart TD
    A["Input Alerts (.jsonl / .json)"] --> B["ingest.rs: Streaming Normalization"]
    B --> L0["Ledger Step 0: Ingest"]
    B --> C["fusion.rs: Sliding-Window Pivot Correlation & MITRE Mapping"]
    C --> L1["Ledger Step 1: Fusion"]
    C --> D["skills.rs: Markdown+YAML Runbook Matching & Query Interpolation"]
    E["skills/*.md Runbooks"] --> D
    D --> L2["Ledger Step 2: SkillMatch"]
    D --> F{"triage.rs: TriageMode"}
    F -->|offline| G["Deterministic Rules Engine"]
    F -->|ollama / gemini / openai-compat| H["HTTP Provider via ureq"]
    H -->|Valid JSON Verdict| I["Provider Provenance"]
    H -->|Timeout / HTTP Error / Bad JSON| G
    G --> I
    I --> L3["Ledger Step 3: Triage"]
    I --> J["report.rs: report.md & bundle.json"]
    J --> L4["Ledger Step 4: Report"]
```

## Core Data Model

- **Validated Newtypes (`src/types.rs`)**:
  - `AlertId` & `IncidentId`: non-empty, control-character-free identifiers enforced at construction and deserialization.
  - `Sha256Digest`: 64-character lowercase hexadecimal SHA-256 wrapper with `genesis()` (`0x00..00`).
  - `WindowSeconds`: `NonZeroU64` enforcing strictly positive correlation windows.
- **Exhaustive Enums**:
  - `AlertSource` (`WindowsEvent`, `Sysmon`, `CloudTrail`, `EntraId`, `Firewall`, `Edr`, `Other`)
  - `Severity` (`Low`, `Medium`, `High`, `Critical`)
  - `TriageMode` (`Offline`, `Ollama`, `Gemini`, `OpenAiCompat`)
  - `StepKind` (`Ingest`, `Fusion`, `SkillMatch`, `Triage`, `Report`)
  - `Verdict` (`TruePositive`, `Suspicious`, `BenignPositive`, `FalsePositive`)
  - `LedgerStatus` (`Valid`, `Tampered`)

## Alert Fusion & Scoring

1. Alerts are sorted deterministically by `(timestamp, id)`.
2. Alerts within `WindowSeconds` of a cluster's `last_seen` that share at least one normalized pivot (`src_ip`, `host`, `user`, `process_hash`) are merged—supporting transitive kill-chain bridging across heterogeneous telemetry (e.g., Entra sign-in IP -> CloudTrail IAM -> Sysmon host execution).
3. Identical repeat alerts inside the sliding window increment `deduplicated_repeats` instead of linearly inflating risk.
4. Composite risk (`0..=100`) combines peak severity, source diversity, MITRE ATT&CK tactic progression, distinct alert breadth, and a capped repeat bonus.

## Threat & Tamper Model

- **Protected Properties**:
  - **Post-hoc log alteration**: Editing any alert count, verdict, timestamp, sequence number, or payload in `ledger.jsonl` breaks `payload_hash`, `entry_hash`, or `prev_hash` linkage and is detected by `verify_ledger()`.
  - **Truncation or reordering**: Removing, inserting, or reordering any entry breaks `seq` monotonicity and `prev_hash` continuity.
  - **Silent AI fallback masking**: Every provider failure (timeout, HTTP non-2xx, invalid schema, missing key) records `executed_mode: "offline"` and `fallback_reason` inside the sealed `Triage` ledger entry.
  - **Deterministic reproducibility**: `replay_bundle()` re-runs `ingest` verification, `fusion`, `skill_match`, and (for offline runs) `triage` from raw normalized inputs and asserts bit-for-bit `payload_hash` parity.
- **Trust Boundaries & Non-Goals**:
  - `aegis-ledger` provides **tamper-evidence** (cryptographic hash chaining), not hardware-backed non-repudiation or multi-party consensus. An attacker with full write access to both `ledger.jsonl` and `bundle.json` who recomputes the entire chain from `seq = 0` could forge a self-consistent chain unless the `head_hash` is anchored externally (e.g., WORM storage, SIEM archive, or signed commit).
