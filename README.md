# `aegis-ledger`

**Local-first SOC L2 Alert Fusion, Skill-Pack Runbooks, & Replayable Cryptographic Decision Ledger CLI in Rust.**

`aegis-ledger` ingests heterogeneous security telemetry (Windows Event / Sysmon, AWS CloudTrail / IAM, Microsoft Entra ID, Firewall, EDR), correlates multi-stage attacks across sliding time windows and entity pivots, attaches portable Markdown+YAML SOC L2 runbooks with interpolated KQL/Splunk/OSQuery pivot queries, executes triage in deterministic `offline` mode or via optional local/cloud AI providers (`ollama`, `gemini`, `openai-compat`), and seals every decision step inside a verifiable SHA-256 hash-chained `ledger.jsonl`.

## Inspiration & Design Lineage

- **Alert Fusion & Cryptographic Decision Ledger**: Inspired by [`beenuar/AiSOC`](https://github.com/beenuar/AiSOC) — multi-source alert fusion, MITRE ATT&CK kill-chain mapping, and step-by-step replayable decision audit trails.
- **Portable SOC Skill Packs**: Inspired by [`mattpocock/skills`](https://github.com/mattpocock/skills) and [`NousResearch/hermes-agent`](https://github.com/NousResearch/hermes-agent) — human-readable Markdown+YAML runbooks that travel with the repository and inject live incident context into containment playbooks.

## Key Capabilities

- **Streaming Multi-Source Ingestion (`src/ingest.rs`)**: Line-by-line JSONL (plus JSON array/bundle fallback) normalizing Entra ID, CloudTrail, Windows Event, Sysmon, Firewall, and EDR schemas.
- **Deterministic Sliding-Window Pivot Fusion (`src/fusion.rs`)**: Correlates alerts within `--window` seconds across `src_ip`, `host`, `user`, and `process_hash` pivots (including transitive multi-stage kill-chain bridging), deduplicates noisy repeats, maps MITRE ATT&CK tactics/techniques, and computes a bounded `0..=100` composite risk score.
- **Portable Skill-Pack Runbooks (`skills/*.md`, `src/skills.rs`)**: Parses Markdown runbooks with YAML frontmatter and interpolates live incident pivots into KQL, Splunk SPL, and OSQuery hunt queries.
- **3-Tier Execution Modes (`src/triage.rs`)**:
  1. `offline` (default): 100% deterministic local rules/heuristics, zero network calls, bit-for-bit replayable.
  2. `ollama`: Local Ollama `/api/chat` (default `qwen3.5:2b` via `OLLAMA_BASE_URL` / `OLLAMA_MODEL`) with bounded timeout and automatic deterministic fallback.
  3. `gemini` / `openai-compat`: Optional cloud endpoints configured strictly via environment variables or `.env`, also recording automatic fallback provenance in the ledger on error/timeout.
- **Tamper-Evident Ledger & Replay (`src/ledger.rs`)**: SHA-256 hash-chained `ledger.jsonl` with independent `verify` and deterministic `replay` commands.

## Architecture

See [docs/architecture.md](docs/architecture.md) for the full Mermaid pipeline diagram, data model, and threat/tamper model, and [docs/ledger-spec.md](docs/ledger-spec.md) for the canonical hashing specification.

## Installation & Build

```bash
cargo build --release
```

## Quick Start (CLI Examples)

### 1. List Available SOC L2 Skill Runbooks

```bash
cargo run -- skills --skills-dir skills
```

### 2. Run Deterministic Offline Triage

```bash
cargo run -- triage \
  --input examples/sample_alerts.jsonl \
  --mode offline \
  --window 900 \
  --skills-dir skills \
  --out-dir out
```

Produces:
- `out/ledger.jsonl` — SHA-256 hash-chained decision ledger
- `out/report.md` — SOC L2 Markdown incident report
- `out/bundle.json` — Portable JSON bundle for replay and escalation

### 3. Verify Cryptographic Ledger Integrity

```bash
cargo run -- verify --ledger out/ledger.jsonl
```

Exits `0` (`VALID`) if intact, or non-zero (`TAMPERED`) with the exact offending sequence index and mismatch reason.

### 4. Deterministically Replay a Decision Bundle

```bash
cargo run -- replay --ledger out/ledger.jsonl --bundle out/bundle.json --skills-dir skills
```

Independently verifies the hash chain and re-executes `ingest` hash checks, `fusion`, `skill_match`, and (for offline mode) `triage` to confirm bit-for-bit reproducibility.

### 5. Optional AI Provider Modes

Copy `.env.example` to `.env` (never commit `.env`) or export variables in your shell:

```bash
# Local Ollama (default model: qwen3.5:2b)
cargo run -- triage --input examples/sample_alerts.jsonl --mode ollama --out-dir out

# Google Gemini (requires GEMINI_API_KEY)
cargo run -- triage --input examples/sample_alerts.jsonl --mode gemini --out-dir out

# OpenAI-compatible API (requires OPENAI_COMPAT_BASE_URL + OPENAI_COMPAT_API_KEY)
cargo run -- triage --input examples/sample_alerts.jsonl --mode openai-compat --out-dir out
```

If any provider is unreachable, times out, returns HTTP non-2xx, or emits invalid JSON, `aegis-ledger` automatically falls back to deterministic offline triage and records `executed_mode: "offline"` plus `fallback_reason` inside `ledger.jsonl` and `report.md`.

## Security & Tamper-Evidence Design

- Zero `unsafe` code (`#![forbid(unsafe_code)]` via `Cargo.toml`).
- Strict Clippy lints denying `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `indexing_slicing`, and `let_underscore_must_use`.
- Synthetic sample telemetry in `examples/sample_alerts.jsonl` uses only RFC 5737 TEST-NET IP ranges (`192.0.2.*`, `198.51.100.*`, `203.0.113.*`) and `.invalid` domains.
- No secrets or credentials are stored anywhere in the repository.

## License

[MIT](LICENSE) — Copyright (c) 2026 Muhammed Muffasil.
