# Cryptographic Decision Ledger Specification (`aegis-ledger/v1`)

## File Format (`ledger.jsonl`)

`ledger.jsonl` is a UTF-8, newline-delimited JSON stream where each line represents one sealed [`LedgerEntry`](../src/types.rs).

### Entry Schema

```json
{
  "seq": 0,
  "timestamp": "2026-12-13T18:00:00.123456789Z",
  "step": "ingest",
  "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
  "payload_hash": "<64-char lowercase hex sha256>",
  "entry_hash": "<64-char lowercase hex sha256>",
  "payload": { "...": "..." }
}
```

### Canonical Hashing Rules

1. **Genesis Anchor**: Entry `seq = 0` MUST set `prev_hash` to 64 ASCII `'0'` characters (`Sha256Digest::genesis()`).
2. **Payload Digest**:
   `payload_hash = SHA256(compact_canonical_json(payload))`
   Because `serde_json::Value` uses `BTreeMap` internally in standard configuration (and domain structs preserve fixed field order), canonical JSON serialization is deterministic across runs and platforms.
3. **Entry Digest**:
   `entry_hash = SHA256(compact_canonical_json({ seq, timestamp, step, prev_hash, payload_hash, payload }))`
4. **Chain Linkage**:
   For every entry `i > 0`:
   - `entry[i].seq == i`
   - `entry[i].prev_hash == entry[i - 1].entry_hash`

## Verification Algorithm (`verify_ledger`)

1. Reject empty ledgers (`entries == 0`).
2. Iterate entries line-by-line, checking:
   - Valid JSON deserialization into `LedgerEntry`.
   - Exact sequence continuity (`entry.seq == expected_seq`).
   - Exact chain linkage (`entry.prev_hash == expected_prev_hash`).
   - Recomputed `payload_hash == entry.payload_hash`.
   - Recomputed `entry_hash == entry.entry_hash`.
3. Return `LedgerStatus::Valid { entries, head_hash }` or `LedgerStatus::Tampered { seq, reason }`.

## Replay Verification Algorithm (`replay_bundle`)

1. Run `verify_ledger(ledger_path)` and fail immediately on any tampering.
2. Load `bundle.json` and assert `bundle.ledger_head_hash == head_hash` and `bundle.ledger_entry_count == entries`.
3. Recompute and verify `payload_hash` against the recorded ledger for all deterministic stages:
   - `ingest`: `ingest_step_payload(bundle.input_digest, bundle.alerts)`
   - `fusion`: re-run `correlate_alerts(bundle.alerts, bundle.window_seconds)` and compare both `CorrelatedIncident` structs and `fusion_step_payload` hash.
   - `skill_match`: reload `skills/` and re-run `match_skills` per incident; compare `matched_skills` and `skill_match_step_payload` hash.
   - `triage` (when `requested_mode == offline`): re-run `triage_offline` per incident; compare `TriageDecision` structs and `triage_step_payload` hash.
