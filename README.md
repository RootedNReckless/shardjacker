# ShardJacker

Elasticsearch security assessment tooling.

This folder holds both versions of the tool:

| File | Version | Status |
|------|---------|--------|
| `shardjacker.py` | v1 | Legacy. Original single-file write-access prober. Kept for reference. |
| `ShardJacker_v2.py` | v2 | **Current.** Full rewrite — non-destructive by default, engagement-scoped cleanup, structured output. |

The documentation below covers **v2 only**.

---

## ShardJacker v2

A production-grade Elasticsearch security assessment framework. It performs
reconnaissance, non-destructive privilege classification, optional (gated)
exploitation confirmation, read-evidence collection, and reliable artifact
cleanup against Elasticsearch/OpenSearch clusters.

> **AUTHORIZED USE ONLY.** In its active modes this tool writes to and can
> delete data from target clusters. Only run it against systems you are
> explicitly authorized to test.

### Why v2

v2 is a ground-up rewrite that fixes the core defects in v1:

- **Non-destructive by default.** v1's "safe" privilege check called the wrong
  endpoint and always fell through to a real write. v2 uses the correct
  `POST /_security/user/_has_privileges` API with the proper list-shaped body,
  so the default `classify` mode never mutates the cluster.
- **Never loses work.** Every completed target is flushed to a JSONL file
  immediately (`flush()` + `fsync()`), so a crash mid-run keeps all prior
  results. The CSV writer uses a fixed schema with `extrasaction='ignore'`, so
  heterogeneous rows can no longer crash the export.
- **Guaranteed, auditable cleanup.** Every mutating artifact carries an
  engagement marker and is recorded in a cleanup ledger. A `sweep` mode finds
  and removes leftovers, and a post-run report lists anything that failed to
  clean.
- **Safe payloads.** Destructive / SIEM-triggering payloads are off by default
  and gated behind explicit flags with warnings. The default payload is an
  inert, clearly-labeled marker document.
- **Structured, maintainable code.** Enums, dataclasses, type hints, `logging`
  (no `print`), a resilient HTTP client with retry/backoff, and a phase-based
  pipeline instead of god functions.

### Requirements

- Python 3.10+
- `requests`, `urllib3`

```bash
pip install requests urllib3
```

### Modes

| Mode | Destructive? | What it does |
|------|--------------|--------------|
| `recon` | No | Passive: fingerprint, enumerate indices/data streams, optional masked read sample. |
| `classify` *(default)* | No | Non-destructive write-privilege check via the has_privileges API. |
| `exploit` | Yes (gated) | Confirms write capability on writable indices using tracked, auto-cleaned marker artifacts. |
| `sweep` | Yes | Removes leftover engagement artifacts (by index prefix and marker field). Requires `--engagement-id`. |

### Usage

```bash
# Non-destructive privilege classification (default mode)
python ShardJacker_v2.py -t 10.0.0.5:9200 -u elastic

# Passive recon with a masked field sample for evidence
python ShardJacker_v2.py -t 10.0.0.5:9200 --mode recon --read-sample

# Multiple targets from a file, more workers
python ShardJacker_v2.py -f targets.txt -u elastic --threads 10

# Active write confirmation with inert marker docs
python ShardJacker_v2.py -t 10.0.0.5:9200 -u elastic \
    --mode exploit --exploit-type injection --exploit-type bulk

# Dry run — log mutating actions without performing them
python ShardJacker_v2.py -t 10.0.0.5:9200 -u elastic --mode exploit --dry-run

# Clean up leftovers from a prior run
python ShardJacker_v2.py -t 10.0.0.5:9200 -u elastic \
    --mode sweep --engagement-id 20260723-135426-3172c6
```

Scheme is optional in targets (`host:port`); the tool probes `https` then
`http` and scores Elasticsearch-like responses to pick the right one.

### Authentication

Credentials are never taken from the command line by preference. Resolution
order:

1. `--password-file FILE`
2. `ES_PASSWORD` environment variable
3. Interactive `getpass` prompt (unless `--no-password-prompt`)

`-p/--password` exists but warns, since it is visible in process lists and
shell history. Reproduction `curl` commands never embed credentials — they
reference `$ES_USER` / `$ES_PASS` and include `-k`.

### Key arguments

| Argument | Description |
|----------|-------------|
| `-t, --target HOST[:PORT]` | Target host (repeatable). |
| `-f, --target-file FILE` | One target per line (`#` comments allowed). |
| `--mode {recon,classify,exploit,sweep}` | Operating mode. Default `classify`. |
| `-u, --username` / `--password-file` | Authentication (see above). |
| `--threads N` | Concurrent target workers (default 5). |
| `--timeout S` / `--retries N` | Per-request timeout and retry count. |
| `--verify-tls` | Verify TLS certs (off by default for pentest use). |
| `--rate-limit-delay S` | Delay before each request. |
| `--max-indices N` / `--all-indices` | Limit indices per target, or test all. |
| `--index-glob PATTERN` | Only indices matching the glob. |
| `--include-system` | Include dot-prefixed system indices. |
| `--allow-write-probe` | Fallback to a real marker-doc write test if the has_privileges API is unavailable. |
| `--exploit-type TYPE` | `injection`, `modification`, `deletion`, `bulk`, `index_creation` (repeatable). |
| `--payload-class {marker,log_spoof,hostile}` | `marker` (inert, default); others are gated. |
| `--allow-index-create` | Permit the `index_creation` exploit type. |
| `--read-sample` / `--sample-size N` | Collect doc counts and a masked field sample. |
| `--show-sample-data` | Show unmasked values (non-sensitive fields only). |
| `--dry-run` | Log mutating actions without performing them. |
| `--engagement-id ID` | Reuse a specific engagement id (required for `sweep`). |
| `--output-dir DIR` / `--json` / `--csv-prefix` / `--jsonl` | Output locations. |
| `--no-output` | Disable all file output. |
| `-v, --verbose` / `--silent` / `--log-file FILE` | Logging controls. |

Run `python ShardJacker_v2.py --help` for the complete list.

### Output

By default, files are written to `--output-dir` keyed to the engagement id:

| File | Contents |
|------|----------|
| `shardjacker_<id>.jsonl` | Incremental per-target results (one JSON object per line, flushed as each target completes). |
| `shardjacker_<id>.json` | Full structured summary: run metadata, all targets, and a cleanup section. |
| `shardjacker_<id>_indices.csv` | Flat per-index rows (`target, index, status, method, is_data_stream, doc_count, exploit_methods, detail`). |
| `shardjacker_<id>_ledger.json` | Cleanup ledger — every mutating artifact and whether it was removed. |

### Status values

`accessible`, `writable`, `read_only`, `write_blocked` (403 from an index/cluster
block rather than RBAC), `no_access`, `exploit_confirmed`, `error`.

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Completed; all tracked artifacts cleaned. |
| `1` | Fatal error during the run. |
| `2` | Usage error (e.g., no targets, or `sweep` without `--engagement-id`). |
| `3` | Completed, but one or more artifacts failed to clean — run `sweep`. |
| `130` | Interrupted by the user. |

### Safety notes

- Engagement artifacts are stamped with a `_shardjacker` marker field, doc-id
  prefix (`sj-<id>-`), and index-name prefix (`shardjacker-<id>-`) so they can
  always be located and swept, even if inline cleanup fails.
- `log_spoof` and `hostile` payload classes can trip the client's SIEM or affect
  downstream consumers. They are opt-in, self-labeled as authorized test
  artifacts, and emit a warning when used.
- Snapshot/reindex exfiltration capability is **detected only** (via the
  privilege check) and never executed.
- Sample values are masked by default; field names containing hints like
  `pass`, `secret`, `token`, `key`, `ssn`, `card`, `cvv`, `auth` are always
  masked even with `--show-sample-data`.
