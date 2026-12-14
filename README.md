# ShardJacker

Elasticsearch security assessment tooling.

> **⚠️ LEGAL DISCLAIMER:** This tool is provided for **authorized security
> testing and research only.** Unauthorized access to computer systems is
> illegal under the Computer Fraud and Abuse Act (CFAA), the Computer Misuse
> Act, and equivalent laws in most jurisdictions. You are solely responsible
> for obtaining **written authorization** before running this tool against any
> system. The authors assume no liability for misuse or damage caused by this
> software. See [LICENSE](LICENSE) for terms.

> **⚠️ v1 (`shardjacker.py`) has been removed.** It contained known security
> defects: incorrect has_privileges API usage (wrong endpoint and body shape)
> that silently fell through to destructive writes, plaintext credential
> leakage in curl reproduction output, and aggressive payload strings. Use
> `ShardJacker_v2.py` only.

---

## ShardJacker v2

A production-grade Elasticsearch security assessment framework. It performs
reconnaissance, non-destructive privilege classification, optional (gated)
exploitation confirmation, read-evidence collection, and reliable artifact
cleanup against Elasticsearch/OpenSearch clusters.

> **AUTHORIZED USE ONLY.** In its active modes this tool writes to and can
> delete data from target clusters. Only run it against systems you are
> explicitly authorized to test.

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
| `--no-password-prompt` | Do not prompt for a password if none supplied. |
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

### Cleanup and artifact tracking

Every mutating artifact carries an engagement marker and is tracked in a
cleanup ledger. Inline cleanup runs immediately after each exploit
confirmation. If inline cleanup fails, artifacts are recorded with their
failure reason and exit code 3 signals the operator to re-run with
`--mode sweep`.

The sweep mode finds leftovers by index-name prefix (`shardjacker-<id>-*`)
and by querying the `_shardjacker.engagement` marker field across all indices.
This provides auditable, best-effort cleanup even after crashes or
interrupted runs. Note that sweep itself can fail if permissions have been
revoked or the cluster is unreachable — always verify the ledger file after
a sweep.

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

### License

MIT. See [LICENSE](LICENSE).
