#!/usr/bin/env python3
"""ShardJacker v2 - Elasticsearch security assessment framework.

A production-grade rewrite of shardjacker.py. It performs Elasticsearch
reconnaissance, non-destructive privilege classification, optional (gated)
exploitation confirmation, read-evidence collection, and artifact cleanup.

Design goals (vs v1):
  * Non-destructive by default - uses the real has_privileges API, no writes.
  * Every mutating artifact carries an engagement marker and is tracked in a
    cleanup ledger; a --sweep mode can find and remove leftovers.
  * Incremental JSONL persistence - a crash never loses completed work.
  * Structured logging (no print), type hints, dataclasses/enums, no bare except.
  * Phase-based pipeline instead of god functions.

AUTHORIZED USE ONLY. This tool writes to and can delete data from target
Elasticsearch clusters when destructive modes are explicitly enabled. Only run
against systems you are authorized to test.
"""
from __future__ import annotations

import argparse
import csv
import enum
import getpass
import json
import logging
import os
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests
import urllib3
from requests.adapters import HTTPAdapter

try:
    from urllib3.util.retry import Retry
except ImportError:  # pragma: no cover - extremely old urllib3
    from requests.packages.urllib3.util.retry import Retry  # type: ignore[no-redef]

logger = logging.getLogger("shardjacker")

TOOL_NAME = "ShardJacker"
TOOL_VERSION = "2.0.0"
DEFAULT_UA = f"{TOOL_NAME}/{TOOL_VERSION} (authorized-security-assessment)"

# Retry / backoff defaults
RETRY_BACKOFF = 0.5
RETRY_STATUS = [429, 502, 503, 504]

# Historical, version-correlated Elasticsearch CVEs. These are POINTERS for the
# operator to verify against the exact build - not proof of vulnerability.
KNOWN_CVES: dict[str, str] = {
    "1": ("ES 1.x: CVE-2014-3120 (dynamic MVEL script RCE), "
          "CVE-2015-1427 (Groovy sandbox bypass RCE). VERIFY build."),
    "2": ("ES 2.x: CVE-2015-5531 (snapshot API directory traversal). VERIFY build."),
    "5": ("ES 5.x: CVE-2018-3831 (info leak via error messages). VERIFY build."),
    "6": ("ES 6.x: check X-Pack/Security enablement; several auth-bypass advisories. VERIFY build."),
    "7": ("ES 7.x: verify security is enabled; anonymous access & default creds common. VERIFY build."),
    "8": ("ES 8.x: security on by default; focus on weak creds, API keys, misconfig. VERIFY build."),
}


# ── Enums ─────────────────────────────────────────────────────────────────────


class Mode(str, enum.Enum):
    """Top-level operating mode."""

    RECON = "recon"          # passive: enumerate, fingerprint, read evidence
    CLASSIFY = "classify"    # default: non-destructive write-privilege check
    EXPLOIT = "exploit"      # active: confirm write capability with marker docs
    SWEEP = "sweep"          # cleanup: find and remove leftover engagement artifacts


class Status(str, enum.Enum):
    """Unified per-index/target result status."""

    ACCESSIBLE = "accessible"
    WRITABLE = "writable"
    READ_ONLY = "read_only"
    WRITE_BLOCKED = "write_blocked"      # 403 due to index/cluster block, not RBAC
    NO_ACCESS = "no_access"              # 401/403 with no read either
    EXPLOIT_CONFIRMED = "exploit_confirmed"
    ERROR = "error"


class Phase(str, enum.Enum):
    """Pipeline phase - logged on every status update for debuggability."""

    INIT = "init"
    FINGERPRINT = "fingerprint"
    ENUMERATE = "enumerate"
    CLASSIFY = "classify"
    RECON_READ = "recon_read"
    EXPLOIT = "exploit"
    CLEANUP = "cleanup"
    DONE = "done"
    ERROR = "error"


class PayloadClass(str, enum.Enum):
    """Exploit payload safety classes."""

    MARKER = "marker"            # inert, clearly-labeled test artifact (default)
    LOG_SPOOF = "log_spoof"      # fake alert - can trigger client SIEM (gated)
    HOSTILE = "hostile"          # XSS/command-ish content - can harm consumers (gated)


# ── Engagement marker ───────────────────────────────────────────────────────


@dataclass(frozen=True)
class EngagementMarker:
    """Identifies all artifacts created by a single engagement so they can be
    reliably located and swept even if inline cleanup fails."""

    engagement_id: str
    field_name: str = "_shardjacker"

    @property
    def doc_id_prefix(self) -> str:
        return f"sj-{self.engagement_id}-"

    @property
    def index_prefix(self) -> str:
        return f"shardjacker-{self.engagement_id}-"

    def stamp(self) -> dict[str, Any]:
        """Return the marker sub-document embedded in every created doc."""
        return {
            self.field_name: {
                "engagement": self.engagement_id,
                "tool": f"{TOOL_NAME} {TOOL_VERSION}",
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "note": "authorized security test artifact - safe to delete",
            }
        }

    def new_doc_id(self) -> str:
        return f"{self.doc_id_prefix}{uuid.uuid4().hex}"


# ── Configuration ─────────────────────────────────────────────────────────────


@dataclass
class ScanConfig:
    """Immutable-ish run configuration. Passed by reference through the pipeline."""

    mode: Mode
    username: str | None = None
    password: str | None = None
    timeout: float = 15.0
    threads: int = 5
    retries: int = 2
    verify_tls: bool = False
    rate_limit_delay: float = 0.0

    # index selection
    max_indices: int = 50
    no_index_limit: bool = False
    index_glob: str | None = None
    include_system: bool = False

    # classify options
    allow_write_probe: bool = False      # opt-in destructive fallback

    # exploit options
    exploit_types: tuple[str, ...] = ()
    payload_class: PayloadClass = PayloadClass.MARKER
    allow_index_create: bool = False

    # recon evidence
    read_sample: bool = False
    sample_size: int = 1
    show_sample_data: bool = False       # unmasked sample values (sensitive)

    # safety
    dry_run: bool = False

    # output
    output_dir: Path = field(default_factory=lambda: Path("."))
    json_summary: Path | None = None
    csv_prefix: str | None = None
    jsonl_path: Path | None = None
    ledger_path: Path | None = None

    # display
    silent: bool = False
    show_exploit_data: bool = False
    show_read_only: bool = False

    @property
    def auth(self) -> tuple[str, str] | None:
        if self.username and self.password:
            return (self.username, self.password)
        return None

    def effective_max_indices(self) -> int | None:
        """None means unlimited."""
        if self.no_index_limit:
            return None
        return self.max_indices


# ── Result / ledger models ────────────────────────────────────────────────────


@dataclass
class IndexResult:
    """Per-index classification/exploit outcome."""

    target: str
    index: str
    status: Status
    method: str = ""
    is_data_stream: bool = False
    doc_count: int | None = None
    detail: str = ""
    exploit_methods: list[str] = field(default_factory=list)
    curl_repro: list[str] = field(default_factory=list)
    sample_evidence: dict[str, Any] | None = None

    def to_row(self) -> dict[str, Any]:
        """Flatten to a fixed CSV schema (see CSV_FIELDS)."""
        return {
            "target": self.target,
            "index": self.index,
            "status": self.status.value,
            "method": self.method,
            "is_data_stream": self.is_data_stream,
            "doc_count": "" if self.doc_count is None else self.doc_count,
            "exploit_methods": ";".join(self.exploit_methods),
            "detail": self.detail,
        }


@dataclass
class TargetResult:
    """Aggregate outcome for a single target host."""

    target: str
    phase: Phase = Phase.INIT
    reachable: bool = False
    es_version: str = ""
    distribution: str = ""
    cluster_name: str = ""
    security_enabled: bool | None = None
    authenticated_user: str = ""
    cve_notes: str = ""
    snapshot_repos: list[str] = field(default_factory=list)
    capability_flags: dict[str, bool] = field(default_factory=dict)
    indices: list[IndexResult] = field(default_factory=list)
    error: str = ""

    def summary_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for ir in self.indices:
            counts[ir.status.value] = counts.get(ir.status.value, 0) + 1
        return counts


@dataclass
class LedgerEntry:
    """A tracked mutating artifact (doc or index) for guaranteed cleanup."""

    kind: str            # "doc" | "index"
    target: str
    index: str
    doc_id: str = ""
    created_ok: bool = True
    cleaned_ok: bool = False
    error: str = ""


CSV_FIELDS = [
    "target", "index", "status", "method", "is_data_stream",
    "doc_count", "exploit_methods", "detail",
]


# ── Thread-safe result sink (incremental persistence) ─────────────────────────


class ResultSink:
    """Writes every TargetResult to JSONL immediately (flush per write) so a
    crash mid-run never loses completed targets. Also accumulates in memory for
    the end-of-run summary/CSV. Thread-safe."""

    def __init__(self, jsonl_path: Path | None) -> None:
        self._lock = threading.Lock()
        self._jsonl_path = jsonl_path
        self.results: list[TargetResult] = []
        self._fh = None
        if jsonl_path is not None:
            jsonl_path.parent.mkdir(parents=True, exist_ok=True)
            # line-buffered append; every target flushed as one JSON line
            self._fh = open(jsonl_path, "a", encoding="utf-8", buffering=1)

    def add(self, result: TargetResult) -> None:
        with self._lock:
            self.results.append(result)
            if self._fh is not None:
                try:
                    self._fh.write(json.dumps(_serialize_target(result)) + "\n")
                    self._fh.flush()
                    os.fsync(self._fh.fileno())
                except OSError as exc:
                    logger.error("Failed to persist result for %s to JSONL: %s",
                                 result.target, exc)
                    logger.debug("JSONL write traceback:", exc_info=True)

    def close(self) -> None:
        with self._lock:
            if self._fh is not None:
                try:
                    self._fh.close()
                except OSError as exc:
                    logger.error("Error closing JSONL file: %s", exc)
                finally:
                    self._fh = None


def _serialize_target(result: TargetResult) -> dict[str, Any]:
    """Convert a TargetResult (with enums) to a JSON-safe dict."""
    data = asdict(result)
    data["phase"] = result.phase.value
    for idx, ir in enumerate(result.indices):
        data["indices"][idx]["status"] = ir.status.value
    return data


class CleanupLedger:
    """Thread-safe record of every mutating artifact created during the run."""

    def __init__(self, ledger_path: Path | None) -> None:
        self._lock = threading.Lock()
        self.entries: list[LedgerEntry] = []
        self._path = ledger_path

    def record(self, entry: LedgerEntry) -> None:
        with self._lock:
            self.entries.append(entry)
            self._flush_locked()

    def mark_cleaned(self, entry: LedgerEntry, ok: bool, error: str = "") -> None:
        with self._lock:
            entry.cleaned_ok = ok
            entry.error = error
            self._flush_locked()

    def _flush_locked(self) -> None:
        # TODO: This rewrites the entire file on every entry (O(n²) over the run).
        # At typical engagement scale this is fine; for runs producing hundreds of
        # artifacts, switching to append-only JSONL would be more efficient.
        if self._path is None:
            return
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with open(self._path, "w", encoding="utf-8") as fh:
                json.dump([asdict(e) for e in self.entries], fh, indent=2)
        except OSError as exc:
            logger.error("Failed to write cleanup ledger %s: %s", self._path, exc)
            logger.debug("Ledger write traceback:", exc_info=True)

    def uncleaned(self) -> list[LedgerEntry]:
        with self._lock:
            return [e for e in self.entries if e.created_ok and not e.cleaned_ok]


# ── HTTP client ───────────────────────────────────────────────────────────────


class EsClient:
    """Thin, resilient Elasticsearch HTTP client wrapping a requests.Session
    with retry/backoff. One instance per worker thread (sessions are not shared
    across threads). Always closed via close()/context manager."""

    def __init__(self, base_url: str, config: ScanConfig) -> None:
        self.base_url = base_url.rstrip("/")
        self.config = config
        self.session = self._build_session(config)

    @staticmethod
    def _build_session(config: ScanConfig) -> requests.Session:
        session = requests.Session()
        retry_kwargs: dict[str, Any] = dict(
            total=config.retries,
            backoff_factor=RETRY_BACKOFF,
            status_forcelist=RETRY_STATUS,
            raise_on_status=False,
        )
        try:
            retry_cfg = Retry(allowed_methods=["GET", "POST", "PUT", "DELETE", "HEAD"],
                              **retry_kwargs)
        except TypeError:  # urllib3 < 1.26 renamed the kwarg
            retry_cfg = Retry(method_whitelist=["GET", "POST", "PUT", "DELETE", "HEAD"],  # type: ignore[call-arg]
                              **retry_kwargs)
        adapter = HTTPAdapter(max_retries=retry_cfg)
        session.mount("https://", adapter)
        session.mount("http://", adapter)
        session.verify = config.verify_tls
        if config.auth:
            session.auth = config.auth
        session.headers.update({
            "User-Agent": DEFAULT_UA,
            "Content-Type": "application/json",
        })
        if not config.verify_tls:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        return session

    def _url(self, path: str) -> str:
        return f"{self.base_url}/{path.lstrip('/')}"

    def request(self, method: str, path: str, **kwargs: Any) -> requests.Response | None:
        """Perform a request. Returns Response, or None on transport failure
        (which is always logged). Applies optional inter-request rate limiting."""
        url = self._url(path)
        kwargs.setdefault("timeout", self.config.timeout)
        if self.config.rate_limit_delay > 0:
            time.sleep(self.config.rate_limit_delay)
        try:
            logger.debug("%s %s", method, url)
            return self.session.request(method, url, **kwargs)
        except requests.exceptions.RequestException as exc:
            logger.debug("%s %s failed: %s", method, url, exc)
            logger.debug("Request traceback:", exc_info=True)
            return None

    def get(self, path: str, **kwargs: Any) -> requests.Response | None:
        return self.request("GET", path, **kwargs)

    def put(self, path: str, **kwargs: Any) -> requests.Response | None:
        return self.request("PUT", path, **kwargs)

    def post(self, path: str, **kwargs: Any) -> requests.Response | None:
        return self.request("POST", path, **kwargs)

    def delete(self, path: str, **kwargs: Any) -> requests.Response | None:
        return self.request("DELETE", path, **kwargs)

    def close(self) -> None:
        try:
            self.session.close()
        except Exception as exc:  # noqa: BLE001 - defensive close, never fatal
            logger.debug("Session close error: %s", exc)

    def __enter__(self) -> "EsClient":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def _json_or_none(response: requests.Response | None) -> Any | None:
    """Safely parse a JSON body; returns None if absent or unparseable."""
    if response is None:
        return None
    try:
        return response.json()
    except (ValueError, json.JSONDecodeError):
        logger.debug("Non-JSON body from %s (HTTP %s)", response.url, response.status_code)
        return None


# ── Protocol detection ────────────────────────────────────────────────────────


def detect_base_url(raw_target: str, config: ScanConfig) -> str:
    """Resolve a bare host:port to a scheme-qualified URL by probing https then
    http and scoring Elasticsearch-ish responses. If a scheme is already given,
    it is returned unchanged."""
    if raw_target.startswith(("http://", "https://")):
        return raw_target.rstrip("/")

    best_url = f"http://{raw_target}"
    best_score = -1
    for scheme in ("https", "http"):
        candidate = f"{scheme}://{raw_target}"
        score = _score_candidate(candidate, config)
        logger.debug("Protocol probe %s scored %d", candidate, score)
        if score > best_score:
            best_score = score
            best_url = candidate
    return best_url.rstrip("/")


def _score_candidate(candidate: str, config: ScanConfig) -> int:
    """Score a candidate base URL for 'looks like Elasticsearch'."""
    score = 0
    with EsClient(candidate, config) as client:
        root = client.get("/", timeout=min(config.timeout, 5))
        if root is None:
            return 0
        if root.status_code == 200:
            score += 10
            data = _json_or_none(root)
            if isinstance(data, dict):
                version = data.get("version", {})
                if isinstance(version, dict) and version.get("number"):
                    score += 20
                if data.get("cluster_name"):
                    score += 15
                if str(data.get("tagline", "")).lower().find("you know, for search") >= 0:
                    score += 10
        elif root.status_code in (401, 403):
            score += 8
        elif root.status_code in (404, 405):
            score += 5

        health = client.get("/_cluster/health", timeout=min(config.timeout, 5))
        if health is not None and health.status_code in (200, 401, 403):
            score += 25
    return score


def detect_targets(raw_targets: list[str], config: ScanConfig) -> list[str]:
    """Resolve all raw targets to base URLs concurrently."""
    logger.info("Resolving protocols for %d target(s)...", len(raw_targets))
    resolved: list[str] = [""] * len(raw_targets)
    workers = min(config.threads, max(1, len(raw_targets)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        future_to_idx = {
            pool.submit(detect_base_url, raw, config): i
            for i, raw in enumerate(raw_targets)
        }
        for future in as_completed(future_to_idx):
            idx = future_to_idx[future]
            try:
                resolved[idx] = future.result()
            except Exception as exc:  # noqa: BLE001 - isolate one bad target
                logger.warning("Protocol detection failed for %s: %s",
                               raw_targets[idx], exc)
                resolved[idx] = f"http://{raw_targets[idx]}"
    return resolved


# ── Phase: fingerprint ────────────────────────────────────────────────────────


def phase_fingerprint(client: EsClient, ctx: TargetResult, config: ScanConfig) -> None:
    """Populate version, distribution, cluster name, security state, CVE notes,
    current user, and snapshot repositories. Purely read-only."""
    ctx.phase = Phase.FINGERPRINT
    root = client.get("/")
    if root is None:
        ctx.error = "unreachable"
        return
    ctx.reachable = True
    data = _json_or_none(root)
    if isinstance(data, dict):
        version = data.get("version", {})
        if isinstance(version, dict):
            ctx.es_version = str(version.get("number", ""))
            ctx.distribution = str(version.get("distribution", "elasticsearch"))
        ctx.cluster_name = str(data.get("cluster_name", ""))
        if ctx.es_version:
            major = ctx.es_version.split(".", 1)[0]
            ctx.cve_notes = KNOWN_CVES.get(major, "")

    # security enablement / current identity (real endpoint)
    auth_resp = client.get("/_security/_authenticate")
    if auth_resp is not None:
        if auth_resp.status_code == 200:
            ctx.security_enabled = True
            who = _json_or_none(auth_resp)
            if isinstance(who, dict):
                ctx.authenticated_user = str(who.get("username", ""))
        elif auth_resp.status_code in (401, 403):
            ctx.security_enabled = True
        elif auth_resp.status_code in (400, 404):
            # security feature not available/installed
            ctx.security_enabled = False

    # snapshot repositories (recon for exfil surface) - read-only
    repos = _json_or_none(client.get("/_snapshot"))
    if isinstance(repos, dict):
        ctx.snapshot_repos = sorted(repos.keys())

    logger.info("%s: %s %s cluster=%s security=%s user=%s",
                client.base_url, ctx.distribution or "es", ctx.es_version or "?",
                ctx.cluster_name or "?", ctx.security_enabled, ctx.authenticated_user or "-")


# ── Phase: enumerate ──────────────────────────────────────────────────────────


@dataclass
class EnumeratedIndex:
    name: str
    doc_count: int | None = None
    is_data_stream: bool = False


def _fnmatch_glob(name: str, glob: str) -> bool:
    import fnmatch
    return fnmatch.fnmatch(name, glob)


def phase_enumerate(client: EsClient, ctx: TargetResult, config: ScanConfig) -> list[EnumeratedIndex]:
    """List concrete indices (with doc counts) and data streams. Applies system
    filtering, glob filtering, and the max-indices limit.

    Note: _cat/indices has NO 'size' parameter (v1 sent one; ES ignores it).
    Limiting is done client-side after optional sorting.
    """
    ctx.phase = Phase.ENUMERATE
    found: list[EnumeratedIndex] = []

    # data streams first (7.9+). Backing indices should be written via the stream.
    stream_names: set[str] = set()
    ds = _json_or_none(client.get("/_data_stream"))
    if isinstance(ds, dict):
        for entry in ds.get("data_streams", []):
            if isinstance(entry, dict) and entry.get("name"):
                name = str(entry["name"])
                stream_names.add(name)
                found.append(EnumeratedIndex(name=name, is_data_stream=True))

    # concrete indices with doc counts
    cat = client.get("/_cat/indices?format=json&h=index,docs.count,status&s=index")
    rows = _json_or_none(cat)
    if isinstance(rows, list):
        for row in rows:
            if not isinstance(row, dict):
                continue
            name = str(row.get("index", row.get("i", ""))).strip()
            if not name or name in stream_names:
                continue
            doc_count = _safe_int(row.get("docs.count"))
            found.append(EnumeratedIndex(name=name, doc_count=doc_count))
    elif cat is not None:
        logger.warning("%s: could not list indices (HTTP %s)", client.base_url, cat.status_code)

    selected = _select_indices(found, config)
    logger.info("%s: %d index/stream target(s) after filtering (of %d discovered)",
                client.base_url, len(selected), len(found))
    return selected


def _select_indices(found: list[EnumeratedIndex], config: ScanConfig) -> list[EnumeratedIndex]:
    result: list[EnumeratedIndex] = []
    for item in found:
        if not config.include_system and item.name.startswith("."):
            continue
        if config.index_glob and not _fnmatch_glob(item.name, config.index_glob):
            continue
        result.append(item)
    limit = config.effective_max_indices()
    if limit is not None and len(result) > limit:
        logger.debug("Applying max-indices limit: %d -> %d", len(result), limit)
        result = result[:limit]
    return result


def _safe_int(value: Any) -> int | None:
    try:
        if value is None or value == "":
            return None
        return int(value)
    except (ValueError, TypeError):
        return None


# ── Phase: classify (non-destructive by default) ──────────────────────────────

CLUSTER_PRIVS = [
    "manage", "monitor", "manage_security",
    "create_snapshot", "manage_index_templates", "manage_pipeline",
]
INDEX_PRIVS = ["read", "write", "create_index", "delete", "manage"]


def phase_classify(client: EsClient, ctx: TargetResult, indices: list[EnumeratedIndex],
                   config: ScanConfig, marker: EngagementMarker,
                   ledger: CleanupLedger) -> None:
    """Classify write access using the real has_privileges API in a single bulk
    call. Falls back to an opt-in write-probe only when --allow-write-probe is set
    and the API is unavailable.

    CORRECT endpoint/body (v1 used the wrong path and a wrong body shape):
        POST /_security/user/_has_privileges
        {"cluster":[...],"index":[{"names":[...],"privileges":[...]}]}
    """
    ctx.phase = Phase.CLASSIFY
    if not indices:
        return

    name_to_stream = {i.name: i for i in indices}
    body = {
        "cluster": CLUSTER_PRIVS,
        "index": [{"names": [i.name for i in indices], "privileges": INDEX_PRIVS}],
    }
    resp = client.post("/_security/user/_has_privileges", json=body)

    if resp is not None and resp.status_code == 200:
        data = _json_or_none(resp) or {}
        _record_cluster_caps(ctx, data.get("cluster", {}))
        index_map = data.get("index", {}) if isinstance(data.get("index"), dict) else {}
        for item in indices:
            perms = index_map.get(item.name, {})
            ctx.indices.append(_classify_from_perms(client.base_url, item, perms))
        logger.info("%s: classified %d indices via has_privileges API",
                    client.base_url, len(indices))
        return

    # API unavailable (older ES, no security, or non-200). Decide fallback.
    code = resp.status_code if resp is not None else "n/a"
    logger.info("%s: has_privileges API unavailable (HTTP %s)", client.base_url, code)
    for item in indices:
        ctx.indices.append(
            _classify_fallback(client, item, config, marker, ledger)
        )


def _record_cluster_caps(ctx: TargetResult, cluster_map: Any) -> None:
    if not isinstance(cluster_map, dict):
        return
    for priv, granted in cluster_map.items():
        ctx.capability_flags[f"cluster:{priv}"] = bool(granted)
    # Highlight exfil-relevant capabilities (DETECTION ONLY - not executed).
    if ctx.capability_flags.get("cluster:create_snapshot") or ctx.capability_flags.get("cluster:manage"):
        logger.warning("%s: snapshot/reindex exfil capability present "
                       "(create_snapshot/manage) - detection only, not executed",
                       ctx.target)


def _classify_from_perms(target: str, item: EnumeratedIndex, perms: Any) -> IndexResult:
    """Map has_privileges booleans to a Status."""
    if not isinstance(perms, dict):
        perms = {}
    can_write = bool(perms.get("write") or perms.get("create_index"))
    can_read = bool(perms.get("read"))
    if can_write:
        status = Status.WRITABLE
    elif can_read:
        status = Status.READ_ONLY
    else:
        status = Status.NO_ACCESS
    detail_bits = [p for p in INDEX_PRIVS if perms.get(p)]
    return IndexResult(
        target=target,
        index=item.name,
        status=status,
        method="has_privileges_api",
        is_data_stream=item.is_data_stream,
        doc_count=item.doc_count,
        detail="granted: " + ",".join(detail_bits) if detail_bits else "no privileges",
    )


def _classify_fallback(client: EsClient, item: EnumeratedIndex, config: ScanConfig,
                       marker: EngagementMarker, ledger: CleanupLedger) -> IndexResult:
    """Fallback classification when has_privileges is unavailable.

    Without --allow-write-probe this is a read-only best effort (confirms
    readability via _count only). With --allow-write-probe it performs a
    marker-doc write test (tracked in the ledger, cleaned immediately).
    """
    base = IndexResult(
        target=client.base_url, index=item.name, status=Status.ACCESSIBLE,
        method="enumeration", is_data_stream=item.is_data_stream, doc_count=item.doc_count,
    )
    # confirm read
    count = client.get(f"/{item.name}/_count")
    if count is not None and count.status_code == 200:
        base.status = Status.READ_ONLY
        base.detail = "readable; write undetermined"
    elif count is not None and count.status_code in (401, 403):
        base.status = Status.NO_ACCESS
        base.detail = f"read denied (HTTP {count.status_code})"

    if not config.allow_write_probe:
        return base

    # opt-in destructive write probe with marker doc
    probe = _write_probe(client, item.name, config, marker, ledger)
    if probe is not None:
        return probe
    return base


def _write_probe(client: EsClient, index: str, config: ScanConfig,
                 marker: EngagementMarker, ledger: CleanupLedger) -> IndexResult | None:
    """Create a marker doc to prove write access, then delete it. Returns an
    IndexResult, or None if the probe could not run."""
    doc_id = marker.new_doc_id()
    path = f"/{index}/_doc/{doc_id}"
    payload = {**marker.stamp(), "probe": "write-access-check"}

    if config.dry_run:
        logger.info("[dry-run] would PUT marker doc %s to %s", doc_id, index)
        return IndexResult(target=client.base_url, index=index, status=Status.ACCESSIBLE,
                           method="write_probe(dry-run)", detail="not executed (dry-run)")

    resp = client.put(path, json=payload)
    if resp is None:
        return None
    if resp.status_code in (200, 201):
        entry = LedgerEntry(kind="doc", target=client.base_url, index=index, doc_id=doc_id)
        ledger.record(entry)
        _cleanup_doc(client, entry, ledger)
        return IndexResult(target=client.base_url, index=index, status=Status.WRITABLE,
                           method="write_probe", detail="marker doc created and removed")
    if resp.status_code == 403:
        detail = "write denied (403) - RBAC or index/cluster write-block"
        status = Status.WRITE_BLOCKED
        return IndexResult(target=client.base_url, index=index, status=status,
                           method="write_probe", detail=detail)
    return IndexResult(target=client.base_url, index=index, status=Status.READ_ONLY,
                       method="write_probe", detail=f"HTTP {resp.status_code}")


# ── Cleanup helpers ───────────────────────────────────────────────────────────


def _cleanup_doc(client: EsClient, entry: LedgerEntry, ledger: CleanupLedger) -> None:
    """Delete a tracked marker document and record the outcome."""
    resp = client.delete(f"/{entry.index}/_doc/{entry.doc_id}")
    if resp is not None and resp.status_code in (200, 404):
        ledger.mark_cleaned(entry, True)
    else:
        code = resp.status_code if resp is not None else "n/a"
        ledger.mark_cleaned(entry, False, f"HTTP {code}")
        logger.warning("Failed to clean marker doc %s in %s (HTTP %s)",
                       entry.doc_id, entry.index, code)


def _cleanup_index(client: EsClient, entry: LedgerEntry, ledger: CleanupLedger) -> None:
    """Delete a tracked created index and record the outcome."""
    resp = client.delete(f"/{entry.index}")
    if resp is not None and resp.status_code in (200, 404):
        ledger.mark_cleaned(entry, True)
    else:
        code = resp.status_code if resp is not None else "n/a"
        ledger.mark_cleaned(entry, False, f"HTTP {code}")
        logger.warning("Failed to clean created index %s (HTTP %s)", entry.index, code)


# ── curl reproduction (credential-safe) ──────────────────────────────────────


def build_curl(method: str, url: str, config: ScanConfig,
               payload: Any | None = None, content_type: str = "application/json") -> str:
    """Generate a reproduction curl. Credentials are NEVER embedded; -k is added
    because the tool itself skips TLS verification."""
    parts = [f"curl -sk -X {method} '{url}'"]
    if config.auth:
        parts.append("-u \"$ES_USER:$ES_PASS\"")  # operator supplies via env
    parts.append(f"-H 'Content-Type: {content_type}'")
    if payload is not None:
        body = payload if isinstance(payload, str) else json.dumps(payload)
        parts.append(f"-d '{body}'")
    return " ".join(parts)


# ── Phase: recon read evidence ────────────────────────────────────────────────


_SENSITIVE_HINTS = ("pass", "secret", "token", "key", "ssn", "card", "cvv", "auth")


def phase_recon_read(client: EsClient, ctx: TargetResult, config: ScanConfig) -> None:
    """For readable indices, collect a doc count and (optionally) a masked sample
    to substantiate finding severity. Masking is on unless --show-sample-data."""
    if not config.read_sample:
        return
    ctx.phase = Phase.RECON_READ
    for ir in ctx.indices:
        if ir.status not in (Status.READ_ONLY, Status.WRITABLE, Status.ACCESSIBLE):
            continue
        if ir.doc_count is None:
            cnt = _json_or_none(client.get(f"/{ir.index}/_count"))
            if isinstance(cnt, dict):
                ir.doc_count = _safe_int(cnt.get("count"))
        sample = _json_or_none(
            client.get(f"/{ir.index}/_search?size={max(1, config.sample_size)}")
        )
        if isinstance(sample, dict):
            hits = sample.get("hits", {}).get("hits", [])
            if hits:
                ir.sample_evidence = _summarize_hits(hits, config.show_sample_data)


def _summarize_hits(hits: list[Any], show_values: bool) -> dict[str, Any]:
    """Summarize sample docs into field names + masked previews."""
    fields: dict[str, str] = {}
    for hit in hits:
        if not isinstance(hit, dict):
            continue
        source = hit.get("_source", {})
        if not isinstance(source, dict):
            continue
        for key, value in source.items():
            fields[key] = _mask_value(key, value, show_values)
    return {"sampled_docs": len(hits), "fields": fields}


def _mask_value(key: str, value: Any, show_values: bool) -> str:
    lowered = key.lower()
    is_sensitive = any(hint in lowered for hint in _SENSITIVE_HINTS)
    if show_values and not is_sensitive:
        preview = str(value)
        return preview[:60] + ("..." if len(preview) > 60 else "")
    return f"<{type(value).__name__}:masked>"

# ── Phase: exploit (active - gated) ───────────────────────────────────────────

EXPLOIT_TYPES = ("injection", "modification", "deletion", "bulk", "index_creation")


def _build_exploit_payload(marker: EngagementMarker, config: ScanConfig) -> dict[str, Any]:
    """Build the document body used for exploit confirmation. MARKER (default)
    is fully inert. LOG_SPOOF and HOSTILE are gated and clearly self-labeled so
    they can never be mistaken for a real incident or planted as a live vuln."""
    payload: dict[str, Any] = {**marker.stamp(), "probe": "exploit-confirm"}
    if config.payload_class is PayloadClass.LOG_SPOOF:
        payload["alert"] = ("SHARDJACKER SYNTHETIC TEST ALERT - authorized security "
                            "assessment - NOT a real incident - safe to delete")
    elif config.payload_class is PayloadClass.HOSTILE:
        # Inert, clearly-labeled canary. NOT an active <script> - it proves the
        # cluster stores attacker-controlled markup WITHOUT planting a live XSS.
        payload["xss_canary"] = ("SHARDJACKER-CANARY-[inert]authorized-test[/inert]-"
                                 "do-not-render")
    return payload


def _exploit_injection(client: EsClient, ir: IndexResult, config: ScanConfig,
                       marker: EngagementMarker, ledger: CleanupLedger) -> tuple[bool, str, str]:
    doc_id = marker.new_doc_id()
    path = f"/{ir.index}/_doc/{doc_id}"
    payload = _build_exploit_payload(marker, config)
    curl = build_curl("PUT", client._url(path), config, payload)
    if config.dry_run:
        logger.info("[dry-run] would inject marker doc %s into %s", doc_id, ir.index)
        return (False, "injection(dry-run)", curl)
    resp = client.put(path, json=payload)
    if resp is not None and resp.status_code in (200, 201):
        entry = LedgerEntry(kind="doc", target=client.base_url, index=ir.index, doc_id=doc_id)
        ledger.record(entry)
        _cleanup_doc(client, entry, ledger)
        return (True, "injection", curl)
    return (False, "injection", curl)


def _exploit_modification(client: EsClient, ir: IndexResult, config: ScanConfig,
                          marker: EngagementMarker, ledger: CleanupLedger) -> tuple[bool, str, str]:
    doc_id = marker.new_doc_id()
    base_path = f"/{ir.index}/_doc/{doc_id}"
    upd_path = f"/{ir.index}/_update/{doc_id}"
    curl = build_curl("POST", client._url(upd_path), config, {"doc": {"sj_modified": True}})
    if config.dry_run:
        return (False, "modification(dry-run)", curl)
    create = client.put(base_path, json=_build_exploit_payload(marker, config))
    if create is None or create.status_code not in (200, 201):
        return (False, "modification", curl)
    entry = LedgerEntry(kind="doc", target=client.base_url, index=ir.index, doc_id=doc_id)
    ledger.record(entry)
    upd = client.post(upd_path, json={"doc": {"sj_modified": True}})
    ok = upd is not None and upd.status_code in (200, 201)
    _cleanup_doc(client, entry, ledger)
    return (ok, "modification", curl)


def _exploit_deletion(client: EsClient, ir: IndexResult, config: ScanConfig,
                      marker: EngagementMarker, ledger: CleanupLedger) -> tuple[bool, str, str]:
    doc_id = marker.new_doc_id()
    path = f"/{ir.index}/_doc/{doc_id}"
    curl = build_curl("DELETE", client._url(path), config)
    if config.dry_run:
        return (False, "deletion(dry-run)", curl)
    create = client.put(path, json=_build_exploit_payload(marker, config))
    if create is None or create.status_code not in (200, 201):
        return (False, "deletion", curl)
    entry = LedgerEntry(kind="doc", target=client.base_url, index=ir.index, doc_id=doc_id)
    ledger.record(entry)
    dele = client.delete(path)
    ok = dele is not None and dele.status_code in (200, 404)
    ledger.mark_cleaned(entry, ok, "" if ok else "delete-by-exploit failed")
    return (ok, "deletion", curl)


def _exploit_bulk(client: EsClient, ir: IndexResult, config: ScanConfig,
                  marker: EngagementMarker, ledger: CleanupLedger) -> tuple[bool, str, str]:
    doc_id = marker.new_doc_id()
    payload = _build_exploit_payload(marker, config)
    ndjson = (json.dumps({"index": {"_index": ir.index, "_id": doc_id}}) + "\n"
              + json.dumps(payload) + "\n")
    curl = build_curl("POST", client._url("/_bulk"), config, ndjson,
                      content_type="application/x-ndjson")
    if config.dry_run:
        return (False, "bulk(dry-run)", curl)
    resp = client.post("/_bulk", data=ndjson,
                       headers={"Content-Type": "application/x-ndjson"})
    if resp is not None and resp.status_code in (200, 201):
        body = _json_or_none(resp) or {}
        errored = bool(body.get("errors")) if isinstance(body, dict) else True
        entry = LedgerEntry(kind="doc", target=client.base_url, index=ir.index, doc_id=doc_id)
        ledger.record(entry)
        _cleanup_doc(client, entry, ledger)
        return (not errored, "bulk", curl)
    return (False, "bulk", curl)


def _exploit_index_creation(client: EsClient, ir: IndexResult, config: ScanConfig,
                            marker: EngagementMarker, ledger: CleanupLedger) -> tuple[bool, str, str]:
    if not config.allow_index_create:
        return (False, "index_creation(skipped:not-allowed)", "")
    new_index = f"{marker.index_prefix}{uuid.uuid4().hex[:8]}"
    path = f"/{new_index}"
    curl = build_curl("PUT", client._url(path), config,
                      {"settings": {"number_of_shards": 1, "number_of_replicas": 0}})
    if config.dry_run:
        return (False, "index_creation(dry-run)", curl)
    resp = client.put(path, json={"settings": {"number_of_shards": 1, "number_of_replicas": 0}})
    if resp is not None and resp.status_code in (200, 201):
        entry = LedgerEntry(kind="index", target=client.base_url, index=new_index)
        ledger.record(entry)
        _cleanup_index(client, entry, ledger)
        return (True, "index_creation", curl)
    return (False, "index_creation", curl)


def phase_exploit(client: EsClient, ctx: TargetResult, config: ScanConfig,
                  marker: EngagementMarker, ledger: CleanupLedger) -> None:
    """Confirm write capability on WRITABLE indices with tracked, cleaned marker
    artifacts. Only runs the exploit types the operator explicitly selected."""
    ctx.phase = Phase.EXPLOIT
    dispatch = {
        "injection": _exploit_injection,
        "modification": _exploit_modification,
        "deletion": _exploit_deletion,
        "bulk": _exploit_bulk,
        "index_creation": _exploit_index_creation,
    }
    types = config.exploit_types or ("injection",)
    if config.payload_class is not PayloadClass.MARKER:
        logger.warning("%s: payload class '%s' is GATED - it may trigger the client's "
                       "SIEM or affect downstream consumers. Proceeding as explicitly requested.",
                       ctx.target, config.payload_class.value)
    for ir in ctx.indices:
        if ir.status not in (Status.WRITABLE, Status.EXPLOIT_CONFIRMED):
            continue
        confirmed: list[str] = []
        for etype in types:
            handler = dispatch.get(etype)
            if handler is None:
                logger.warning("Unknown exploit type '%s' - skipping", etype)
                continue
            ok, label, curl = handler(client, ir, config, marker, ledger)
            if curl:
                ir.curl_repro.append(curl)
            if ok:
                confirmed.append(label)
                logger.info("%s: exploit confirmed (%s) on %s", ctx.target, label, ir.index)
        if confirmed:
            ir.exploit_methods.extend(confirmed)
            ir.status = Status.EXPLOIT_CONFIRMED
            ir.detail = "confirmed: " + ",".join(confirmed)


# ── Phase: sweep (cleanup of leftover engagement artifacts) ───────────────────


def phase_sweep(client: EsClient, ctx: TargetResult, config: ScanConfig,
                marker: EngagementMarker, ledger: CleanupLedger) -> None:
    """Find and remove every artifact bearing this engagement's marker: indices
    matching the index prefix, and documents carrying the marker field. Used
    when inline cleanup failed or a previous run was interrupted."""
    ctx.phase = Phase.CLEANUP

    # 1) engagement-created indices (by name prefix)
    cat = _json_or_none(
        client.get(f"/_cat/indices/{marker.index_prefix}*?format=json&h=index")
    )
    if isinstance(cat, list):
        for row in cat:
            name = str(row.get("index", "")).strip() if isinstance(row, dict) else ""
            if not name:
                continue
            entry = LedgerEntry(kind="index", target=client.base_url, index=name)
            ledger.record(entry)
            if config.dry_run:
                logger.info("[dry-run] would delete engagement index %s", name)
                ledger.mark_cleaned(entry, False, "dry-run")
                continue
            _cleanup_index(client, entry, ledger)

    # 2) marker documents across all indices (match keyword or text mapping)
    field = marker.field_name
    query = {
        "query": {
            "bool": {
                "should": [
                    {"term": {f"{field}.engagement.keyword": marker.engagement_id}},
                    {"match": {f"{field}.engagement": marker.engagement_id}},
                ],
                "minimum_should_match": 1,
            }
        }
    }
    if config.dry_run:
        cnt = _json_or_none(client.post("/_all/_count", json=query))
        matched = cnt.get("count") if isinstance(cnt, dict) else "?"
        logger.info("[dry-run] %s: %s marker doc(s) match engagement %s",
                    client.base_url, matched, marker.engagement_id)
        ctx.indices.append(IndexResult(target=client.base_url, index="(sweep)",
                                        status=Status.ACCESSIBLE, method="sweep(dry-run)",
                                        detail=f"would_delete_docs={matched}"))
        return

    resp = client.post("/_all/_delete_by_query?conflicts=proceed&refresh=true", json=query)
    body = _json_or_none(resp) or {}
    deleted = body.get("deleted") if isinstance(body, dict) else None
    logger.info("%s: sweep deleted %s marker doc(s) for engagement %s",
                client.base_url, deleted, marker.engagement_id)
    ctx.indices.append(IndexResult(target=client.base_url, index="(sweep)",
                                    status=Status.ACCESSIBLE, method="sweep",
                                    detail=f"deleted_docs={deleted}"))


def report_cleanup(ledger: CleanupLedger) -> int:
    """Log a post-run cleanup summary. Returns the count of artifacts that could
    not be cleaned (0 = all good)."""
    uncleaned = ledger.uncleaned()
    total = len(ledger.entries)
    if not uncleaned:
        if total:
            logger.info("Cleanup: all %d tracked artifact(s) removed successfully.", total)
        return 0
    logger.warning("Cleanup: %d of %d artifact(s) FAILED to remove - MANUAL removal required:",
                   len(uncleaned), total)
    for entry in uncleaned:
        ref = f"{entry.index}/_doc/{entry.doc_id}" if entry.kind == "doc" else entry.index
        logger.warning("  [%s] %s on %s (%s)", entry.kind, ref, entry.target,
                       entry.error or "unknown error")
    if ledger._path is not None:
        logger.warning("  Re-run with --mode sweep --engagement-id <id> to retry cleanup.")
    return len(uncleaned)


# ── Output writers ────────────────────────────────────────────────────────────


def save_to_json(path: Path, results: list[TargetResult], config: ScanConfig,
                 marker: EngagementMarker, ledger: CleanupLedger,
                 started_utc: str, finished_utc: str) -> None:
    """Write the full structured summary (metadata + all targets + cleanup)."""
    payload = {
        "tool": f"{TOOL_NAME} {TOOL_VERSION}",
        "engagement_id": marker.engagement_id,
        "mode": config.mode.value,
        "started_utc": started_utc,
        "finished_utc": finished_utc,
        "target_count": len(results),
        "targets": [_serialize_target(r) for r in results],
        "cleanup": {
            "tracked_artifacts": len(ledger.entries),
            "uncleaned": [asdict(e) for e in ledger.uncleaned()],
        },
    }
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        logger.info("Wrote JSON summary: %s", path)
    except OSError as exc:
        logger.error("Failed to write JSON summary %s: %s", path, exc)
        logger.debug("JSON summary traceback:", exc_info=True)


def save_to_csv(prefix: Path, results: list[TargetResult]) -> None:
    """Write a flat per-index CSV using the fixed CSV_FIELDS schema. Uses
    extrasaction='ignore' so heterogeneous rows can never crash the writer
    (this was a crash-and-lose-everything bug in v1)."""
    rows: list[dict[str, Any]] = []
    for target in results:
        for ir in target.indices:
            rows.append(ir.to_row())
    if not rows:
        logger.info("No index rows to write to CSV.")
        return
    out_path = prefix.with_name(prefix.name + "_indices.csv")
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(rows)
        logger.info("Wrote CSV: %s (%d rows)", out_path, len(rows))
    except OSError as exc:
        logger.error("Failed to write CSV %s: %s", out_path, exc)
        logger.debug("CSV traceback:", exc_info=True)


def print_summary(results: list[TargetResult], config: ScanConfig) -> None:
    """Log a human-readable end-of-run summary."""
    totals: dict[str, int] = {}
    reachable = 0
    for target in results:
        if target.reachable:
            reachable += 1
        for status, count in target.summary_counts().items():
            totals[status] = totals.get(status, 0) + count
    logger.info("=" * 60)
    logger.info("SUMMARY (%s mode): %d/%d targets reachable",
                config.mode.value, reachable, len(results))
    for status in sorted(totals):
        logger.info("  %-18s %d", status, totals[status])
    logger.info("=" * 60)


# ── Per-target pipeline orchestration ─────────────────────────────────────────


def process_target(base_url: str, config: ScanConfig, marker: EngagementMarker,
                   sink: ResultSink, ledger: CleanupLedger) -> TargetResult:
    """Run the scan/classify/exploit pipeline for one target. Every terminal
    state is persisted via the sink in the finally block (status guarantee)."""
    ctx = TargetResult(target=base_url)
    try:
        with EsClient(base_url, config) as client:
            phase_fingerprint(client, ctx, config)
            if not ctx.reachable:
                ctx.phase = Phase.ERROR
                logger.warning("%s: unreachable or not Elasticsearch - skipping", base_url)
                return ctx
            if config.mode is Mode.RECON:
                indices = phase_enumerate(client, ctx, config)
                for item in indices:
                    ctx.indices.append(IndexResult(
                        target=base_url, index=item.name, status=Status.ACCESSIBLE,
                        method="enumeration", is_data_stream=item.is_data_stream,
                        doc_count=item.doc_count, detail="enumerated (passive)"))
                phase_recon_read(client, ctx, config)
            else:
                indices = phase_enumerate(client, ctx, config)
                phase_classify(client, ctx, indices, config, marker, ledger)
                if config.read_sample:
                    phase_recon_read(client, ctx, config)
                if config.mode is Mode.EXPLOIT:
                    phase_exploit(client, ctx, config, marker, ledger)
            ctx.phase = Phase.DONE
    except KeyboardInterrupt:
        raise
    except Exception as exc:  # noqa: BLE001 - isolate one bad target, never abort run
        ctx.error = str(exc)
        ctx.phase = Phase.ERROR
        logger.error("Unhandled error processing %s: %s", base_url, exc)
        logger.debug("Target traceback:", exc_info=True)
    finally:
        sink.add(ctx)
    return ctx


def process_sweep_target(base_url: str, config: ScanConfig, marker: EngagementMarker,
                         sink: ResultSink, ledger: CleanupLedger) -> TargetResult:
    """Sweep pipeline for one target (fingerprint then remove marker artifacts)."""
    ctx = TargetResult(target=base_url)
    try:
        with EsClient(base_url, config) as client:
            phase_fingerprint(client, ctx, config)
            if not ctx.reachable:
                ctx.phase = Phase.ERROR
                logger.warning("%s: unreachable - cannot sweep", base_url)
                return ctx
            phase_sweep(client, ctx, config, marker, ledger)
            ctx.phase = Phase.DONE
    except KeyboardInterrupt:
        raise
    except Exception as exc:  # noqa: BLE001
        ctx.error = str(exc)
        ctx.phase = Phase.ERROR
        logger.error("Unhandled error sweeping %s: %s", base_url, exc)
        logger.debug("Sweep traceback:", exc_info=True)
    finally:
        sink.add(ctx)
    return ctx


def run(config: ScanConfig, raw_targets: list[str],
        marker: EngagementMarker) -> tuple[list[TargetResult], CleanupLedger]:
    """Resolve protocols and process all targets concurrently."""
    sink = ResultSink(config.jsonl_path)
    ledger = CleanupLedger(config.ledger_path)
    worker = process_sweep_target if config.mode is Mode.SWEEP else process_target
    try:
        base_urls = detect_targets(raw_targets, config)
        total = len(base_urls)
        completed = 0
        with ThreadPoolExecutor(max_workers=max(1, config.threads)) as pool:
            futures = {
                pool.submit(worker, url, config, marker, sink, ledger): url
                for url in base_urls
            }
            for future in as_completed(futures):
                url = futures[future]
                completed += 1
                try:
                    future.result()
                except Exception as exc:  # noqa: BLE001
                    logger.error("Worker failed for %s: %s", url, exc)
                    logger.debug("Worker traceback:", exc_info=True)
                logger.info("Progress: %d/%d targets complete", completed, total)
    finally:
        sink.close()
    return sink.results, ledger


# ── Logging & credentials ─────────────────────────────────────────────────────


def setup_logging(verbose: bool, log_file: Path | None, silent: bool) -> None:
    """Configure timestamped logging to console and optional file."""
    level = logging.DEBUG if verbose else (logging.WARNING if silent else logging.INFO)
    fmt = "%(asctime)s [%(levelname)-8s] %(name)s: %(message)s"
    datefmt = "%Y-%m-%d %H:%M:%S"
    handlers: list[logging.Handler] = [logging.StreamHandler()]
    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(log_file, encoding="utf-8"))
    logging.basicConfig(level=level, format=fmt, datefmt=datefmt, handlers=handlers)


def resolve_password(args: argparse.Namespace) -> str | None:
    """Resolve the password without exposing it on the command line. Priority:
    --password-file, then ES_PASSWORD env, then interactive getpass prompt."""
    if getattr(args, "password_file", None):
        try:
            pw = Path(args.password_file).read_text(encoding="utf-8").strip()
            if pw:
                return pw
            logger.warning("Password file %s is empty", args.password_file)
        except OSError as exc:
            logger.error("Cannot read password file %s: %s", args.password_file, exc)
            return None
    env_pw = os.environ.get("ES_PASSWORD")
    if env_pw:
        logger.debug("Using password from ES_PASSWORD environment variable")
        return env_pw
    if args.password:
        logger.warning("Password passed on the command line is visible in process "
                       "lists/shell history - prefer ES_PASSWORD or --password-file")
        return args.password
    if args.username and not args.no_password_prompt:
        try:
            return getpass.getpass("Elasticsearch password: ")
        except (EOFError, KeyboardInterrupt):
            logger.warning("Password prompt aborted")
            return None
    return None


def load_targets(args: argparse.Namespace) -> list[str]:
    """Collect targets from -t/--target flags and/or a -f/--target-file."""
    targets: list[str] = list(args.target or [])
    if args.target_file:
        try:
            for line in Path(args.target_file).read_text(encoding="utf-8").splitlines():
                stripped = line.strip()
                if stripped and not stripped.startswith("#"):
                    targets.append(stripped)
        except OSError as exc:
            logger.error("Cannot read target file %s: %s", args.target_file, exc)
    # de-duplicate, preserve order
    seen: set[str] = set()
    unique: list[str] = []
    for target in targets:
        if target not in seen:
            seen.add(target)
            unique.append(target)
    return unique


# ── CLI ───────────────────────────────────────────────────────────────────────


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ShardJacker_v2.py",
        description=(f"{TOOL_NAME} v{TOOL_VERSION} - Elasticsearch security "
                     "assessment framework (AUTHORIZED USE ONLY)."),
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        epilog="Example: ShardJacker_v2.py -t 10.0.0.5:9200 -u elastic --mode classify",
    )

    tgt = parser.add_argument_group("targets")
    tgt.add_argument("-t", "--target", action="append", metavar="HOST[:PORT]",
                     help="Target host (repeatable). Scheme optional (auto-detected).")
    tgt.add_argument("-f", "--target-file", metavar="FILE",
                     help="File with one target per line (# comments allowed).")

    mode = parser.add_argument_group("mode")
    mode.add_argument("--mode", choices=[m.value for m in Mode], default=Mode.CLASSIFY.value,
                      help="recon=passive, classify=non-destructive default, "
                           "exploit=active confirm, sweep=remove leftover artifacts.")

    auth = parser.add_argument_group("authentication")
    auth.add_argument("-u", "--username", help="Elasticsearch username.")
    auth.add_argument("-p", "--password", help="Password (INSECURE - prefer ES_PASSWORD).")
    auth.add_argument("--password-file", help="Read password from this file.")
    auth.add_argument("--no-password-prompt", action="store_true",
                      help="Do not prompt for a password if none supplied.")

    conn = parser.add_argument_group("connection")
    conn.add_argument("--timeout", type=float, default=15.0,
                      help="Per-request timeout in seconds (minimum 0.1).")
    conn.add_argument("--threads", type=int, default=5, help="Concurrent target workers.")
    conn.add_argument("--retries", type=int, default=2, help="Retry attempts per request.")
    conn.add_argument("--verify-tls", action="store_true", help="Verify TLS certificates.")
    conn.add_argument("--rate-limit-delay", type=float, default=0.0,
                      help="Delay (s) inserted before each request.")

    idx = parser.add_argument_group("index selection")
    idx.add_argument("--max-indices", type=int, default=50, help="Max indices per target.")
    idx.add_argument("--all-indices", action="store_true", help="Test every index (no limit).")
    idx.add_argument("--index-glob", metavar="PATTERN", help="Only indices matching this glob.")
    idx.add_argument("--include-system", action="store_true",
                     help="Include dot-prefixed system indices.")

    clf = parser.add_argument_group("classify")
    clf.add_argument("--allow-write-probe", action="store_true",
                     help="If has_privileges API is unavailable, fall back to a real "
                          "(marker-doc) write test. Off by default.")

    exp = parser.add_argument_group("exploit (active)")
    exp.add_argument("--exploit-type", action="append", choices=list(EXPLOIT_TYPES),
                     metavar="TYPE", help="Exploit confirmation type (repeatable).")
    exp.add_argument("--payload-class", choices=[p.value for p in PayloadClass],
                     default=PayloadClass.MARKER.value,
                     help="marker=inert (default); log_spoof/hostile are GATED.")
    exp.add_argument("--allow-index-create", action="store_true",
                     help="Permit the index_creation exploit type.")

    rec = parser.add_argument_group("recon evidence")
    rec.add_argument("--read-sample", action="store_true",
                     help="Collect doc counts and a masked field sample.")
    rec.add_argument("--sample-size", type=int, default=1, help="Docs to sample per index.")
    rec.add_argument("--show-sample-data", action="store_true",
                     help="Show unmasked sample values (SENSITIVE - non-sensitive fields only).")

    safe = parser.add_argument_group("safety")
    safe.add_argument("--dry-run", action="store_true",
                      help="Log mutating actions without performing them.")
    safe.add_argument("--engagement-id", metavar="ID",
                      help="Reuse a specific engagement id (REQUIRED for --mode sweep).")

    out = parser.add_argument_group("output")
    out.add_argument("--output-dir", default=".", help="Base directory for output files.")
    out.add_argument("--json", dest="json_summary", metavar="FILE",
                     help="JSON summary path (default: <output-dir>/shardjacker_<id>.json).")
    out.add_argument("--csv-prefix", metavar="PREFIX",
                     help="CSV output prefix (default: <output-dir>/shardjacker_<id>).")
    out.add_argument("--jsonl", dest="jsonl_path", metavar="FILE",
                     help="Incremental JSONL path (default: <output-dir>/shardjacker_<id>.jsonl).")
    out.add_argument("--no-output", action="store_true", help="Disable all file output.")

    disp = parser.add_argument_group("display")
    disp.add_argument("-v", "--verbose", action="store_true", help="Debug logging.")
    disp.add_argument("--silent", action="store_true", help="Warnings and errors only.")
    disp.add_argument("--log-file", metavar="FILE", help="Also write logs to this file.")
    return parser


def build_config(args: argparse.Namespace, marker: EngagementMarker) -> ScanConfig:
    """Translate parsed args into a ScanConfig, wiring default output paths."""
    output_dir = Path(args.output_dir)
    stem = f"shardjacker_{marker.engagement_id}"
    if args.no_output:
        json_summary = csv_prefix = jsonl_path = ledger_path = None
    else:
        json_summary = Path(args.json_summary) if args.json_summary else output_dir / f"{stem}.json"
        csv_prefix = Path(args.csv_prefix) if args.csv_prefix else output_dir / stem
        jsonl_path = Path(args.jsonl_path) if args.jsonl_path else output_dir / f"{stem}.jsonl"
        ledger_path = output_dir / f"{stem}_ledger.json"

    return ScanConfig(
        mode=Mode(args.mode),
        username=args.username,
        password=resolve_password(args),
        timeout=args.timeout,
        threads=args.threads,
        retries=args.retries,
        verify_tls=args.verify_tls,
        rate_limit_delay=args.rate_limit_delay,
        max_indices=args.max_indices,
        no_index_limit=args.all_indices,
        index_glob=args.index_glob,
        include_system=args.include_system,
        allow_write_probe=args.allow_write_probe,
        exploit_types=tuple(args.exploit_type) if args.exploit_type else (),
        payload_class=PayloadClass(args.payload_class),
        allow_index_create=args.allow_index_create,
        read_sample=args.read_sample,
        sample_size=args.sample_size,
        show_sample_data=args.show_sample_data,
        dry_run=args.dry_run,
        output_dir=output_dir,
        json_summary=json_summary,
        csv_prefix=csv_prefix,
        jsonl_path=jsonl_path,
        ledger_path=ledger_path,
        silent=args.silent,
    )


def main() -> int:
    parser = build_arg_parser()
    args = parser.parse_args()
    setup_logging(verbose=args.verbose,
                  log_file=Path(args.log_file) if args.log_file else None,
                  silent=args.silent)
    logger.info("Starting %s v%s", TOOL_NAME, TOOL_VERSION)

    # Clamp timeout to a sane minimum
    if args.timeout < 0.1:
        logger.warning("--timeout %.3f is below minimum; clamping to 0.1s", args.timeout)
        args.timeout = 0.1

    mode = Mode(args.mode)
    if mode is Mode.SWEEP and not args.engagement_id:
        logger.critical("--mode sweep requires --engagement-id (the id from the run to clean up)")
        return 2

    engagement_id = args.engagement_id or datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
    marker = EngagementMarker(engagement_id=engagement_id)
    logger.info("Engagement id: %s (mode=%s)", engagement_id, mode.value)

    targets = load_targets(args)
    if not targets:
        logger.critical("No targets provided. Use -t HOST or -f FILE.")
        return 2

    if args.dry_run:
        logger.warning("DRY-RUN: mutating actions will be logged, not performed.")

    started = datetime.now(timezone.utc).isoformat()
    try:
        config = build_config(args, marker)
        results, ledger = run(config, targets, marker)
    except KeyboardInterrupt:
        logger.warning("Interrupted by user")
        return 130
    except Exception:
        logger.exception("Fatal error during run")
        return 1
    finished = datetime.now(timezone.utc).isoformat()

    print_summary(results, config)
    uncleaned = report_cleanup(ledger)

    if not args.no_output:
        if config.json_summary is not None:
            save_to_json(config.json_summary, results, config, marker, ledger, started, finished)
        if config.csv_prefix is not None:
            save_to_csv(config.csv_prefix, results)
        logger.info("Incremental JSONL: %s", config.jsonl_path)

    logger.info("Completed. %d target(s), %d uncleaned artifact(s).", len(results), uncleaned)
    return 0 if uncleaned == 0 else 3


if __name__ == "__main__":
    sys.exit(main())
