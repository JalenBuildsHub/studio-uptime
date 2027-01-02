#!/usr/bin/env python3
"""Registry-driven off-box HTTPS uptime probe for public owned domains.

Uses only the Python 3.10+ standard library and system `curl` so scheduled
GitHub Actions runs remain zero-dependency while providing deterministic retry
backoff, staging-redirect guards, step summaries, and local unit testability.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
from typing import Callable, TextIO
import urllib.parse

SCHEMA_VERSION = "studio-uptime.targets/v1"
GROUP_RE = re.compile(r"^[a-z][a-z0-9_]{1,31}$")
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

STAGING_OR_INTERNAL_SUFFIXES: tuple[str, ...] = (
    ".vercel.app",
    ".pages.dev",
    ".workers.dev",
    ".netlify.app",
    ".github.io",
    ".onrender.com",
    ".railway.app",
    ".fly.dev",
    ".ngrok.io",
    ".ngrok-free.app",
    ".ngrok.app",
    ".local",
    ".internal",
    ".localhost",
    ".test",
    ".invalid",
    ".example",
)


@dataclass(frozen=True)
class ProbeDefaults:
    connect_timeout_seconds: int
    max_time_seconds: int
    retry_delays_seconds: tuple[int, ...]
    concurrency: int
    expected_status: int
    user_agent: str


@dataclass(frozen=True)
class ProbeTarget:
    url: str
    group: str


@dataclass(frozen=True)
class ProbeConfig:
    schema_version: str
    defaults: ProbeDefaults
    targets: tuple[ProbeTarget, ...]


@dataclass(frozen=True)
class AttemptOutcome:
    http_code: str
    effective_url: str
    latency_ms: int


@dataclass(frozen=True)
class TargetProbeResult:
    url: str
    group: str
    first_code: str
    retry_codes: tuple[str, ...]
    final_code: str
    effective_url: str
    latency_ms: int
    result: str
    failure_reason: str | None


@dataclass(frozen=True)
class RunReport:
    checked_at_utc: str
    total: int
    ok_count: int
    recovered_count: int
    down_count: int
    results: tuple[TargetProbeResult, ...]


TransportFn = Callable[[str, ProbeDefaults], AttemptOutcome]
SleepFn = Callable[[float], None]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def normalize_host(host: str) -> str:
    lowered = host.strip().lower().rstrip(".")
    return lowered[4:] if lowered.startswith("www.") else lowered


def classify_disallowed_host(host: str, *, allow_ip: bool = False) -> str | None:
    cleaned = host.strip().lower().rstrip(".")
    if not cleaned:
        return "empty_host"
    if cleaned == "localhost":
        return "localhost"
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        ip = None

    if ip is not None:
        if not allow_ip:
            return "ip_literal_not_allowed"
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            return "private_or_reserved_ip"
        return None

    for suffix in STAGING_OR_INTERNAL_SUFFIXES:
        if cleaned == suffix[1:] or cleaned.endswith(suffix):
            return f"staging_or_internal_host:{suffix}"
    if not HOST_RE.match(cleaned):
        return "invalid_public_hostname"
    return None


def validate_target_url(url: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise ValueError("target url must be a non-empty string")
    if url != url.strip():
        raise ValueError(f"target url contains leading/trailing whitespace: {url!r}")

    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        raise ValueError(f"target url must use https:// scheme: {url}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"target url must not embed credentials: {url}")
    if parsed.port is not None:
        raise ValueError(f"target url must not specify a non-standard port: {url}")
    if parsed.query or parsed.fragment:
        raise ValueError(f"target url must not contain query or fragment parameters: {url}")

    host = parsed.hostname or ""
    if parsed.netloc != host:
        raise ValueError(f"target url hostname must be lowercase canonical form: {url}")

    host_issue = classify_disallowed_host(host, allow_ip=False)
    if host_issue is not None:
        raise ValueError(f"target url host rejected ({host_issue}): {url}")
    return host


def load_and_validate_config(config_path: str | Path) -> ProbeConfig:
    raw = json.loads(Path(config_path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("config root must be a JSON object")

    schema = raw.get("$schema_version")
    if schema != SCHEMA_VERSION:
        raise ValueError(f"unsupported $schema_version: {schema!r} (expected {SCHEMA_VERSION!r})")

    raw_defaults = raw.get("defaults")
    if not isinstance(raw_defaults, dict):
        raise ValueError("defaults must be a JSON object")

    connect_timeout = int(raw_defaults.get("connect_timeout_seconds", 0))
    max_time = int(raw_defaults.get("max_time_seconds", 0))
    concurrency = int(raw_defaults.get("concurrency", 0))
    expected_status = int(raw_defaults.get("expected_status", 0))
    user_agent = str(raw_defaults.get("user_agent", "")).strip()
    raw_retries = raw_defaults.get("retry_delays_seconds")

    if not (1 <= connect_timeout <= max_time <= 60):
        raise ValueError("timeouts must satisfy 1 <= connect_timeout_seconds <= max_time_seconds <= 60")
    if not (1 <= concurrency <= 16):
        raise ValueError("concurrency must be between 1 and 16")
    if expected_status != 200:
        raise ValueError("expected_status must be 200 for production uptime checks")
    if not user_agent:
        raise ValueError("user_agent must be non-empty")
    if not isinstance(raw_retries, list) or not (1 <= len(raw_retries) <= 4):
        raise ValueError("retry_delays_seconds must be a list of 1..4 integer delays")
    retry_delays = tuple(int(d) for d in raw_retries)
    if any(d < 0 or d > 30 for d in retry_delays):
        raise ValueError("each retry delay must be between 0 and 30 seconds")

    raw_targets = raw.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        raise ValueError("targets must be a non-empty list")

    seen_urls: set[str] = set()
    seen_hosts: set[str] = set()
    targets: list[ProbeTarget] = []

    for idx, item in enumerate(raw_targets):
        if not isinstance(item, dict) or set(item.keys()) != {"url", "group"}:
            raise ValueError(f"target[{idx}] must be an object with exact keys 'url' and 'group'")
        url = item["url"]
        group = item["group"]
        if not isinstance(group, str) or not GROUP_RE.match(group):
            raise ValueError(f"target[{idx}] has invalid group slug: {group!r}")
        host = validate_target_url(url)
        norm_host = normalize_host(host)
        if url in seen_urls:
            raise ValueError(f"duplicate target url: {url}")
        if norm_host in seen_hosts:
            raise ValueError(f"duplicate normalized target host ({norm_host}): {url}")
        seen_urls.add(url)
        seen_hosts.add(norm_host)
        targets.append(ProbeTarget(url=url, group=group))

    return ProbeConfig(
        schema_version=SCHEMA_VERSION,
        defaults=ProbeDefaults(
            connect_timeout_seconds=connect_timeout,
            max_time_seconds=max_time,
            retry_delays_seconds=retry_delays,
            concurrency=concurrency,
            expected_status=expected_status,
            user_agent=user_agent,
        ),
        targets=tuple(targets),
    )


def _resolve_curl_binary() -> str:
    if os.name == "nt":
        return shutil.which("curl.exe") or shutil.which("curl") or "curl.exe"
    return shutil.which("curl") or "curl"


def curl_transport(url: str, defaults: ProbeDefaults) -> AttemptOutcome:
    cmd = [
        _resolve_curl_binary(),
        "-sSL",
        "-o",
        os.devnull,
        "-w",
        "%{http_code}|%{url_effective}|%{time_total}",
        "--connect-timeout",
        str(defaults.connect_timeout_seconds),
        "--max-time",
        str(defaults.max_time_seconds),
        "-A",
        defaults.user_agent,
        url,
    ]
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    elapsed_ms = max(0, round((time.perf_counter() - t0) * 1000))
    raw_out = (proc.stdout or "").strip()
    parts = raw_out.split("|")

    if proc.returncode != 0:
        code = parts[0] if parts and re.fullmatch(r"\d{3}", parts[0]) else "000"
        eff = parts[1] if len(parts) >= 2 else ""
        return AttemptOutcome(http_code=code if code != "200" else "000", effective_url=eff, latency_ms=elapsed_ms)

    code = parts[0] if parts and re.fullmatch(r"\d{3}", parts[0]) else "000"
    eff = parts[1] if len(parts) >= 2 else url
    try:
        latency_ms = max(0, round(float(parts[2]) * 1000)) if len(parts) >= 3 else elapsed_ms
    except ValueError:
        latency_ms = elapsed_ms
    return AttemptOutcome(http_code=code, effective_url=eff, latency_ms=latency_ms)


def evaluate_attempt(outcome: AttemptOutcome, *, expected_status: int) -> str | None:
    if outcome.http_code != str(expected_status):
        return f"HTTP {outcome.http_code}"
    if outcome.effective_url:
        parsed = urllib.parse.urlsplit(outcome.effective_url)
        if parsed.scheme != "https":
            return f"insecure_redirect_scheme:{parsed.scheme or 'none'}"
        eff_host = parsed.hostname or ""
        host_issue = classify_disallowed_host(eff_host, allow_ip=False)
        if host_issue is not None:
            return f"disallowed_redirect_target:{eff_host or host_issue}"
    return None


def _attempt_badge(outcome: AttemptOutcome, reason: str | None) -> str:
    if reason is None or reason.startswith("HTTP "):
        return outcome.http_code
    return f"{outcome.http_code} ({reason.split(':', 1)[0]})"


def probe_target(
    target: ProbeTarget,
    defaults: ProbeDefaults,
    *,
    transport: TransportFn = curl_transport,
    sleep_fn: SleepFn = time.sleep,
) -> TargetProbeResult:
    first_outcome = transport(target.url, defaults)
    reason = evaluate_attempt(first_outcome, expected_status=defaults.expected_status)
    first_badge = _attempt_badge(first_outcome, reason)

    if reason is None:
        return TargetProbeResult(
            url=target.url,
            group=target.group,
            first_code=first_badge,
            retry_codes=(),
            final_code=first_outcome.http_code,
            effective_url=first_outcome.effective_url,
            latency_ms=first_outcome.latency_ms,
            result="OK",
            failure_reason=None,
        )

    retry_badges: list[str] = []
    last_outcome = first_outcome
    for delay in defaults.retry_delays_seconds:
        sleep_fn(delay)
        last_outcome = transport(target.url, defaults)
        reason = evaluate_attempt(last_outcome, expected_status=defaults.expected_status)
        retry_badges.append(_attempt_badge(last_outcome, reason))
        if reason is None:
            return TargetProbeResult(
                url=target.url,
                group=target.group,
                first_code=first_badge,
                retry_codes=tuple(retry_badges),
                final_code=last_outcome.http_code,
                effective_url=last_outcome.effective_url,
                latency_ms=last_outcome.latency_ms,
                result="Recovered",
                failure_reason=None,
            )

    return TargetProbeResult(
        url=target.url,
        group=target.group,
        first_code=first_badge,
        retry_codes=tuple(retry_badges),
        final_code=last_outcome.http_code,
        effective_url=last_outcome.effective_url,
        latency_ms=last_outcome.latency_ms,
        result="Down",
        failure_reason=reason,
    )


def format_step_summary(report: RunReport) -> str:
    lines = [
        "## Flagship & Owned-Domain Uptime",
        "",
        (
            f"Checked **{report.total}** endpoints at `{report.checked_at_utc}` — "
            f"**{report.ok_count}** OK, **{report.recovered_count}** Recovered, **{report.down_count}** Down."
        ),
        "",
        "| Group | URL | First HTTP | Retry HTTP | Latency | Result |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for row in report.results:
        retries = " -> ".join(row.retry_codes) if row.retry_codes else "—"
        lines.append(
            f"| `{row.group}` | {row.url} | {row.first_code} | {retries} | {row.latency_ms} ms | {row.result} |"
        )
    lines.append("")
    return "\n".join(lines)


def run_probes(
    config: ProbeConfig,
    *,
    transport: TransportFn = curl_transport,
    sleep_fn: SleepFn = time.sleep,
    out_stream: TextIO = sys.stdout,
    summary_path: str | Path | None = None,
    json_out_path: str | Path | None = None,
) -> RunReport:
    with ThreadPoolExecutor(max_workers=config.defaults.concurrency) as pool:
        futures = [
            pool.submit(probe_target, target, config.defaults, transport=transport, sleep_fn=sleep_fn)
            for target in config.targets
        ]
        results = tuple(f.result() for f in futures)

    for res in results:
        if res.result == "OK":
            print(f"OK         {res.url} ({res.final_code}, {res.latency_ms} ms)", file=out_stream)
        elif res.result == "Recovered":
            attempts = " -> ".join((res.first_code, *res.retry_codes))
            print(f"::warning::RECOVERED {res.url} (attempts: {attempts})", file=out_stream)
        else:
            attempts = " -> ".join((res.first_code, *res.retry_codes))
            print(
                f"::error::DOWN {res.url} ({res.failure_reason}; attempts: {attempts})",
                file=out_stream,
            )

    report = RunReport(
        checked_at_utc=utc_now(),
        total=len(results),
        ok_count=sum(1 for r in results if r.result == "OK"),
        recovered_count=sum(1 for r in results if r.result == "Recovered"),
        down_count=sum(1 for r in results if r.result == "Down"),
        results=results,
    )

    if summary_path:
        with Path(summary_path).open("a", encoding="utf-8") as fh:
            fh.write(format_step_summary(report))

    if json_out_path:
        out_p = Path(json_out_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(asdict(report), indent=2) + "\n", encoding="utf-8")

    return report


def build_parser() -> argparse.ArgumentParser:
    repo_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description="Probe public owned domains for HTTP 200 uptime.")
    parser.add_argument(
        "--config",
        default=str(repo_root / "config" / "targets.json"),
        help="Path to targets JSON config",
    )
    parser.add_argument(
        "--validate-only",
        action="store_true",
        help="Validate config schema and target hygiene without sending network requests",
    )
    parser.add_argument(
        "--json-out",
        default=None,
        help="Optional path to write structured JSON run report",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        config = load_and_validate_config(args.config)
    except Exception as exc:
        print(f"::error::Invalid uptime config ({args.config}): {exc}", file=sys.stderr)
        return 1

    if args.validate_only:
        print(f"VALID: {len(config.targets)} public HTTPS targets in {args.config}")
        return 0

    summary_env = os.environ.get("GITHUB_STEP_SUMMARY") or None
    report = run_probes(
        config,
        summary_path=summary_env,
        json_out_path=args.json_out,
    )
    return 1 if report.down_count > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
