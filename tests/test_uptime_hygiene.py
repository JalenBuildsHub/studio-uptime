"""Automated zero-leak, owned-domain config hygiene, and probe-integrity tests."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
import urllib.parse

import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

import probe_uptime as pu  # noqa: E402

DIGEST_PREFIX = "studio-uptime:v1:"

# Salted SHA-256 digests prevent unowned client domains, retired tombstones,
# and air-gapped properties from ever entering config or repository prose
# without writing those domain names in plaintext inside this public repo.
FORBIDDEN_DOMAIN_DIGESTS: frozenset[str] = frozenset(
    {
        "16952c6589a9960d16f6444e6ed8695aa08c9f97f6f96ba5e4eb862b57f00e44",
        "b07c5653e46e4b3f5f807cfe07550f3b207a514521caece54daa4ac0afd4bc72",
        "0f17a4bc93726e12f1e4365466ebad160020223a5cf1b9788de547aaf043efca",
        "cbf94a0e41bcda7418463add407408d05420ff7deb543dc67fa64c047883ac86",
        "c4659ec235eb86c62adb12f47eff5db80e7b23cab9386ee29d807cf2f1fd5ee8",
        "02bbdd2daabbfd7af767c0abff627834e9d21e3d0cee7ab101973dd9577c18b4",
        "8de26147d582e05725da62a1e14a0cf1c086738c00df35a2f78aea61fbd7b4a4",
        "61c23f907c1f6ccb5327dc3646b8c8f91902b7a80624e66b3e82f8048c3e3d96",
        "a6ecb9807d03fae14388fb06376e0dd03443ad905e7ee2c465d0fd501698a25f",
    }
)

# Legacy typo/redirect alias hosts must not be monitored in place of canonical domains.
LEGACY_REDIRECT_HOST_DIGESTS: frozenset[str] = frozenset(
    {
        "511b4aa153285ea188b11e1c868954981508e971b62919c0e54758cb331b58df",
        "8358e9d0b845e17645d2f953758a7404dfa2dd201a73e57c9a533a5151b7b1eb",
        "4960c2bc36c2aaf5c77bcae12f126aab7e23c31245ca095dca3c5719b612537a",
        "384bd911c4664f6ffbacee9f932298eeda0b536373810a808dc72a872bb1312b",
        "668acbf2b37737dee2be6812e942670ed98b5e917e6357648d6c9499de5089d3",
        "bfa4379e7a535dd27552157524e577a15081c9040dff7c3d16638563b63b92bf",
        "57885ebe552ea016ac1dd4677bc62bfef690ae689e758617acadbcbd3a8a0471",
    }
)

# Private workstation / local user account tokens forbidden anywhere in tracked files.
PRIVATE_IDENTIFIER_DIGESTS: frozenset[str] = frozenset(
    {
        "70814b3c319d0d04378556d3ebe7ce51dd75d280f37cd0c30af2c90001bdeda4",
        "6e0a4932955a4e30d78853b429a6712c4cc8ab7a2c624358a4794d6c356ae633",
        "60f8f7d3ce46837ad96e234d1c02be6114f12ba3e4355fe67dcac72173e7b88d",
    }
)

REQUIRED_OWNED_FLAGSHIPS: frozenset[str] = frozenset(
    {
        "https://nymrel.com",
        "https://jalenbuilds.com",
        "https://aianswercheck.com",
        "https://citedbymodels.com",
        "https://builderwars.com",
        "https://lastmiledesk.com",
        "https://dsptoolshq.com",
        "https://dspdisputes.com",
        "https://draftadynasty.com",
        "https://my-caddie.com",
        "https://playmycaddie.com",
        "https://greenyardage.com",
        "https://swingersgolfclub.app",
        "https://18holestohome.com",
        "https://gtamate.com",
        "https://routelobby.com",
        "https://stillpublic.com",
        "https://databrokercheck.com",
        "https://irlum.com",
        "https://tradinginspired.com",
        "https://fivestarautoglass.org",
        "https://fivestarautoglasswa.com",
        "https://repairriteautocare.com",
        "https://toptiermovingjunk.com",
        "https://1stchoicefire.com",
        "https://oregongreens.co",
    }
)

WINDOWS_USER_PATH_RE = re.compile(r"(?i)\b[a-z]:[\\/]users[\\/][^\s\"'`<>]+")
UNIX_HOME_PATH_RE = re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+/")
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("stripe_or_openai_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b|\bsk-proj-[A-Za-z0-9_-]{20,}\b")),
    ("resend_key", re.compile(r"\bre_[A-Za-z0-9_]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{32,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b")),
    ("pem_private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b")),
)
DOMAIN_TOKEN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b")
URL_RE = re.compile(r"https?://[^\s\"'<>)\]`]+")
WORD_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+")


def _digest(value: str) -> str:
    return hashlib.sha256((DIGEST_PREFIX + value.lower()).encode("utf-8")).hexdigest()


def _apex_domain(host: str) -> str:
    parts = host.lower().rstrip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host.lower()


def _iter_repo_files() -> list[Path]:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(REPO_ROOT), "ls-files"],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        tracked = [REPO_ROOT / rel for rel in out.splitlines() if rel.strip()]
        if tracked:
            existing = [p for p in tracked if p.is_file()]
            # Include newly created untracked files in working tree during local development
            untracked_out = subprocess.check_output(
                ["git", "-C", str(REPO_ROOT), "ls-files", "--others", "--exclude-standard"],
                text=True,
                stderr=subprocess.DEVNULL,
            )
            for rel in untracked_out.splitlines():
                cand = REPO_ROOT / rel
                if cand.is_file() and cand not in existing:
                    existing.append(cand)
            return sorted(existing)
    except Exception:
        pass

    skip_dirs = {".git", ".venv", "__pycache__", ".pytest_cache", "artifacts", ".studiorecall"}
    files: list[Path] = []
    for path in REPO_ROOT.rglob("*"):
        if any(part in skip_dirs for part in path.parts):
            continue
        if path.is_file():
            files.append(path)
    return sorted(files)


def _extract_searchable_text(path: Path) -> str:
    raw = path.read_bytes()
    if path.suffix.lower() in {".mp4", ".png", ".jpg", ".jpeg", ".webp", ".gif"}:
        return "".join(chr(b) if 32 <= b < 127 else " " for b in raw)
    return raw.decode("utf-8", errors="replace")


class UptimeConfigHygieneTests(unittest.TestCase):
    def setUp(self) -> None:
        self.config_path = REPO_ROOT / "config" / "targets.json"
        self.config = pu.load_and_validate_config(self.config_path)

    def test_production_targets_config_is_valid(self) -> None:
        self.assertEqual(self.config.schema_version, pu.SCHEMA_VERSION)
        self.assertGreaterEqual(len(self.config.targets), 30)
        self.assertEqual(self.config.defaults.expected_status, 200)
        self.assertGreaterEqual(len(self.config.defaults.retry_delays_seconds), 2)

    def test_flagship_owned_domains_are_covered(self) -> None:
        monitored = {t.url for t in self.config.targets}
        missing = sorted(REQUIRED_OWNED_FLAGSHIPS - monitored)
        self.assertEqual(missing, [], f"Missing flagship owned domains: {missing}")

    def test_no_unowned_retired_airgapped_or_legacy_redirect_targets(self) -> None:
        for target in self.config.targets:
            host = (urllib.parse.urlsplit(target.url).hostname or "").lower()
            apex = _apex_domain(host)
            self.assertNotIn(
                _digest(host),
                FORBIDDEN_DOMAIN_DIGESTS,
                f"Forbidden unowned/retired/air-gapped host in targets: {target.url}",
            )
            self.assertNotIn(
                _digest(apex),
                FORBIDDEN_DOMAIN_DIGESTS,
                f"Forbidden unowned/retired/air-gapped apex in targets: {target.url}",
            )
            self.assertNotIn(
                _digest(host),
                LEGACY_REDIRECT_HOST_DIGESTS,
                f"Legacy typo/redirect alias host should use canonical domain instead: {target.url}",
            )

    def test_validator_rejects_staging_insecure_duplicate_and_private_targets(self) -> None:
        base = json.loads(self.config_path.read_text(encoding="utf-8"))
        staging_url = "https://preview-build" + ".vercel.app"
        bad_cases = [
            ("http_scheme", [{"url": "http://nymrel.com", "group": "studio"}]),
            ("staging_host", [{"url": staging_url, "group": "studio"}]),
            ("embedded_creds", [{"url": "https://user:secret@nymrel.com", "group": "studio"}]),
            ("loopback_ip", [{"url": "https://127.0.0.1", "group": "studio"}]),
            (
                "duplicate_normalized_host",
                [
                    {"url": "https://nymrel.com", "group": "studio"},
                    {"url": "https://www.nymrel.com", "group": "studio"},
                ],
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for label, bad_targets in bad_cases:
                with self.subTest(case=label):
                    candidate = dict(base)
                    candidate["targets"] = bad_targets
                    p = Path(tmp) / f"{label}.json"
                    p.write_text(json.dumps(candidate), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        pu.load_and_validate_config(p)


class PublicRepoZeroLeakTests(unittest.TestCase):
    def test_zero_private_paths_or_workstation_identifiers_in_repo(self) -> None:
        for path in _iter_repo_files():
            rel = path.relative_to(REPO_ROOT).as_posix()
            text = _extract_searchable_text(path)
            self.assertIsNone(
                WINDOWS_USER_PATH_RE.search(text),
                f"Private Windows user path leaked in {rel}",
            )
            self.assertIsNone(
                UNIX_HOME_PATH_RE.search(text),
                f"Private Unix home path leaked in {rel}",
            )
            for token in WORD_TOKEN_RE.findall(text):
                self.assertNotIn(
                    _digest(token),
                    PRIVATE_IDENTIFIER_DIGESTS,
                    f"Private workstation/account identifier leaked in {rel}",
                )

    def test_zero_credentials_or_secret_tokens_in_repo(self) -> None:
        for path in _iter_repo_files():
            rel = path.relative_to(REPO_ROOT).as_posix()
            text = _extract_searchable_text(path)
            for label, pattern in SECRET_PATTERNS:
                self.assertIsNone(
                    pattern.search(text),
                    f"Potential secret ({label}) leaked in {rel}",
                )

    def test_zero_unowned_retired_or_staging_urls_in_repo(self) -> None:
        for path in _iter_repo_files():
            rel = path.relative_to(REPO_ROOT).as_posix()
            text = _extract_searchable_text(path)

            for dom in DOMAIN_TOKEN_RE.findall(text.lower()):
                self.assertNotIn(
                    _digest(dom),
                    FORBIDDEN_DOMAIN_DIGESTS,
                    f"Forbidden unowned/retired/air-gapped domain referenced in {rel}",
                )
                self.assertNotIn(
                    _digest(_apex_domain(dom)),
                    FORBIDDEN_DOMAIN_DIGESTS,
                    f"Forbidden unowned/retired/air-gapped apex referenced in {rel}",
                )

            for url in URL_RE.findall(text):
                host = (urllib.parse.urlsplit(url).hostname or "").lower()
                if not host:
                    continue
                for suffix in (".vercel.app", ".pages.dev", ".workers.dev"):
                    self.assertFalse(
                        host.endswith(suffix),
                        f"Internal staging URL ({url}) leaked in {rel}",
                    )

    def test_workflows_enforce_least_privilege_and_checkout(self) -> None:
        uptime_wf = (REPO_ROOT / ".github" / "workflows" / "uptime.yml").read_text(encoding="utf-8")
        ci_wf = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        keepalive_wf = (REPO_ROOT / ".github" / "workflows" / "keepalive.yml").read_text(encoding="utf-8")

        self.assertIn("contents: read", uptime_wf)
        self.assertNotIn("contents: write", uptime_wf)
        self.assertIn('cron: "13,43 * * * *"', uptime_wf)
        self.assertIn("workflow_dispatch:", uptime_wf)
        self.assertIn("actions/checkout@", uptime_wf)
        self.assertIn("persist-credentials: false", uptime_wf)
        self.assertIn("scripts/probe_uptime.py", uptime_wf)

        self.assertIn("contents: read", ci_wf)
        self.assertNotIn("contents: write", ci_wf)
        self.assertIn("pull_request:", ci_wf)
        self.assertIn("persist-credentials: false", ci_wf)

        self.assertIn("contents: write", keepalive_wf)

        uses_re = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)", re.MULTILINE)
        sha_pin_re = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")
        for wf_path in sorted((REPO_ROOT / ".github" / "workflows").glob("*.yml")):
            wf_text = wf_path.read_text(encoding="utf-8")
            for action_ref in uses_re.findall(wf_text):
                self.assertRegex(
                    action_ref,
                    sha_pin_re,
                    f"Unpinned GitHub Action in {wf_path.name} (must use 40-char commit SHA): {action_ref}",
                )


class ProbeIncidentAlertIntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.defaults = pu.ProbeDefaults(
            connect_timeout_seconds=5,
            max_time_seconds=10,
            retry_delays_seconds=(5, 10),
            concurrency=2,
            expected_status=200,
            user_agent="studio-uptime-test/1.0",
        )
        self.config = pu.ProbeConfig(
            schema_version=pu.SCHEMA_VERSION,
            defaults=self.defaults,
            targets=(pu.ProbeTarget(url="https://nymrel.com", group="studio"),),
        )

    def test_probe_ok_on_first_attempt(self) -> None:
        sleeps: list[float] = []
        buf = io.StringIO()
        report = pu.run_probes(
            self.config,
            transport=lambda url, _d: pu.AttemptOutcome("200", f"{url}/", 180),
            sleep_fn=sleeps.append,
            out_stream=buf,
        )
        self.assertEqual(report.ok_count, 1)
        self.assertEqual(report.down_count, 0)
        self.assertEqual(sleeps, [])
        self.assertNotIn("::error::", buf.getvalue())

    def test_probe_recovers_on_transient_blip_without_false_incident_alert(self) -> None:
        sleeps: list[float] = []
        outcomes = iter(
            [
                pu.AttemptOutcome("502", "https://nymrel.com/", 420),
                pu.AttemptOutcome("200", "https://nymrel.com/", 190),
            ]
        )
        buf = io.StringIO()
        report = pu.run_probes(
            self.config,
            transport=lambda _u, _d: next(outcomes),
            sleep_fn=sleeps.append,
            out_stream=buf,
        )
        self.assertEqual(report.recovered_count, 1)
        self.assertEqual(report.down_count, 0)
        self.assertEqual(sleeps, [5])
        self.assertIn("::warning::RECOVERED https://nymrel.com", buf.getvalue())
        self.assertNotIn("::error::", buf.getvalue())

    def test_probe_alerts_down_after_exhausting_retries_and_writes_summary(self) -> None:
        sleeps: list[float] = []
        buf = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            summary_file = Path(tmp) / "summary.md"
            json_file = Path(tmp) / "report.json"
            report = pu.run_probes(
                self.config,
                transport=lambda _u, _d: pu.AttemptOutcome("503", "https://nymrel.com/", 950),
                sleep_fn=sleeps.append,
                out_stream=buf,
                summary_path=summary_file,
                json_out_path=json_file,
            )
            summary_md = summary_file.read_text(encoding="utf-8")
            saved_json = json.loads(json_file.read_text(encoding="utf-8"))

        self.assertEqual(report.down_count, 1)
        self.assertEqual(sleeps, [5, 10])
        self.assertIn("::error::DOWN https://nymrel.com", buf.getvalue())
        self.assertIn("| `studio` | https://nymrel.com | 503 | 503 -> 503 |", summary_md)
        self.assertEqual(saved_json["down_count"], 1)

    def test_probe_fails_closed_on_staging_or_insecure_redirect(self) -> None:
        staging_dest = "https://internal-preview" + ".vercel.app/"
        for bad_dest in (staging_dest, "http://nymrel.com/"):
            with self.subTest(dest=bad_dest):
                report = pu.run_probes(
                    self.config,
                    transport=lambda _u, _d, dest=bad_dest: pu.AttemptOutcome("200", dest, 120),
                    sleep_fn=lambda _s: None,
                    out_stream=io.StringIO(),
                )
                self.assertEqual(report.down_count, 1)
                self.assertEqual(report.results[0].result, "Down")


if __name__ == "__main__":
    unittest.main()
