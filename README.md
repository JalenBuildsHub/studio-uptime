# studio-uptime

Off-box uptime monitor for Nymrel's live owned domains. Runs on GitHub Actions
every 30 minutes (minutes `:13` and `:43` UTC) so an outage is detected even
when local development infrastructure is offline.

- **Declarative target registry (`config/targets.json`)**: Lists only public,
  live owned HTTPS endpoints grouped by surface (`studio`, `b2b`, `consumer`,
  `golf_real_estate`, `local_services`). Zero private endpoints, staging
  `.vercel.app` / `.pages.dev` / `.workers.dev` URLs, or credentials.
- **Non-flaky probe runner (`scripts/probe_uptime.py`)**: Probes targets with
  `curl` (`10s` connect timeout, `20s` total timeout) and up to two backoff
  retries (`5s`, `10s`) on transient edge blips. Verifies both `HTTP 200` and
  that post-redirect effective URLs stay on public `https://` hosts rather than
  staging previews.
- **Incident-alert integrity**: Open a
  [monitor run](https://github.com/JalenBuildsHub/studio-uptime/actions/workflows/uptime.yml)
  to view first-attempt HTTP codes, retry codes, and latency in the step
  summary. **Recovered** emits a workflow warning without paging; **Down**
  after all retries emits an error and fails the scheduled run so GitHub sends
  an alert email.
- **Least-privilege isolation**: `uptime.yml` and `ci.yml` run with read-only
  `contents: read` permissions and `persist-credentials: false`. Write access
  is isolated to the separate monthly `.github/workflows/keepalive.yml` commit
  that prevents GitHub's 60-day quiet-repo schedule disablement.
- **Public repo hygiene**: `.github/workflows/ci.yml` validates
  `config/targets.json` and runs automated zero-leak and probe-integrity tests
  on every pull request and push.

## Local validation & tests

```bash
python3 scripts/probe_uptime.py --config config/targets.json --validate-only
python3 -m unittest discover -s tests -v
```

Maintained by the studio agents; created 2026-07-05.

MIT licensed. Built by [Nymrel](https://nymrel.com).
