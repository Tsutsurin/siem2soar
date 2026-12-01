# SIEM2SOAR

Lightweight MaxPatrol SIEM → R-Vision SOAR incident enrichment CLI, compatible with Python 3.6.8.

Given an incident number `INC-...`, resolves its UUID via SIEM API, retrieves associated events, extracts PT NAD flow links, deduplicates by UUID, and prints machine-readable JSON to STDOUT. No local result files.

## Installation

Python 3.6.8 or newer with standard-library SSL support is required. No third-party packages, pip installation or internet access for dependency installation are needed.

Copy `.env.example` to `.env`, set `SIEM_API_TOKEN` (a literal value, optionally quoted; no variable expansion), and update `siem.base_url` in `config.json`.

For production, keep `verify_ssl: true`, optionally specifying `ca_bundle` for a corporate CA. Temporarily setting `verify_ssl: false` is only for approved tests.

## Usage

```bash
python -m app.main --help
python -m app.main --incident INC-7444405
python -m app.main -i INC-7444405 --hours 720
python -m app.main -i INC-7444405 --include-events --debug
python -m app.main -i INC-7444405 --compact
python -m app.main --interactive
```

`--interactive` is for manual testing; in SOAR pass `--incident` and supply the token via the environment or `.env`.

## Output

`fields` contains deduplicated values for configured event fields; `events_text` formats each event as timestamp, object, source endpoint → destination endpoint, protocols, and NAD flow URL. `events` is optional and off by default.

UTC timestamps ending with `Z` are converted to the configured timezone offset (default UTC+3). STDOUT contains JSON only; diagnostics go to STDERR. Exit code 0 indicates success; 1 indicates runtime failure, 2 indicates invalid command arguments.

## API

- POST `/api/v2/incidents/` resolves incident number to UUID.
- POST `/api/events/v2/events/?incidentId=<uuid>` retrieves events.

**Known limitations:** Event pagination/total-count behavior has not been validated on large incidents. Compare `events_received` with SIEM UI. The availability of `object.name` must be confirmed on data where it is populated. Unsupported timestamp formats are returned unchanged. No automatic HTTP retries or redirect following.

Never commit real `.env`, incident exports, infrastructure addresses, or access tokens.