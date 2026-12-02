# SIEM2SOAR

Lightweight MaxPatrol SIEM → R-Vision SOAR incident enrichment CLI, compatible with Python 3.6.8.

Given an incident number `INC-...`, resolves its UUID via SIEM API, retrieves associated events, extracts PT NAD flow links, deduplicates by UUID, and prints JSON or SOAR text to STDOUT. No local result files.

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
python -m app.main -i INC-7444405 --soar
python -m app.main --interactive
```

`--interactive` is for manual testing; in SOAR pass `--incident` and supply the token via the environment or `.env`.

## Output

`fields` contains deduplicated values for configured event fields; `events_text` formats each event as a Russian multiline description with timestamp (MSK, requires timezone_offset 3), rule name, source endpoint, destination endpoint, and protocols. NAD flow URLs remain available separately in `nad.flow_url`. `events` is optional and off by default.

UTC timestamps ending with `Z` are converted to the configured timezone offset (default UTC+3). STDOUT contains JSON by default, or multiline text in `--soar` mode; diagnostics go to STDERR. Exit code 0 indicates success; 1 indicates runtime failure, 2 indicates invalid command arguments.

## SOAR text mode

Use `--soar` to emit scalar metadata as key=value lines and configured event fields as multiline blocks. The incident status is `status`; event statuses use EVENT_STATUS markers.

```text
success=true
incident=INC-7444405
[SRC_IP_BEGIN]
192.0.2.1
192.0.2.2
[SRC_IP_END]
```

Extract a block using one capture group:

```regex
\[SRC_IP_BEGIN\]\r?\n([\s\S]*?)\r?\n?\[SRC_IP_END\]
```

Empty blocks contain adjacent begin/end marker lines. Other markers: DST_IP, SRC_PORT, DST_PORT, SRC_HOSTNAME, DST_HOSTNAME, PROTOCOL, PROTOCOL_LAYER7, EVENT_SRC_HOSTNAME, OBJECT_NAME, NAD_FLOW_URL, TIME, ACTION, EVENT_STATUS, EVENTS_TEXT. Output flags in config.json still control which blocks are present. Raw events are JSON-only; --soar cannot be combined with --compact or --include-events. Runtime errors in SOAR mode use success=false and error=... lines.

## API

- POST `/api/v2/incidents/` resolves incident number to UUID.
- POST `/api/events/v2/events/?incidentId=<uuid>` retrieves events.

**Known limitations:** Event pagination/total-count behavior has not been validated on large incidents. Compare `events_received` with SIEM UI. The availability of `object.name` must be confirmed on data where it is populated. Unsupported timestamp formats are returned unchanged. No automatic HTTP retries or redirect following.

Never commit real `.env`, incident exports, infrastructure addresses, or access tokens.