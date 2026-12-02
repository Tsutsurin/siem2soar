"""CLI entry point: python -m app.main --help"""
import argparse
import json
import logging
import os
import re
import sys

from .client import SIEMClient
from .config import load_config, load_token
from .parser import ALLOWED_FIELDS, process_incident

from .formatter import soar_text

VERSION = "1.2.0"


def parse_args():
    parser = argparse.ArgumentParser(
        prog="python -m app.main",
        description="SIEM2SOAR: MaxPatrol SIEM incident enrichment for R-Vision SOAR",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter
    )
    parser.add_argument("-i", "--incident", help="SIEM incident number, e.g. INC-7444405")
    parser.add_argument("--hours", type=int, help="Incident search window in hours")
    parser.add_argument("--days", type=int, help="Event search window in days")
    parser.add_argument("-c", "--config", default="config.json", help="Configuration JSON path")
    parser.add_argument("--include-events", action="store_true", help="Include normalized events")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--compact", action="store_true", help="Print one-line JSON")
    modes.add_argument("--soar", action="store_true", help="Print multiline SOAR text blocks")
    parser.add_argument("--interactive", action="store_true", help="Prompt for missing incident/token")
    parser.add_argument("--debug", action="store_true", help="Log API progress to STDERR")
    parser.add_argument("-v", "--version", action="version", version="SIEM2SOAR " + VERSION)
    args = parser.parse_args()
    if args.soar and args.include_events:
        parser.error("--include-events is only supported in JSON mode")
    return args


def main():
    args = parse_args()
    logging.basicConfig(
        stream=sys.stderr,
        level=logging.DEBUG if args.debug else logging.WARNING,
        format="[%(levelname)s] %(message)s"
    )
    logger = logging.getLogger("siem2soar")
    client = None
    number = args.incident
    try:
        config_path = os.path.abspath(args.config)
        config = load_config(config_path)
        for field in config["fields"]:
            if field not in ALLOWED_FIELDS:
                raise ValueError("Unsupported output field: {}".format(field))
        if not number and args.interactive:
            sys.stderr.write("Incident number: ")
            sys.stderr.flush()
            number = input().strip()
        if not number or not re.fullmatch(r"INC-\d+", number.upper()):
            raise ValueError("Specify incident number using --incident INC-123456")
        number = number.upper()
        hours = args.hours if args.hours is not None else config["siem"]["incident_search_hours"]
        days = args.days if args.days is not None else config["siem"]["events_search_days"]
        if hours <= 0 or days <= 0:
            raise ValueError("--hours and --days must be positive")
        token = load_token(os.path.join(os.path.dirname(config_path), ".env"))
        if not token and args.interactive:
            sys.stderr.write("API Token: ")
            sys.stderr.flush()
            token = input().strip()
        if not token:
            raise ValueError("SIEM_API_TOKEN is missing (set environment variable or .env)")
        if args.include_events:
            config["output"]["include_events"] = True
        if not config["siem"]["verify_ssl"]:
            logger.warning("TLS certificate verification is disabled")
        client = SIEMClient(config["siem"], token, logger)
        result = process_incident(client, number, hours, days, config, logger)
        if args.soar:
            print(soar_text(result))
        else:
            print(json.dumps(result, ensure_ascii=False,
                             indent=None if args.compact else config["output"]["indent"]))
        return 0
    except Exception as error:
        failure = {"success": False, "incident": number, "error": str(error)}
        print(soar_text(failure) if args.soar else json.dumps(failure, ensure_ascii=False))
        return 1
    finally:
        if client is not None:
            client.close()


if __name__ == "__main__":
    sys.exit(main())
