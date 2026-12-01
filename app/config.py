import json
import os


def load_config(path):
    with open(path, "r", encoding="utf-8") as stream:
        config = json.load(stream)
    if not isinstance(config, dict):
        raise ValueError("Configuration must be a JSON object")
    for section in ("siem", "output"):
        if not isinstance(config.get(section), dict):
            raise ValueError("Configuration section '{}' is required".format(section))
    siem = config["siem"]
    if not isinstance(siem.get("base_url"), str) or not siem["base_url"].startswith("https://"):
        raise ValueError("siem.base_url must be an https:// URL")
    for key in ("request_timeout", "incident_search_hours", "events_search_days"):
        value = siem.get(key)
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            raise ValueError("siem.{} must be a positive integer".format(key))
    if not isinstance(siem.get("verify_ssl"), bool):
        raise ValueError("siem.verify_ssl must be a boolean")
    if siem.get("ca_bundle") is not None and not isinstance(siem["ca_bundle"], str):
        raise ValueError("siem.ca_bundle must be a path or null")
    output = config["output"]
    if not isinstance(output.get("timezone_offset"), int) or not -23 <= output["timezone_offset"] <= 23:
        raise ValueError("output.timezone_offset must be between -23 and 23")
    if not isinstance(output.get("datetime_format"), str):
        raise ValueError("output.datetime_format must be a string")
    if not isinstance(output.get("indent"), int) or output["indent"] < 0:
        raise ValueError("output.indent must be nonnegative")
    for key in ("include_fields", "include_events", "include_events_text"):
        if not isinstance(output.get(key), bool):
            raise ValueError("output.{} must be a boolean".format(key))
    fields = config.get("fields")
    if not isinstance(fields, list) or not fields or not all(isinstance(f, str) for f in fields):
        raise ValueError("fields must be a nonempty list of names")
    return config


def get_ssl_verify(siem):
    if siem["verify_ssl"] and siem.get("ca_bundle"):
        return os.path.expanduser(siem["ca_bundle"])
    return siem["verify_ssl"]


def load_token(path):
    token = os.environ.get("SIEM_API_TOKEN", "").strip()
    if token:
        return token
    try:
        with open(path, "r", encoding="utf-8-sig") as stream:
            for line in stream:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                key, sep, value = line.partition("=")
                if sep and key.strip() == "SIEM_API_TOKEN":
                    value = value.strip()
                    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                        value = value[1:-1]
                    return value.strip()
    except FileNotFoundError:
        pass
    return ""
