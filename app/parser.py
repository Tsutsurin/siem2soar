import json
import time

from .formatter import events_text, format_time


ALLOWED_FIELDS = [
    "src.ip", "dst.ip", "src.port", "dst.port", "src.hostname",
    "dst.hostname", "protocol", "protocol.layer7", "event_src.hostname",
    "object.name", "nad.flow_url", "time", "action", "status"
]


def first_value(*values):
    for value in values:
        if isinstance(value, str):
            value = value.strip()
        if value is not None and value != "":
            return value
    return None


def as_dict(value):
    return value if isinstance(value, dict) else {}


def unique(values):
    result = []
    seen = set()
    for value in values:
        if value is None or value == "":
            continue
        if isinstance(value, str):
            value = value.strip()
            if not value:
                continue
        key = json.dumps(value, ensure_ascii=False, sort_keys=True)
        if key not in seen:
            seen.add(key)
            result.append(value)
    return result


def parse_nad_body(body):
    if not isinstance(body, str):
        return {}
    start = body.find("{")
    if start == -1:
        return {}
    try:
        data, _ = json.JSONDecoder().raw_decode(body[start:])
        return as_dict(data)
    except ValueError:
        return {}


def normalize_event(event, output):
    product = str(event.get("event_src.title") or "").lower()
    is_nad = (product == "nad" or
              event.get("id") == "PT_Positive_Technologies_NAD_syslog_alert")
    raw = parse_nad_body(event.get("body")) if is_nad else {}
    src = as_dict(raw.get("src"))
    dst = as_dict(raw.get("dst"))
    return {
        "src.ip": first_value(event.get("src.ip"), src.get("ip")),
        "dst.ip": first_value(event.get("dst.ip"), dst.get("ip")),
        "src.port": first_value(event.get("src.port"), src.get("port")),
        "dst.port": first_value(event.get("dst.port"), dst.get("port")),
        "src.hostname": first_value(event.get("src.hostname"), event.get("src.fqdn")),
        "dst.hostname": first_value(event.get("dst.hostname"), event.get("dst.fqdn")),
        "protocol": first_value(event.get("protocol"), raw.get("proto")),
        "protocol.layer7": first_value(event.get("protocol.layer7"), raw.get("app_proto")),
        "event_src.hostname": event.get("event_src.hostname"),
        "object.name": event.get("object.name"),
        "nad.flow_url": raw.get("flow_url"),
        "time": format_time(event.get("time"), output),
        "action": event.get("action"),
        "status": event.get("status")
    }


def aggregate_fields(events, fields):
    return {field: unique(event.get(field) for event in events) for field in fields}


def process_incident(client, number, hours, days, config, logger):
    started = time.perf_counter()
    incident = client.get_incident(number, hours)
    uuid = incident["id"]
    raw_events = client.get_events(uuid, days)
    logger.debug("Events received: %d", len(raw_events))
    events = []
    seen = set()
    for raw in raw_events:
        event_uuid = first_value(raw.get("uuid"), as_dict(raw.get("_meta")).get("id"))
        if event_uuid and event_uuid in seen:
            continue
        if event_uuid:
            seen.add(event_uuid)
        events.append(normalize_event(raw, config["output"]))
    logger.debug("Unique events: %d", len(events))
    output = config["output"]
    result = {
        "success": True,
        "incident": number,
        "incident_uuid": uuid,
        "incident_url": client.base_url + "/incident/incidents/view/" + uuid + "?tabName=events",
        "name": incident.get("name"),
        "category": incident.get("category"),
        "type": incident.get("type"),
        "status": incident.get("status"),
        "severity": incident.get("severity"),
        "created": format_time(incident.get("created"), output),
        "events_received": len(raw_events),
        "events_count": len(events)
    }
    if output["include_fields"]:
        result["fields"] = aggregate_fields(events, config["fields"])
    if output["include_events"]:
        result["events"] = [{key: event.get(key) for key in config["fields"]}
                            for event in events]
    if output["include_events_text"]:
        result["events_text"] = events_text(events)
    result["execution_time"] = round(time.perf_counter() - started, 3)
    return result
