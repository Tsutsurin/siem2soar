from datetime import datetime, timedelta, timezone


def format_time(value, output):
    if not isinstance(value, str) or not value:
        return value
    if not value.endswith("Z"):
        return value
    try:
        dt = datetime.strptime(value[:19], "%Y-%m-%dT%H:%M:%S")
        dt = dt.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(timezone(timedelta(hours=output["timezone_offset"])))
        return dt.strftime(output["datetime_format"])
    except (TypeError, ValueError, OverflowError):
        return value


def endpoint(hostname, ip, port):
    parts = []
    if hostname:
        parts.append(str(hostname))
    if ip and str(ip) != str(hostname):
        parts.append(str(ip))
    result = " - ".join(parts) or "Unknown"
    if port is not None and port != "":
        result += ":{}".format(port)
    return result


def event_text(event):
    header = " | ".join(str(value) for value in (
        event.get("time"), event.get("object.name")
    ) if value is not None and value != "")
    source = endpoint(event.get("src.hostname"), event.get("src.ip"), event.get("src.port"))
    destination = endpoint(event.get("dst.hostname"), event.get("dst.ip"), event.get("dst.port"))
    connection = "{} -> {}".format(source, destination)
    protocols = []
    for name in ("protocol", "protocol.layer7"):
        value = event.get(name)
        if value and str(value).lower() not in [p.lower() for p in protocols]:
            protocols.append(str(value).upper())
    if protocols:
        connection += " | " + " / ".join(protocols)
    lines = [header, connection]
    if event.get("nad.flow_url"):
        lines.append(str(event["nad.flow_url"]))
    return "\n".join(line for line in lines if line)


def events_text(events):
    return "\n\n".join(event_text(event) for event in events)
