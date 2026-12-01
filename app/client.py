import time
from datetime import datetime, timedelta, timezone

import requests

from .config import get_ssl_verify


EVENT_FIELDS = [
    "id", "uuid", "time", "src.ip", "dst.ip", "src.port", "dst.port",
    "src.hostname", "dst.hostname", "src.fqdn", "dst.fqdn",
    "protocol", "protocol.layer7", "event_src.hostname", "event_src.title",
    "object.name", "action", "status", "body"
]


class SIEMClient(object):
    def __init__(self, siem, token, logger):
        self.base_url = siem["base_url"].rstrip("/")
        self.timeout = siem["request_timeout"]
        self.logger = logger
        self.session = requests.Session()
        self.session.verify = get_ssl_verify(siem)
        self.session.headers.update({
            "Authorization": "Bearer " + token,
            "Accept": "application/json",
            "Content-Type": "application/json"
        })

    def close(self):
        self.session.close()

    def post(self, endpoint, payload, params=None):
        started = time.perf_counter()
        response = self.session.post(
            self.base_url + endpoint,
            params=params,
            json=payload,
            timeout=self.timeout,
            allow_redirects=False
        )
        self.logger.debug("POST %s HTTP %s %.3fs", endpoint, response.status_code,
                          time.perf_counter() - started)
        if response.status_code != 200:
            raise RuntimeError("SIEM API HTTP {}: {}".format(
                response.status_code, response.text[:500]))
        try:
            result = response.json()
        except ValueError:
            raise RuntimeError("SIEM returned non-JSON response")
        if not isinstance(result, dict):
            raise RuntimeError("Unexpected SIEM response format")
        if result.get("errors"):
            raise RuntimeError("SIEM API errors: {}".format(result["errors"]))
        return result

    def get_incident(self, incident_number, hours):
        date_from = datetime.now(timezone.utc) - timedelta(hours=hours)
        time_from = date_from.strftime("%Y-%m-%dT%H:%M:%S.000Z")
        payload = {
            "offset": 0,
            "limit": 50,
            "groups": {"filterType": "no_filter"},
            "timeFrom": time_from,
            "timeTo": None,
            "filterTimeType": "creation",
            "queryIds": ["all_incidents"],
            "filter": {
                "select": ["key", "name", "category", "type", "status", "created", "assigned"],
                "where": 'key = "{}"'.format(incident_number),
                "orderby": [
                    {"field": "created", "sortOrder": "descending"},
                    {"field": "status", "sortOrder": "ascending"},
                    {"field": "severity", "sortOrder": "descending"}
                ]
            }
        }
        result = self.post("/api/v2/incidents/", payload)
        incidents = result.get("incidents")
        if not isinstance(incidents, list):
            raise RuntimeError("SIEM incident list is missing")
        for incident in incidents:
            if incident.get("key") == incident_number:
                if not incident.get("id"):
                    raise RuntimeError("Incident UUID is missing")
                return incident
        raise LookupError("Incident {} not found in last {} hours".format(
            incident_number, hours))

    def get_events(self, incident_uuid, days):
        time_to = int(time.time())
        payload = {
            "filter": {
                "select": EVENT_FIELDS,
                "where": "",
                "orderBy": [{"field": "time", "sortOrder": "descending"}],
                "groupBy": [],
                "aggregateBy": [],
                "distributeBy": [],
                "top": None,
                "aliases": {},
                "localSources": [],
                "groupByOrder": [],
                "showNullGroups": True
            },
            "groupValues": [],
            "timeFrom": time_to - days * 86400,
            "timeTo": time_to
        }
        result = self.post("/api/events/v2/events/", payload,
                           params={"incidentId": incident_uuid})
        events = result.get("events")
        if not isinstance(events, list):
            raise RuntimeError("SIEM response does not contain an events array")
        return events
