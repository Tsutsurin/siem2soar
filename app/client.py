import time
from datetime import datetime, timedelta, timezone

import json
import ssl
from urllib.request import Request, build_opener, HTTPSHandler, HTTPRedirectHandler
from urllib.parse import urlencode
from urllib.error import HTTPError, URLError

from .config import get_ssl_verify


EVENT_FIELDS = [
    "id", "uuid", "time", "src.ip", "dst.ip", "src.port", "dst.port",
    "src.hostname", "dst.hostname", "src.fqdn", "dst.fqdn",
    "protocol", "protocol.layer7", "event_src.hostname", "event_src.title",
    "object.name", "action", "status", "body"
]


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class SIEMClient(object):
    def __init__(self, siem, token, logger):
        self.base_url = siem["base_url"].rstrip("/")
        self.timeout = siem["request_timeout"]
        self.logger = logger
        verify = get_ssl_verify(siem)
        if verify is False:
            context = ssl._create_unverified_context()
        else:
            context = ssl.create_default_context()
            if isinstance(verify, str):
                context.load_verify_locations(cafile=verify)
        self.opener = build_opener(HTTPSHandler(context=context), NoRedirect())
        self.headers = {
            "Authorization": "Bearer " + token,
            "Accept": "application/json",
            "Content-Type": "application/json"
        }

    def close(self):
        self.opener.close()

    def post(self, endpoint, payload, params=None):
        started = time.perf_counter()
        url = self.base_url + endpoint
        if params:
            url += "?" + urlencode(params)
        request = Request(url, data=json.dumps(payload).encode("utf-8"),
                          headers=self.headers, method="POST")
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                status = response.getcode()
                body = response.read()
        except HTTPError as error:
            status = error.code
            error.close()
            raise RuntimeError("SIEM API HTTP {}".format(status)) from None
        except URLError as error:
            raise RuntimeError("SIEM connection error: {}".format(error.reason)) from None
        self.logger.debug("POST %s HTTP %s %.3fs", endpoint, status,
                          time.perf_counter() - started)
        if status != 200:
            raise RuntimeError("SIEM API HTTP {}".format(status))
        try:
            result = json.loads(body.decode("utf-8-sig"))
        except (ValueError, UnicodeError):
            raise RuntimeError("SIEM returned invalid JSON") from None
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
