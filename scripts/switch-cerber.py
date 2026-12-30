#!/usr/bin/env python3
"""Check an isolated Cerber instance before a conditional FESS route update."""
import argparse
from datetime import datetime, timezone
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def origin(raw):
    u = urllib.parse.urlsplit(raw)
    if (u.scheme not in ("http", "https") or not u.hostname or u.username is not None
            or u.query or u.fragment or u.path not in ("", "/")):
        raise ValueError("expected an HTTP(S) origin")
    if u.scheme == "http" and not ipaddress.ip_address(u.hostname).is_loopback:
        raise ValueError("use HTTPS outside loopback")
    return raw.rstrip("/")


def request(url, headers, payload=None):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    body = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=body, headers=headers)
    with opener.open(req, timeout=3) as response:
        if response.status != 200:
            raise ValueError("unexpected status")
        return json.loads(response.read(1048576))


def ready(candidate, session):
    data = request(candidate + "/admin/api/event-health", {"Cookie": "cerber_admin=" + session})
    health = data.get("health") or {}
    if data.get("enabled") is not True or not health.get("at"):
        return False
    stamp = datetime.fromisoformat(health["at"].replace("Z", "+00:00"))
    age = (datetime.now(timezone.utc) - stamp).total_seconds()
    return (-5 <= age <= 120 and (health.get("journal_percent") or 0) < 100
            and not any(a["severity"] == "critical" for a in health.get("alerts") or []))


def switch(api, backend, previous, candidate, session, token, apply=False):
    api, candidate = origin(api), origin(candidate)
    if not re.fullmatch("[0-9a-fA-F]{64}", session) or not token or previous == candidate:
        raise ValueError("check credentials and addresses")
    for attempt in range(3):
        if attempt:
            time.sleep(1)
        if not ready(candidate, session):
            raise ValueError("Cerber pipeline unavailable, stale or critical")
    if apply:
        result = request(api + "/api/v1/backends/" + str(uuid.UUID(backend)) + "/switch",
                         {"Authorization": "Bearer " + token, "Content-Type": "application/json"},
                         {"expected_base_url": previous, "base_url": candidate})
        if result.get("updated") is not True:
            raise ValueError("switch not confirmed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("api", "backend", "previous", "candidate"):
        parser.add_argument("--" + key, required=True)
    parser.add_argument("--apply", action="store_true", help="send one conditional route change")
    args = parser.parse_args()
    try:
        switch(args.api, args.backend, args.previous, args.candidate,
               os.environ["CERBER_ADMIN_SESSION"], os.environ["FESS_ACCESS_TOKEN"], args.apply)
    except (ValueError, KeyError, TypeError, OSError, urllib.error.URLError) as error:
        sys.exit(f"Check failed ({type(error).__name__}). Verify the current FESS route before retrying.")
    print("Routing reload requested. Verify traffic before draining the previous instance."
          if args.apply else "Readiness checks passed. Route unchanged.")
