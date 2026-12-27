"""Harmless canary echo WSGI backend.

Reports the WSGI environ variables a proxy-trusting Python application reads.
WSGI maps ``-`` to ``_`` (HTTP_X_AUTH_USER) and leaves ``.`` alone.
"""

import json


def app(environ, start_response):
    http = {
        key: value
        for key, value in sorted(environ.items())
        if key.startswith("HTTP_")
    }
    body = json.dumps(
        {
            "backend": "wsgi",
            "remote_user": environ.get("HTTP_REMOTE_USER"),
            "remote_groups": environ.get("HTTP_REMOTE_GROUPS"),
            "x_authenticated_user": environ.get("HTTP_X_AUTHENTICATED_USER"),
            "x_legit_trace": environ.get("HTTP_X_LEGIT_TRACE"),
            "x_team_role": environ.get("HTTP_X_TEAM_ROLE"),
            "http": http,
        }
    ).encode("utf-8")
    start_response(
        "200 OK",
        [
            ("Content-Type", "application/json"),
            ("Content-Length", str(len(body))),
        ],
    )
    return [body]
