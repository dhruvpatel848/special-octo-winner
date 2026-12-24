"""Authenticated Cloud Asset Inventory notifications used as Fleet refresh hints."""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass

from google.auth.transport.requests import Request
from google.oauth2 import id_token

MAX_BODY_BYTES = 256 * 1024
RECENT_MESSAGE_LIMIT = 4096
PROJECT_NUMBER = re.compile(r"[0-9]{1,20}")
SUBSCRIPTION = re.compile(r"projects/[a-z0-9-]{1,30}/subscriptions/[A-Za-z][A-Za-z0-9._~+%-]{2,254}")
RESOURCE_NAME = r"[A-Za-z0-9-]{1,63}"
RESOURCE_PATHS = {
    "Instance": rf"zones/{RESOURCE_NAME}/instances/{RESOURCE_NAME}",
    "Firewall": rf"global/firewalls/{RESOURCE_NAME}",
    "Network": rf"global/networks/{RESOURCE_NAME}",
    "Subnetwork": rf"regions/{RESOURCE_NAME}/subnetworks/{RESOURCE_NAME}",
}


@dataclass(frozen=True)
class Settings:
    audience: str
    subject: str
    email: str
    subscription: str
    projects: dict[str, str]

    @classmethod
    def load(cls, value: str | None, allowed: set[str]) -> Settings | None:
        if value is None:
            return None
        try:
            settings = cls(**json.loads(value))
            if not isinstance(settings.projects, dict) or not settings.projects:
                raise ValueError
            if (
                not 1 <= len(settings.audience.strip()) <= 512
                or not re.fullmatch(r"[0-9]{1,32}", settings.subject)
                or not re.fullmatch(r"[a-z0-9-]{1,63}@[a-z0-9-]{1,30}\.iam\.gserviceaccount\.com", settings.email)
                or not SUBSCRIPTION.fullmatch(settings.subscription)
                or any(not PROJECT_NUMBER.fullmatch(number) or project not in allowed
                       for number, project in settings.projects.items())
                or len(set(settings.projects.values())) != len(settings.projects)
            ):
                raise ValueError
        except (AttributeError, TypeError, ValueError) as exc:
            raise ValueError("Invalid FLEET_ASSET_PUSH configuration") from exc
        return settings


def verify(token: str, settings: Settings) -> bool:
    # Delegate signature, audience, issuer and temporal validation to Google Auth.
    def request(url, method="GET", body=None, headers=None, **_kwargs):
        return Request()(url, method=method, body=body, headers=headers, timeout=5)

    claim = id_token.verify_oauth2_token(token, request, audience=settings.audience)
    return (claim.get("sub") == settings.subject and claim.get("email") == settings.email
            and claim.get("email_verified") is True)


def read_hint(raw: bytes, settings: Settings) -> tuple[str, str] | None:
    """Return a message identity and a configured project, never provider input."""
    envelope = json.loads(raw)
    if not isinstance(envelope, dict) or envelope.get("subscription") != settings.subscription:
        return None
    message = envelope.get("message")
    if not isinstance(message, dict):
        return None
    message_id = message.get("messageId") or message.get("message_id")
    if not isinstance(message_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", message_id):
        return None
    encoded = message.get("data")
    if not isinstance(encoded, str):
        return None
    decoded = base64.b64decode(encoded, validate=True)
    try:
        event = json.loads(decoded)
    except (UnicodeDecodeError, json.JSONDecodeError):
        # Cloud Asset Inventory also emits a non-JSON welcome message.
        return None
    if not isinstance(event, dict):
        return None
    asset = event.get("asset")
    if not isinstance(asset, dict):
        return None
    ancestors = asset.get("ancestors")
    if not isinstance(ancestors, list) or len(ancestors) > 64:
        return None
    projects = [parent for parent in ancestors if isinstance(parent, str) and parent.startswith("projects/")]
    if len(projects) != 1:
        return None
    number = projects[0].removeprefix("projects/")
    project = settings.projects.get(number)
    if project is None:
        return None
    asset_type = asset.get("assetType")
    name = asset.get("name")
    if not isinstance(asset_type, str) or not isinstance(name, str) or len(name) > 512:
        return None
    prefix = "compute.googleapis.com/"
    path = RESOURCE_PATHS.get(asset_type.removeprefix(prefix))
    if not asset_type.startswith(prefix) or path is None:
        return None
    if not re.fullmatch(rf"//compute\.googleapis\.com/projects/(?:{re.escape(project)}|{number})/{path}", name):
        return None
    return message_id, project
