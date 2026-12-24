"""Read-only connector transport. No redirects, ambient credentials or proxy inheritance."""
import base64
import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
from urllib.parse import urlencode, urlsplit


class ConnectionFailure(Exception):
    """Only fixed messages safe for administrators."""


def resolve(host, port):
    addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    for _, _, _, _, addr in addresses:
        ip = ipaddress.ip_address(addr[0])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if (ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast or
                ip.is_reserved or str(ip) in {"100.100.100.200", "168.63.129.16", "fd00:ec2::254"}):
            raise ConnectionFailure("Use a routable vendor endpoint. Local and metadata destinations are blocked.")
    return addresses[0][4][0]


def validate_url(url, provider):
    try:
        parsed = urlsplit(url)
        port = parsed.port
        valid = (parsed.scheme == "https" and parsed.hostname and
                 re.fullmatch(r"[A-Za-z0-9.-]+(:[0-9]{1,5})?", parsed.netloc) and port != 0 and
                 re.fullmatch(r"(/[A-Za-z0-9._~-]+)*", parsed.path) and ".." not in parsed.path and
                 not parsed.query and not parsed.fragment and not any(c.isspace() for c in url))
    except ValueError:
        valid = False
    if not valid:
        raise ConnectionFailure("Enter the HTTPS base URL without credentials, query parameters or fragments.")
    if provider in ("intune", "defender") and url != "https://graph.microsoft.com":
        raise ConnectionFailure("Use https://graph.microsoft.com for this Microsoft connection.")


def exchange(url, method, headers, data, timeout):
    target = urlsplit(url)
    host, port = target.hostname, target.port or 443
    address = resolve(host, port)
    context = ssl.create_default_context()
    conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
    # Connect only to the checked IP. Verify TLS against the original DNS name.
    with socket.create_connection((address, port), timeout=timeout) as raw:
        conn.sock = context.wrap_socket(raw, server_hostname=host)
        try:
            path = target.path + ("?" + target.query if target.query else "")
            conn.request(method, path, body=data, headers={"Accept":"application/json", **headers})
            response = conn.getresponse()
            if response.status in (401, 403):
                raise ConnectionFailure("Access denied. Check the credential and read permissions.")
            if response.status == 429:
                raise ConnectionFailure("Rate limit reached. Increase the sync interval.")
            if not 200 <= response.status < 300:
                raise ConnectionFailure(f"API returned HTTP {response.status}. Check the base URL and service availability.")
            limit = 8 * 1024 * 1024
            body = response.read(limit + 1)
            if len(body) > limit:
                raise ConnectionFailure("One API page exceeded 8 MiB. Reduce the source scope.")
            return json.loads(body)
        finally:
            conn.close()


def transport(config, secret):
    deadline = time.monotonic() + 120
    auth = config.auth
    if auth == "Microsoft OAuth":
        tenant, client = config.username.split("/")
        data = urlencode(dict(grant_type="client_credentials", client_id=client, client_secret=secret,
                              scope="https://graph.microsoft.com/.default")).encode()
        token = exchange(f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token", "POST",
                         {"Content-Type":"application/x-www-form-urlencoded"}, data, 12)
        secret = token["access_token"]
        auth = "Bearer"
    if auth == "Basic":
        secret = base64.b64encode(f"{config.username}:{secret}".encode()).decode()
    if auth == "X-API-Key":
        headers = {"X-API-Key": secret}
    elif auth == "Raw API key":
        headers = {"Authorization": secret}
    else:
        headers = {"Authorization": auth + " " + secret}
    headers["Content-Type"] = "application/json"

    def request(method, path, params=None, json=None):
        import json as encoding
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ConnectionFailure("Sync exceeded two minutes. Reduce the source scope.")
        if method not in ("GET", "POST") or not path.startswith("/") or path.startswith("//") or ".." in path:
            raise ConnectionFailure("Unexpected API path.")
        url = config.url + path
        if params:
            url += ("&" if "?" in path else "?") + urlencode(params, doseq=True)
        return exchange(url, method, headers, encoding.dumps(json).encode() if json is not None else None,
                        min(12, remaining))
    return request

