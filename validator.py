
from urllib.parse import urlparse


def validate_url(raw_url: str):


    if not raw_url:
        return None, "URL must not be empty."

    if "://" not in raw_url:
        normalised = "https://" + raw_url
    else:
        normalised = raw_url

    parsed = urlparse(normalised)
    if parsed.scheme not in ("http", "https"):
        return None, f"Unsupported scheme '{parsed.scheme}'. Use http or https."

    hostname = parsed.hostname  # strips port, lowercases, removes brackets for IPv6

    if not hostname:
        return None, "Could not extract a hostname from the URL."

    if len(hostname) > 253:
        return None, "Hostname exceeds maximum allowed length (253 characters)."


    parts = hostname.split(".")
    if all(part.isdigit() for part in parts) and len(parts) == 4:
        return None, "IP addresses are not supported — please supply a domain name."

    if any(part == "" for part in parts):
        return None, f"Malformed hostname: '{hostname}'."

    return hostname, None
