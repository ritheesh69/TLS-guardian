
import socket
import ssl
from datetime import datetime

def fetch_certificate(hostname: str, port: int = 443, timeout: int = 5):

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = True        # enforces hostname matching
    context.verify_mode = ssl.CERT_REQUIRED  # reject self-signed / unknown CAs
    context.load_default_certs()         # trust the OS/system CA bundle

    raw_sock = None
    ssl_sock = None

    try:
        raw_sock = socket.create_connection((hostname, port), timeout=timeout)

        ssl_sock = context.wrap_socket(raw_sock, server_hostname=hostname)

        raw_cert = ssl_sock.getpeercert()

        tls_version = ssl_sock.version() or "Unknown"

        return raw_cert, tls_version, None


    except socket.timeout:
        return None, None, f"Connection to '{hostname}' timed out after {timeout}s."

    except socket.gaierror as exc:
        return None, None, f"DNS lookup failed for '{hostname}': {exc.strerror}."

    except ssl.SSLCertVerificationError as exc:
        return None, None, f"SSL certificate verification failed: {exc.reason}."

    except ssl.SSLError as exc:
        return None, None, f"SSL error while connecting to '{hostname}': {str(exc)}."

    except ConnectionRefusedError:
        return None, None, f"Connection refused by '{hostname}' on port {port}."

    except OSError as exc:
        return None, None, f"Network error: {str(exc)}."

    finally:
        if ssl_sock:
            try:
                ssl_sock.close()
            except Exception:
                pass
        elif raw_sock:
            try:
                raw_sock.close()
            except Exception:
                pass


def parse_certificate(raw_cert: dict, tls_version: str):


    if not raw_cert:
        return None, "Server returned an empty certificate."

    try:

        not_after_raw = raw_cert.get("notAfter", "")
        expiry = _parse_date(not_after_raw) if not_after_raw else "Unknown"


        issuer = _extract_field(raw_cert.get("issuer", ()), "organizationName")

        subject = _extract_field(raw_cert.get("subject", ()), "commonName")

        signature = _get_signature_algorithm(raw_cert)

        cert_data = {
            "expiry": expiry,
            "issuer": issuer,
            "subject": subject,
            "signature": signature,
            "tls_version": tls_version,
        }

        return cert_data, None

    except Exception as exc:
        return None, f"Failed to parse certificate fields: {str(exc)}."


def _extract_field(rdns_tuple, field_name: str) -> str:

    for rdn in rdns_tuple:
        for (key, value) in rdn:
            if key == field_name:
                return value
    return "Unknown"


def _parse_date(date_str: str) -> str:

    try:
        dt = datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z")
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    except ValueError:
        return date_str  # return as-is if format is unexpected


def _get_signature_algorithm(raw_cert: dict) -> str:


    try:
        from cryptography import x509
        from cryptography.hazmat.backends import default_backend

        der_bytes = raw_cert.get("_der_bytes")
        if der_bytes:
            cert_obj = x509.load_der_x509_certificate(der_bytes, default_backend())
            return cert_obj.signature_hash_algorithm.name.upper()  # e.g. "SHA256"
    except Exception:
        pass

    for key in ("signatureAlgorithm", "signature_algorithm", "algorithm"):
        if key in raw_cert:
            return str(raw_cert[key])

    return "Unknown"
