#!/usr/local/bin/python
"""Let's Encrypt settings: validation, Pluggie defaults, legacy migration,
forced reissue decision with a rate-limit guard and certificate info.

A certificate is issued again before its renewal only when the user
changed the settings in the admin interface or pressed "Renew certificate
now" (reissue request marker, the latter forces it even when nothing
differs). Otherwise new settings and Pluggie defaults apply at the next
renewal.

CLI (letsencrypt/run, 005-config.sh):
    le_settings.py migrate                one-time legacy default migration
    le_settings.py key-args               certbot key arguments, one per line
    le_settings.py reissue-check HOST     "none", "reissue", "rate_limited" or
                                          "scheduled", then the reason on the
                                          next line; consumes the request
    le_settings.py reissue-record HOST    count one forced reissue
    le_settings.py status STATE [MSG]     issuance status shown in the UI
"""

import contextlib
import datetime
import json
import logging
import os
import re
import sys
import tempfile
import time
import urllib.parse

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

OPTIONS_FILE = "/data/pluggie.json"
# None: /ssl/pluggie (Home Assistant) or /data (Docker)
DATA_DIR = None
STATUS_FILE = "/tmp/pluggie_le_status.json"
MIGRATION_MARKER = "le_settings_migrated"
REISSUE_FILE = "le_reissue.json"
REQUEST_MARKER = "le_reissue_requested"
# A request not handled within this time is dropped
REQUEST_MAX_AGE = 7 * 86400
# certbot renews this long before expiry
RENEW_BEFORE_DAYS = 30
FORCED_REASON = "renewal requested in the admin interface"

DEFAULT_ACME_SERVER = "https://acme-v02.api.letsencrypt.org/directory"
KEY_TYPES = ("default", "ecdsa", "rsa")
CURVES = ("default", "secp256r1", "secp384r1", "secp521r1")
# Pluggie default: ECDSA P-384 (NSA PP-26-4956, certbot 5.11 default)
DEFAULT_KEY_TYPE = "ecdsa"
DEFAULT_CURVE = "secp384r1"
CURVE_LABELS = {"secp256r1": "P-256", "secp384r1": "P-384",
                "secp521r1": "P-521"}

ACME_SERVER_MAX = 512
ROOT_CA_MAX = 16384
# Forced reissues (settings changed) per hostname and rolling window
REISSUE_MAX = 3
REISSUE_WINDOW = 7 * 86400
STATES = ("running", "waiting", "success", "unchanged", "rate_limited",
          "scheduled", "error")
MESSAGE_MAX = 600

_PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


class SettingsError(Exception):
    def __init__(self, field, message):
        super().__init__(message)
        self.field = field
        self.message = message


def data_dir():
    if DATA_DIR:
        return DATA_DIR
    return "/ssl/pluggie" if os.environ.get("SUPERVISOR_TOKEN") else "/data"


def _now():
    return time.time()


def _iso(value):
    if isinstance(value, (int, float)):
        value = datetime.datetime.fromtimestamp(value, datetime.timezone.utc)
    return value.astimezone(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def _atomic_write(path, data, mode=None):
    """Replace path (a symlink's target) keeping its permission bits."""
    path = os.path.realpath(path)
    if mode is None:
        try:
            mode = os.stat(path).st_mode & 0o7777
        except FileNotFoundError:
            mode = 0o600
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".tmp-")
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise


def load_options(path=None):
    with open(path or OPTIONS_FILE, "r") as f:
        options = json.load(f)
    if not isinstance(options, dict):
        raise ValueError("options are not an object")
    return options


def save_options(options, path=None):
    _atomic_write(path or OPTIONS_FILE, json.dumps(options, indent=2))


# Validation of values set in the admin interface

def validate_acme_server(value):
    if value is None:
        return ""
    if not isinstance(value, str):
        raise SettingsError("acme_server", "ACME server must be text")
    value = value.strip()
    if not value:
        return ""
    error = ("ACME server must be empty or an https:// URL "
             f"(at most {ACME_SERVER_MAX} characters)")
    if len(value) > ACME_SERVER_MAX or _CONTROL_RE.search(value) \
            or " " in value:
        raise SettingsError("acme_server", error)
    try:
        parsed = urllib.parse.urlsplit(value)
        port = parsed.port
    except ValueError:
        raise SettingsError("acme_server", error)
    if parsed.scheme != "https" or not parsed.hostname or port == 0:
        raise SettingsError("acme_server", error)
    if parsed.username or parsed.password:
        raise SettingsError("acme_server", error)
    return value


def validate_root_ca(value):
    if value is None:
        return ""
    if not isinstance(value, str):
        raise SettingsError("acme_root_ca_cert",
                            "ACME root CA certificate must be text")
    value = value.strip()
    if not value:
        return ""
    if len(value.encode()) > ROOT_CA_MAX:
        raise SettingsError(
            "acme_root_ca_cert",
            f"ACME root CA certificate is too long (at most "
            f"{ROOT_CA_MAX // 1024} KiB)")
    blocks = _PEM_CERT_RE.findall(value)
    rest = _PEM_CERT_RE.sub("", value).strip()
    if not blocks or rest:
        raise SettingsError(
            "acme_root_ca_cert",
            "ACME root CA certificate must contain only PEM certificates "
            "(-----BEGIN CERTIFICATE----- ...)")
    try:
        for block in blocks:
            x509.load_pem_x509_certificate(block.encode())
    except ValueError:
        raise SettingsError(
            "acme_root_ca_cert",
            "ACME root CA certificate could not be read, check that it is "
            "a complete PEM certificate")
    return "\n".join(block.strip() for block in blocks) + "\n"


def validate_choice(field, value, choices):
    if value is None or value == "":
        return "default"
    if not isinstance(value, str) or value not in choices:
        label = "Key type" if field == "key_type" else "Elliptic curve"
        raise SettingsError(
            field, f"{label} must be one of: {', '.join(choices)}")
    return value


def validate(payload):
    """Validated values of the Let's Encrypt fields present in payload."""
    cleaned = {}
    if "acme_server" in payload:
        cleaned["acme_server"] = validate_acme_server(payload["acme_server"])
    if "acme_root_ca_cert" in payload:
        cleaned["acme_root_ca_cert"] = validate_root_ca(
            payload["acme_root_ca_cert"])
    if "key_type" in payload:
        cleaned["key_type"] = validate_choice(
            "key_type", payload["key_type"], KEY_TYPES)
    if "elliptic_curve" in payload:
        cleaned["elliptic_curve"] = validate_choice(
            "elliptic_curve", payload["elliptic_curve"], CURVES)
    return cleaned


# Effective settings

def _stored(options, name, choices):
    value = options.get(name)
    if value in (None, ""):
        return "default"
    if value not in choices:
        logging.warning(f"Let's Encrypt: invalid {name} {value!r} in "
                        f"pluggie.json, using the default")
        return "default"
    return value


def settings_view(options):
    """The saved values as the admin interface shows them."""
    return {
        "acme_server": options.get("acme_server") or "",
        "acme_root_ca_cert": options.get("acme_root_ca_cert") or "",
        "key_type": _stored(options, "key_type", KEY_TYPES),
        "elliptic_curve": _stored(options, "elliptic_curve", CURVES),
    }


def desired_key(options):
    """(key type, curve) to request; curve None for RSA."""
    key_type = _stored(options, "key_type", KEY_TYPES)
    curve = _stored(options, "elliptic_curve", CURVES)
    if key_type == "rsa":
        return "rsa", None
    if curve == "default":
        curve = DEFAULT_CURVE
    return "ecdsa", curve


def key_label(key_type, curve=None, bits=None):
    if key_type == "rsa":
        return f"RSA {bits}" if bits else "RSA"
    if key_type == "ecdsa":
        return f"ECDSA {CURVE_LABELS.get(curve, curve)}"
    return "unknown"


def key_args(options):
    key_type, curve = desired_key(options)
    if key_type == "rsa":
        # RSA key size: certbot default
        return ["--key-type", "rsa"]
    return ["--key-type", "ecdsa", "--elliptic-curve", curve]


def acme_server(options):
    return (options.get("acme_server") or "").strip() or DEFAULT_ACME_SERVER


# Current certificate

def cert_dir(hostname):
    return os.path.join(data_dir(), "letsencrypt", "live", hostname)


def certificate_info(hostname):
    """Key and validity of the certificate for hostname, or None."""
    path = os.path.join(cert_dir(hostname), "cert.pem")
    try:
        with open(path, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
    except (OSError, ValueError):
        return None
    key = cert.public_key()
    info = {"key_type": "other", "curve": None, "bits": None}
    if isinstance(key, ec.EllipticCurvePublicKey):
        info.update(key_type="ecdsa", curve=key.curve.name)
    elif isinstance(key, rsa.RSAPublicKey):
        info.update(key_type="rsa", bits=key.key_size)
    issuer = [a.value for oid in (NameOID.ORGANIZATION_NAME,
                                  NameOID.COMMON_NAME)
              for a in cert.issuer.get_attributes_for_oid(oid)]
    info.update(
        key=key_label(info["key_type"], info["curve"], info["bits"]),
        not_before=_iso(cert.not_valid_before_utc),
        not_after=_iso(cert.not_valid_after_utc),
        issuer=(" / ".join(str(v) for v in issuer)
                or cert.issuer.rfc4514_string()),
        serial=format(cert.serial_number, "x"),
        server=renewal_server(hostname),
    )
    return info


def renewal_server(hostname):
    """ACME server the certificate was issued by (certbot renewal conf)."""
    path = os.path.join(data_dir(), "letsencrypt", "renewal",
                        f"{hostname}.conf")
    try:
        with open(path, "r") as f:
            for line in f:
                key, sep, value = line.partition("=")
                if sep and key.strip() == "server":
                    return value.strip() or None
    except OSError:
        pass
    return None


def _same_server(a, b):
    return a.rstrip("/").lower() == b.rstrip("/").lower()


def reissue_reason(options, hostname):
    """Why the certificate must be issued again now, or None."""
    info = certificate_info(hostname)
    if info is None:
        return None
    key_type, curve = desired_key(options)
    if info["key_type"] != key_type or (key_type == "ecdsa"
                                        and info["curve"] != curve):
        return (f"key {info['key']} differs from the selected "
                f"{key_label(key_type, curve)}")
    issued_by = info.get("server")
    if issued_by and not _same_server(issued_by, acme_server(options)):
        return "ACME server changed"
    return None


# Rate-limit guard for forced reissues

def _reissue_path():
    return os.path.join(data_dir(), REISSUE_FILE)


def _load_reissues():
    try:
        with open(_reissue_path(), "r") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def forced_reissues(hostname, now=None):
    now = _now() if now is None else now
    times = _load_reissues().get(hostname)
    if not isinstance(times, list):
        return []
    return sorted(t for t in times if isinstance(t, (int, float))
                  and 0 <= now - t < REISSUE_WINDOW)


def rate_limit_view(hostname, now=None):
    now = _now() if now is None else now
    times = forced_reissues(hostname, now)
    next_slot = None
    if len(times) >= REISSUE_MAX:
        next_slot = _iso(times[len(times) - REISSUE_MAX] + REISSUE_WINDOW)
    return {"used": len(times), "max": REISSUE_MAX,
            "remaining": max(0, REISSUE_MAX - len(times)),
            "window_days": REISSUE_WINDOW // 86400, "next_slot": next_slot}


def record_reissue(hostname, now=None):
    now = _now() if now is None else now
    data = _load_reissues()
    data = {host: [t for t in times if isinstance(t, (int, float))
                   and 0 <= now - t < REISSUE_WINDOW]
            for host, times in data.items() if isinstance(times, list)}
    data.setdefault(hostname, []).append(now)
    data = {host: times for host, times in data.items() if times}
    _atomic_write(_reissue_path(), json.dumps(data), mode=0o644)


def next_renewal(hostname):
    """Date (YYYY-MM-DD) of the next normal renewal, or None."""
    info = certificate_info(hostname)
    if info is None:
        return None
    not_after = datetime.datetime.strptime(
        info["not_after"], "%Y-%m-%dT%H:%M:%SZ")
    return (not_after - datetime.timedelta(days=RENEW_BEFORE_DAYS)).strftime(
        "%Y-%m-%d")


def _request_path():
    return os.path.join(data_dir(), REQUEST_MARKER)


def _read_request(now=None):
    """Pending request {"time", "force"} or None (none or expired)."""
    now = _now() if now is None else now
    try:
        age = now - os.path.getmtime(_request_path())
        with open(_request_path(), "r") as f:
            raw = f.read()
    except OSError:
        return None
    if not 0 <= age < REQUEST_MAX_AGE:
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        data = None
    if not isinstance(data, dict):
        data = {}  # older plain-text marker: settings change
    return {"time": data.get("time"), "force": data.get("force") is True}


def request_reissue(now=None, force=False):
    """The user changed the settings (issue again if the certificate
    differs) or asked to renew now (force: issue again in any case)."""
    now = _now() if now is None else now
    pending = _read_request(now)
    force = force or bool(pending and pending["force"])
    _atomic_write(_request_path(),
                  json.dumps({"time": _iso(now), "force": force}) + "\n",
                  mode=0o644)


def reissue_requested(now=None):
    return _read_request(now) is not None


def reissue_forced(now=None):
    pending = _read_request(now)
    return bool(pending and pending["force"])


def clear_reissue_request():
    with contextlib.suppress(FileNotFoundError):
        os.unlink(_request_path())


def reissue_check(options, hostname, now=None, requested=False,
                  force=False):
    """("none" | "reissue" | "rate_limited" | "scheduled", reason).

    Without a user request a difference waits for the next renewal; a
    forced request issues again even when nothing differs."""
    reason = reissue_reason(options, hostname)
    if force and certificate_info(hostname) is not None:
        reason = reason or FORCED_REASON
        if len(forced_reissues(hostname, now)) >= REISSUE_MAX:
            return "rate_limited", reason
        return "reissue", reason
    if reason is None:
        return "none", ""
    if not requested:
        date = next_renewal(hostname)
        return "scheduled", (f"{reason}; applies at the next renewal"
                             + (f" ({date})" if date else ""))
    if len(forced_reissues(hostname, now)) >= REISSUE_MAX:
        return "rate_limited", reason
    return "reissue", reason


# Legacy migration

def migrate(options_path=None):
    """One-time: the untouched pre-0.8.4 form default (RSA + secp256r1,
    no custom ACME server) becomes the Pluggie default; any other stored
    combination is a deliberate choice and stays."""
    marker = os.path.join(data_dir(), MIGRATION_MARKER)
    if os.path.exists(marker):
        return "done before"
    try:
        options = load_options(options_path)
    except (OSError, ValueError) as exc:
        logging.warning(f"Let's Encrypt settings migration skipped: "
                        f"cannot read options ({type(exc).__name__})")
        return "skipped"
    legacy = (options.get("key_type") == "rsa"
              and options.get("elliptic_curve") == "secp256r1"
              and not (options.get("acme_server") or "").strip()
              and not (options.get("acme_root_ca_cert") or "").strip())
    if legacy:
        options["key_type"] = "default"
        options["elliptic_curve"] = "default"
        save_options(options, options_path)
        result = "migrated"
        logging.info("Let's Encrypt: the old form default (RSA, secp256r1) "
                     "was replaced by the Pluggie default (ECDSA P-384)")
    else:
        result = "kept"
        if options.get("key_type") or options.get("elliptic_curve"):
            logging.info(
                f"Let's Encrypt: keeping the chosen key settings "
                f"(key type {options.get('key_type') or 'default'}, curve "
                f"{options.get('elliptic_curve') or 'default'})")
    _atomic_write(marker, f"{result} {_iso(_now())}\n", mode=0o644)
    return result


# Issuance status for the admin interface

def write_status(state, message=""):
    if state not in STATES:
        raise ValueError(f"unknown state {state}")
    data = {"state": state, "message": str(message)[:MESSAGE_MAX],
            "time": _iso(_now())}
    _atomic_write(STATUS_FILE, json.dumps(data), mode=0o644)
    return data


def read_status():
    try:
        with open(STATUS_FILE, "r") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("state") not in STATES:
        return None
    return data


def _setup_cli_logging():
    # stdout carries the CLI result, log to stderr (container log)
    handler = logging.StreamHandler(sys.stderr)
    try:
        from logger import ColoredFormatter, BASHIO_TO_PYTHON_LOG_LEVELS
        handler.setFormatter(ColoredFormatter(
            "[%(asctime)s] %(levelname)s: %(message)s", "%H:%M:%S"))
        level = BASHIO_TO_PYTHON_LOG_LEVELS.get(
            os.environ.get("LOG_LEVEL", "info").lower(), logging.INFO)
    except ImportError:
        level = logging.INFO
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)


def main(argv):
    _setup_cli_logging()
    if argv == ["migrate"]:
        print(migrate())
        return 0
    if argv == ["key-args"]:
        try:
            options = load_options()
        except (OSError, ValueError):
            options = {}
        print("\n".join(key_args(options)))
        return 0
    if len(argv) == 2 and argv[0] == "reissue-check":
        try:
            options = load_options()
        except (OSError, ValueError):
            print("none")
            return 0
        decision, reason = reissue_check(options, argv[1],
                                         requested=reissue_requested(),
                                         force=reissue_forced())
        # a request is handled by this run, whatever the decision
        clear_reissue_request()
        print(decision)
        print(reason)
        return 0
    if len(argv) == 2 and argv[0] == "reissue-record":
        record_reissue(argv[1])
        return 0
    if argv[:1] == ["status"] and len(argv) in (2, 3) and argv[1] in STATES:
        write_status(argv[1], argv[2] if len(argv) == 3 else "")
        return 0
    sys.stderr.write(
        "usage: le_settings.py migrate | key-args | reissue-check HOST | "
        "reissue-record HOST | status STATE [MESSAGE]\n")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
