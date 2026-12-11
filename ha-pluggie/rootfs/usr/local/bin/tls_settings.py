#!/usr/local/bin/python
"""TLS 1.2 on the Pluggie HTTPS server (nginx ssl_protocols).

Setting tls12_enabled in pluggie.json, default true (TLS 1.2 allowed).
Changed in the admin interface or by a command from the Pluggie account
(tls12_enable / tls12_disable); the last change wins.

CLI (005-config.sh):
    tls_settings.py render    write the nginx snippet, print "on" or "off"
"""

import contextlib
import fcntl
import json
import logging
import os
import sys
import tempfile

import mtls

OPTIONS_FILE = "/data/pluggie.json"
NGINX_TLS_FILE = "/etc/nginx/pluggie-tls.conf"
LOCK_FILE = "/tmp/pluggie_options.lock"
PROTOCOLS_WITH_TLS12 = "TLSv1.2 TLSv1.3"
PROTOCOLS_TLS13_ONLY = "TLSv1.3"
_DISABLED_VALUES = (False, 0, "false", "off", "no")


class TlsError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def tls12_enabled(options):
    """Only an explicit false turns TLS 1.2 off."""
    if not isinstance(options, dict):
        return True
    value = options.get("tls12_enabled", True)
    if isinstance(value, str):
        value = value.strip().lower()
    return value not in _DISABLED_VALUES


def read_tls12(path=None):
    try:
        with open(path or OPTIONS_FILE, "r") as f:
            return tls12_enabled(json.load(f))
    except (OSError, ValueError):
        return True


def snippet(enabled):
    protocols = PROTOCOLS_WITH_TLS12 if enabled else PROTOCOLS_TLS13_ONLY
    return f"ssl_protocols {protocols};\n"


def _atomic_write(path, data, mode=None):
    path = os.path.realpath(path)
    if mode is None:
        try:
            mode = os.stat(path).st_mode & 0o7777
        except FileNotFoundError:
            mode = 0o644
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


def _read(path):
    try:
        with open(path, "r") as f:
            return f.read()
    except FileNotFoundError:
        return None


def render(enabled):
    """Write the nginx snippet; True when its content changed."""
    content = snippet(enabled)
    if _read(NGINX_TLS_FILE) == content:
        return False
    os.makedirs(os.path.dirname(NGINX_TLS_FILE), exist_ok=True)
    _atomic_write(NGINX_TLS_FILE, content, mode=0o644)
    return True


@contextlib.contextmanager
def options_lock():
    """Serializes read-modify-write of pluggie.json between processes."""
    with open(LOCK_FILE, "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def get_status():
    enabled = read_tls12()
    return {
        "tls12_enabled": enabled,
        "protocols": PROTOCOLS_WITH_TLS12 if enabled else PROTOCOLS_TLS13_ONLY,
    }


def set_tls12(enabled, source="user"):
    """Store and apply the setting; on failure restore both. Returns
    (old, new)."""
    if not isinstance(enabled, bool):
        raise TlsError(400, "tls12_enabled must be true or false")
    with options_lock():
        path = os.path.realpath(OPTIONS_FILE)
        raw = _read(path)
        try:
            options = json.loads(raw) if raw is not None else None
        except ValueError:
            options = None
        if not isinstance(options, dict):
            raise TlsError(500, "Cannot read the app settings")
        old = tls12_enabled(options)
        old_snippet = _read(NGINX_TLS_FILE)
        if options.get("tls12_enabled") is not enabled:
            options["tls12_enabled"] = enabled
            _atomic_write(path, json.dumps(options, indent=2))
        try:
            if render(enabled):
                mtls.apply_nginx()
        except Exception as exc:
            logging.error(f"TLS 1.2 setting: applying the nginx "
                          f"configuration failed: {exc}")
            _atomic_write(path, raw)
            with contextlib.suppress(Exception):
                if old_snippet is None:
                    os.unlink(NGINX_TLS_FILE)
                else:
                    _atomic_write(NGINX_TLS_FILE, old_snippet, mode=0o644)
            raise TlsError(500, "Applying the nginx configuration failed, "
                                "the change was reverted")
    if old != enabled:
        logging.debug(f"USER_ACTIVITY: tls12_changed old={old} new={enabled} "
                      f"source={source}")
        origin = "Pluggie account" if source == "remote" else "admin interface"
        logging.info(f"TLS 1.2 {'allowed' if enabled else 'turned off'} "
                     f"({origin})")
    return old, enabled


def main(argv):
    if argv == ["render"]:
        enabled = read_tls12()
        render(enabled)
        print("on" if enabled else "off")
        return 0
    sys.stderr.write("usage: tls_settings.py render\n")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
