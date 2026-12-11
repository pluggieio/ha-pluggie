#!/usr/local/bin/python

import pq_tls  # noqa: F401  must stay the first import
import os
import json
import logging
import re
import subprocess
import sys
import threading
import time
import signal
import requests
from http.server import HTTPServer, BaseHTTPRequestHandler
import urllib.parse
from cert_verify import start_verification_thread, get_last_result, run_verification
from doorbell import start_doorbell_thread
from logger import setup_logging, reload_options_log_level
import mtls
import mtls_remote
import le_settings
import tls_settings

if os.environ.get("SUPERVISOR_TOKEN"):
    OPTIONS_FILE = "/ssl/pluggie/pluggie.json"
else:
    OPTIONS_FILE = "/data/pluggie.json"


def validate_url(url):
    """
    Validate if the provided string is a valid URL with http or https scheme.

    Args:
        url (str): URL to validate

    Returns:
        tuple: (is_valid, error_message)
    """

    if not url or url.strip() == "":
        return True, None  # Empty URL is allowed

    url = url.strip()

    # Use urllib.parse for validation
    try:
        result = urllib.parse.urlparse(url)

        # Check scheme
        if result.scheme not in ["http", "https"]:
            return False, "URL must start with http:// or https://"

        # Check netloc (host)
        if not result.netloc:
            return False, "URL must contain a valid hostname"

        # Check for invalid port format (colon with no digits after)
        if ':' in result.netloc and not result.netloc.split(':')[1].isdigit():
            return False, "Invalid URL format: hostname followed by colon must include a port number"

        # Check for double protocol
        if '//' in result.netloc or '://' in result.path:
            return False, "URL contains multiple protocol prefixes (http:// or https://)"

        return True, None

    except Exception as e:
        return False, f"Invalid URL: {str(e)}"


# PLUGGIE_HA_HOST / PLUGGIE_HA_PORT are set by 005-config.sh (s6 container environment)
HA_DEFAULT_PROXIED_HOST = f"http://{os.environ['PLUGGIE_HA_HOST']}:{os.environ['PLUGGIE_HA_PORT']}"
PROXIED_HOST_FILE = "/var/lib/wireguard/proxied_host"


def _read_detected_proxied_host():
    # Written by update_nginx_config.sh after probing Home Assistant ports
    try:
        with open(PROXIED_HOST_FILE, "r") as f:
            value = f.read().strip()
    except OSError:
        return ""
    return value if value.startswith("http") else ""


_ALLOWED_TOP_LEVEL_KEYS = frozenset({
    'proxied_host',
    'basic_auth_username',
    'basic_auth_password',
    'log_level',
    'acme_server',
    'acme_root_ca_cert',
    'key_type',
    'elliptic_curve',
    'tls12_enabled',
})

_ALLOWED_CONFIGURATION_KEYS = frozenset({
    'access_key',
})


def _sanitize_options(payload):
    """Drop any keys outside the client-settable whitelist."""
    if not isinstance(payload, dict):
        return {}

    sanitized = {}
    for key in _ALLOWED_TOP_LEVEL_KEYS:
        if key in payload:
            sanitized[key] = payload[key]

    raw_configuration = payload.get('configuration')
    if isinstance(raw_configuration, dict):
        sanitized_configuration = {
            key: raw_configuration[key]
            for key in _ALLOWED_CONFIGURATION_KEYS
            if key in raw_configuration
        }
        if sanitized_configuration:
            sanitized['configuration'] = sanitized_configuration

    return sanitized


_MTLS_REVOKE_RE = re.compile(r"\A/pluggie/api/mtls/clients/([0-9a-f]{16})/revoke\Z")
_MTLS_MAX_BODY = 4096
_RECOVERY_CODE_RE = re.compile(r"\A[A-Za-z0-9 -]{1,64}\Z")
_RECOVERY_CODE_ERROR = "Enter the code you received from Pluggie support"


def _mtls_view(status):
    status["remote_notice"] = mtls_remote.remote_notice()
    status["state_notice"] = mtls_remote.state_notice()
    return status


LETSENCRYPT_RUN = "/etc/services.d/letsencrypt/run"
APPLY_CONFIG = "/usr/local/bin/apply_config.sh"
_le_lock = threading.Lock()
_le_job = {"thread": None, "again": False}


def _certificate_update_running():
    thread = _le_job["thread"]
    return thread is not None and thread.is_alive()


def _run_certificate_update(apply_first):
    if apply_first:
        os.system(APPLY_CONFIG)
    while True:
        try:
            rc = subprocess.call([LETSENCRYPT_RUN])
        except OSError as e:
            logging.error(f"Cannot start the certificate update: {e}")
            rc = None
        status = le_settings.read_status()
        if status is None or status.get("state") == "running":
            le_settings.write_status(
                "error", "The certificate was not updated, see the app log"
                         + (f" (exit code {rc})" if rc else ""))
        with _le_lock:
            if not _le_job["again"]:
                _le_job["thread"] = None
                return
            _le_job["again"] = False


def start_certificate_update(apply_first=False):
    """Run letsencrypt/run in the background: it (re)issues the
    certificate when the settings changed. A request during a run starts
    one more run afterwards."""
    with _le_lock:
        if _certificate_update_running():
            _le_job["again"] = True
            return False
        le_settings.write_status("running", "Checking the certificate")
        thread = threading.Thread(target=_run_certificate_update,
                                  args=(apply_first,), daemon=True)
        _le_job["thread"] = thread
        _le_job["again"] = False
        thread.start()
        return True


def _letsencrypt_view():
    with open(OPTIONS_FILE, 'r') as f:
        options = json.load(f)
    if not isinstance(options, dict):
        options = {}
    pluggie_config = options.get('pluggie_config')
    hostname = (pluggie_config.get('hostname')
                if isinstance(pluggie_config, dict) else None)
    if not isinstance(hostname, str) or not re.match(
            r"\A[A-Za-z0-9.-]{1,253}\Z", hostname):
        hostname = None
    key_type, curve = le_settings.desired_key(options)
    server = le_settings.acme_server(options)
    return {
        "settings": le_settings.settings_view(options),
        "desired": {
            "key_type": key_type,
            "curve": curve,
            "label": le_settings.key_label(key_type, curve),
            "acme_server": server,
            "default_server": server == le_settings.DEFAULT_ACME_SERVER,
        },
        "hostname": hostname,
        "certificate": (le_settings.certificate_info(hostname)
                        if hostname else None),
        "pending_reason": (le_settings.reissue_reason(options, hostname)
                           if hostname else None),
        "next_renewal": (le_settings.next_renewal(hostname)
                         if hostname else None),
        "rate_limit": (le_settings.rate_limit_view(hostname)
                       if hostname else None),
        "status": le_settings.read_status(),
        "running": _certificate_update_running(),
    }


def _report_tls12_change():
    """Report a local TLS 1.2 change to the apiserver at once."""
    def report():
        try:
            mtls_remote.poll(force=True)
        except Exception as e:
            logging.debug(f"Reporting the TLS 1.2 setting failed: "
                          f"{type(e).__name__}")

    mtls_remote.request_pull(doorbell=True)
    threading.Thread(target=report, daemon=True).start()


def _write_options(options):
    le_settings.save_options(options, OPTIONS_FILE)


def _merge_options(options):
    """Merge sanitized options into pluggie.json under the options lock.
    Returns (merged, access_key_changed, Let's Encrypt settings before)."""
    with tls_settings.options_lock():
        # Read the existing file to ensure we keep the structure
        with open(OPTIONS_FILE, 'r') as f:
            current_options = json.load(f)
        le_before = le_settings.settings_view(current_options)

        # Check if access_key is changing
        access_key_changed = False
        if 'configuration' in options and 'access_key' in options['configuration']:
            new_access_key = options['configuration']['access_key']
            current_access_key = current_options.get('configuration', {}).get('access_key')
            if current_access_key != new_access_key and new_access_key != "XXXXX":
                access_key_changed = True
                logging.debug("Access key has changed, will restart container")
            else:
                logging.debug("Access key unchanged or set to default, no restart needed")

        # Update with new values
        for key in options:
            if key in current_options:
                if isinstance(current_options[key], dict) and isinstance(options[key], dict):
                    current_options[key].update(options[key])
                else:
                    current_options[key] = options[key]
            else:
                current_options[key] = options[key]

        _write_options(current_options)
    return current_options, access_key_changed, le_before


# Signal handler for reloading config
def signal_handler(sig, frame):
    logging.info("Received signal to reload config")
    reload_options_log_level(OPTIONS_FILE)


# Setup logging
logger = setup_logging()
reload_options_log_level(OPTIONS_FILE)

# Register signal handler
signal.signal(signal.SIGUSR1, signal_handler)


class AdminAPIHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        current_level = logging.getLogger().getEffectiveLevel()

        if current_level <= logging.DEBUG:
            sys.stderr.write("%s - - [%s] %s\n" %
                             (self.address_string(),
                              self.log_date_time_string(),
                              format % args))


    def _set_headers(self, content_type='application/json'):
        self.send_response(200)
        self.send_header('Content-type', content_type)
        self.end_headers()


    def _send_json(self, status, payload, no_store=False):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header('Content-type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        if no_store:
            self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)


    def _read_mtls_body(self):
        # JSON-only: a cross-site form post cannot send this content type
        # without a CORS preflight, which the admin API never answers.
        content_type = self.headers.get('Content-Type', '').split(';')[0].strip()
        if content_type != 'application/json':
            raise mtls.MtlsError(415, "Content-Type must be application/json")
        try:
            length = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            length = -1
        if length < 0 or length > _MTLS_MAX_BODY:
            raise mtls.MtlsError(400, "Invalid request body")
        try:
            payload = json.loads(self.rfile.read(length).decode('utf-8') or '{}')
        except (ValueError, UnicodeDecodeError):
            raise mtls.MtlsError(400, "Invalid JSON")
        if not isinstance(payload, dict):
            raise mtls.MtlsError(400, "Invalid JSON")
        return payload


    def _handle_mtls_post(self):
        try:
            if self.path == '/pluggie/api/mtls/mode':
                payload = self._read_mtls_body()
                status = mtls.set_mode(payload.get('mode'))
                self._send_json(200, _mtls_view(status))
            elif self.path == '/pluggie/api/mtls/clients':
                payload = self._read_mtls_body()
                client, filename, p12, password = mtls.add_client(payload.get('name'))
                self._send_json(200, {
                    "client": client,
                    "filename": filename,
                    "p12_base64": mtls.p12_base64(p12),
                    "password": password,
                }, no_store=True)
            elif self.path == '/pluggie/api/mtls/reset':
                payload = self._read_mtls_body()
                status = mtls.reset(payload.get('confirm'))
                self._send_json(200, _mtls_view(status))
            elif self.path == '/pluggie/api/mtls/remote-notice/dismiss':
                self._read_mtls_body()
                mtls_remote.dismiss_notice()
                self._send_json(200, _mtls_view(mtls.get_status()))
            elif self.path == '/pluggie/api/mtls/state-notice/dismiss':
                self._read_mtls_body()
                mtls_remote.dismiss_state_notice()
                self._send_json(200, _mtls_view(mtls.get_status()))
            elif self.path == '/pluggie/api/mtls/ca/regenerate':
                self._read_mtls_body()
                self._send_json(200, _mtls_view(mtls.regenerate_ca()))
            elif self.path == '/pluggie/api/mtls/ca/remove-previous':
                payload = self._read_mtls_body()
                status = mtls.remove_previous_ca(payload.get('confirm'))
                self._send_json(200, _mtls_view(status))
            else:
                match = _MTLS_REVOKE_RE.match(self.path)
                if not match:
                    self._send_json(404, {"error": "Not found"})
                    return
                self._read_mtls_body()
                status = mtls.revoke_client(match.group(1))
                self._send_json(200, _mtls_view(status))
        except mtls.MtlsError as e:
            self._send_json(e.status, {"error": e.message})
        except BrokenPipeError:
            logging.warning("Broken pipe error in mTLS endpoint")
        except Exception as e:
            logging.error(f"Error in mTLS endpoint: {type(e).__name__}")
            try:
                self._send_json(500, {"error": "Internal error"})
            except BrokenPipeError:
                pass


    def _handle_tls_post(self):
        try:
            payload = self._read_mtls_body()
            enabled = payload.get('tls12_enabled')
            old, _ = tls_settings.set_tls12(enabled)
            if old != enabled:
                _report_tls12_change()
            self._send_json(200, tls_settings.get_status())
        except (mtls.MtlsError, tls_settings.TlsError) as e:
            self._send_json(e.status, {"error": e.message})
        except BrokenPipeError:
            logging.warning("Broken pipe error in TLS endpoint")
        except Exception as e:
            logging.error(f"Error in TLS endpoint: {type(e).__name__}")
            try:
                self._send_json(500, {"error": "Internal error"})
            except BrokenPipeError:
                pass


    def _handle_letsencrypt_post(self):
        try:
            payload = self._read_mtls_body()
            if self.path == '/pluggie/api/letsencrypt/renew':
                self._renew_certificate(payload)
                return
            # "Check certificate now": never issues before the renewal is due
            start_certificate_update()
            self._send_json(200, _letsencrypt_view())
        except mtls.MtlsError as e:
            self._send_json(e.status, {"error": e.message})
        except BrokenPipeError:
            logging.warning("Broken pipe error in Let's Encrypt endpoint")
        except Exception as e:
            logging.error(
                f"Error in Let's Encrypt endpoint: {type(e).__name__}")
            try:
                self._send_json(500, {"error": "Internal error"})
            except BrokenPipeError:
                pass


    def _renew_certificate(self, payload):
        """"Renew certificate now": a new certificate even when nothing
        differs, within the forced reissue quota."""
        if payload.get('confirm') is not True:
            self._send_json(400, {"error": "Confirmation is required"})
            return
        view = _letsencrypt_view()
        if not view["hostname"] or not view["certificate"]:
            self._send_json(409, {"error": "There is no certificate to "
                                           "renew yet"})
            return
        if view["running"]:
            self._send_json(409, {"error": "A certificate update is already "
                                           "running"})
            return
        limit = view["rate_limit"]
        if limit["remaining"] <= 0:
            self._send_json(429, {
                "error": f"The certificate was already issued again "
                         f"{limit['max']} times in {limit['window_days']} "
                         f"days (Let's Encrypt limits). Next possible: "
                         f"{limit['next_slot']}",
                "next_slot": limit["next_slot"]})
            return
        le_settings.request_reissue(force=True)
        start_certificate_update()
        logging.debug(f"USER_ACTIVITY: letsencrypt_renew_requested "
                      f"hostname={view['hostname']}")
        self._send_json(200, _letsencrypt_view())


    def _handle_ownership_proof(self):
        try:
            payload = self._read_mtls_body()
            code = payload.get('code')
            code = code.strip() if isinstance(code, str) else ''
            if not _RECOVERY_CODE_RE.match(code):
                self._send_json(400, {"error": _RECOVERY_CODE_ERROR})
                return
            result = mtls_remote.ownership_proof(code)
            self._send_json(200, result, no_store=True)
        except (mtls.MtlsError, mtls_remote.RemoteError) as e:
            self._send_json(e.status, {"error": e.message}, no_store=True)
        except BrokenPipeError:
            logging.warning("Broken pipe error in ownership proof endpoint")
        except Exception as e:
            logging.error(
                f"Error in ownership proof endpoint: {type(e).__name__}")
            try:
                self._send_json(500, {"error": "Internal error"})
            except BrokenPipeError:
                pass


    def do_OPTIONS(self):
        self.send_response(405)
        self.send_header('Allow', 'GET, POST, HEAD')
        self.end_headers()


    def do_GET(self):
        try:
            if self.path == '/pluggie/api/options':
                try:
                    with open(OPTIONS_FILE, 'r') as f:
                        options = json.load(f)

                    # Strip the bearer credential from the bulk options dump.
                    # Front-end fetches the raw value on demand via /pluggie/api/access-key.
                    configuration = options.get('configuration')
                    if isinstance(configuration, dict):
                        access_key = configuration.get('access_key')
                        configuration.pop('access_key', None)
                        configuration['access_key_set'] = bool(
                            access_key and access_key != 'XXXXX'
                        )

                    self._set_headers()
                    self.wfile.write(json.dumps(options).encode())
                except BrokenPipeError:
                    logging.warning("Broken pipe error when returning options")
                    return
                except Exception as e:
                    logging.error(f"Error reading options: {e}")
                    try:
                        self.send_response(500)
                        self.end_headers()
                        self.wfile.write(json.dumps({"error": str(e)}).encode())
                    except BrokenPipeError:
                        logging.warning("Broken pipe error while sending error response")
                        return

            elif self.path == '/pluggie/api/access-key':
                try:
                    with open(OPTIONS_FILE, 'r') as f:
                        options = json.load(f)
                    access_key = options.get('configuration', {}).get('access_key')
                    self._set_headers()
                    self.wfile.write(json.dumps({
                        "access_key": access_key or "",
                        "access_key_set": bool(access_key and access_key != 'XXXXX')
                    }).encode())
                except BrokenPipeError:
                    logging.warning("Broken pipe error when returning access key")
                    return
                except Exception as e:
                    logging.error(f"Error reading access key: {e}")
                    try:
                        self.send_response(500)
                        self.end_headers()
                        self.wfile.write(json.dumps({"error": str(e)}).encode())
                    except BrokenPipeError:
                        logging.warning("Broken pipe error while sending error response")
                        return

            elif self.path == '/pluggie/api/edition':
                try:
                    edition = "unknown"
                    try:
                        with open(OPTIONS_FILE, 'r') as f:
                            options = json.load(f)
                            user_agent = options.get('user_agent', '')
                            if "Docker" in user_agent:
                                edition = "docker"
                            elif "HA" in user_agent:
                                edition = "ha"
                    except Exception as conf_error:
                        logging.debug(f"Error determining edition from pluggie.json: {conf_error}")

                    self._set_headers()
                    self.wfile.write(json.dumps({"edition": edition}).encode())
                except BrokenPipeError:
                    logging.warning("Broken pipe error when returning edition")
                    return
                except Exception as e:
                    logging.error(f"Error determining edition: {e}")
                    try:
                        self.send_response(500)
                        self.end_headers()
                        self.wfile.write(json.dumps({"error": str(e)}).encode())
                    except BrokenPipeError:
                        logging.warning("Broken pipe error while sending error response")
                        return

            elif self.path == '/pluggie/api/status':
                try:
                    status = 'unknown'
                    connectivity_issue = False

                    if os.path.exists('/etc/pluggie.state'):
                        with open('/etc/pluggie.state', 'r') as f:
                            status = f.read().strip()

                        # Set flag if "connectivity_issue"
                        if status == "connectivity_issue":
                            connectivity_issue = True

                        # Check connectivity issue if "invalid_key"
                        if status == 'invalid_key':
                            access_key = None
                            with open(OPTIONS_FILE, 'r') as f:
                                options = json.load(f)
                                access_key = options.get('configuration', {}).get('access_key')

                            if access_key == "XXXXX" or not access_key:
                                connectivity_issue = False
                                status = 'invalid_key'
                            elif access_key and len(access_key) > 10:
                                connectivity_issue = False
                            else:
                                try:
                                    api_server = options.get('pluggie_config', {}).get('apiserver', 'api.pluggie.net')
                                    test_url = f"https://{api_server}/health"
                                    response = requests.head(test_url, timeout=3)

                                    if response.status_code != 200:
                                        connectivity_issue = True
                                        logging.debug(f"API connectivity check failed: Status code {response.status_code}")
                                except Exception as e:
                                    if access_key != "XXXXX" and access_key:
                                        connectivity_issue = True
                                        with open('/etc/pluggie.state', 'w') as f:
                                            f.write('connectivity_issue')
                                        status = 'connectivity_issue'
                                    logging.debug(f"API connectivity check failed: {e}")

                    self._set_headers()
                    self.wfile.write(json.dumps({
                        "status": status,
                        "connectivity_issue": connectivity_issue
                    }).encode())
                except BrokenPipeError:
                    logging.warning("Broken pipe error when returning status")
                    return
                except Exception as e:
                    logging.error(f"Error reading Pluggie status: {e}")
                    try:
                        self.send_response(500)
                        self.end_headers()
                        self.wfile.write(json.dumps({"error": str(e)}).encode())
                    except BrokenPipeError:
                        logging.warning("Broken pipe error while sending error response")
                        return

            elif self.path == '/pluggie/api/health':
                try:
                    self._set_headers()
                    self.wfile.write(json.dumps({"status": "ok"}).encode())
                except BrokenPipeError:
                    logging.warning("Broken pipe error when returning health status")
                    return
                except Exception as e:
                    logging.error(f"Error in health check: {e}")
                    try:
                        self.send_response(500)
                        self.end_headers()
                        self.wfile.write(json.dumps({"error": str(e)}).encode())
                    except BrokenPipeError:
                        logging.warning("Broken pipe error while sending error response")
                        return

            elif self.path == '/pluggie/api/traffic':
                try:
                    with open(OPTIONS_FILE, 'r') as f:
                        options = json.load(f)

                    access_key = options.get('configuration', {}).get('access_key')
                    if not access_key or access_key == 'XXXXX':
                        self._set_headers()
                        self.wfile.write(json.dumps({
                            "status": "error",
                            "message": "No valid access key configured"
                        }).encode())
                        return

                    api_server = options.get('pluggie_config', {}).get('apiserver', 'api.pluggie.net')
                    api_url = f"https://{api_server}/api/traffic"
                    headers = {
                        'Authorization': f'Bearer {access_key}',
                        'User-Agent': options.get('user_agent', 'Pluggie-HA-Addon')
                    }

                    response = requests.get(api_url, headers=headers, timeout=10)

                    if response.status_code == 200:
                        traffic_data = response.json()
                        self._set_headers()
                        self.wfile.write(json.dumps(traffic_data).encode())
                    else:
                        self._set_headers()
                        self.wfile.write(json.dumps({
                            "status": "error",
                            "message": "Traffic data unavailable"
                        }).encode())

                except requests.exceptions.RequestException as e:
                    logging.debug(f"API connectivity error: {e}")
                    self._set_headers()
                    self.wfile.write(json.dumps({
                        "status": "error",
                        "message": "N/A at the moment"
                    }).encode())
                except Exception as e:
                    logging.error(f"Error retrieving traffic data: {e}")
                    try:
                        self.send_response(500)
                        self.end_headers()
                        self.wfile.write(json.dumps({"error": str(e)}).encode())
                    except BrokenPipeError:
                        logging.warning("Broken pipe error while sending error response")
                        return

            elif self.path == '/pluggie/api/proxy-check':
                try:
                    with open(OPTIONS_FILE, 'r') as f:
                        options = json.load(f)

                    proxied_host = options.get('proxied_host', '')
                    user_agent = options.get('user_agent', '')

                    # Determine platform
                    is_ha_addon = "HA" in user_agent

                    # If no proxied_host configured, use default for HA addon
                    if not proxied_host or proxied_host.strip() == '':
                        if is_ha_addon:
                            proxied_host = HA_DEFAULT_PROXIED_HOST
                        else:
                            # Docker without proxied_host - nothing to check
                            self._set_headers()
                            self.wfile.write(json.dumps({
                                "status": "ok",
                                "message": "No proxied host configured",
                                "check_performed": False
                            }).encode())
                            return

                    # Default HA host may have been detected on another port by update_nginx_config.sh
                    auto_detected = False
                    if is_ha_addon and proxied_host == HA_DEFAULT_PROXIED_HOST:
                        proxied_host = _read_detected_proxied_host() or proxied_host
                        auto_detected = True

                    # Perform the check
                    try:
                        response = requests.get(
                            proxied_host,
                            timeout=5,
                            allow_redirects=False,
                            headers={
                                'X-Forwarded-For': '127.0.0.1',
                                'X-Forwarded-Proto': 'https'
                            }
                        )

                        if response.status_code == 400:
                            # 400 Bad Request - likely missing trusted_proxies
                            self._set_headers()
                            self.wfile.write(json.dumps({
                                "status": "config_required",
                                "message": "Proxied host returned 400 Bad Request. Configuration may be required.",
                                "proxied_host": proxied_host,
                                "auto_detected": auto_detected,
                                "http_status": 400,
                                "is_ha_addon": is_ha_addon,
                                "check_performed": True
                            }).encode())
                        else:
                            # Any other response means the connection works
                            self._set_headers()
                            self.wfile.write(json.dumps({
                                "status": "ok",
                                "message": "Proxied host is reachable",
                                "proxied_host": proxied_host,
                                "auto_detected": auto_detected,
                                "http_status": response.status_code,
                                "check_performed": True
                            }).encode())

                    except requests.exceptions.ConnectionError as e:
                        # Connection refused or host unreachable
                        logging.debug(f"Proxy check connection error: {e}")
                        self._set_headers()
                        self.wfile.write(json.dumps({
                            "status": "connection_error",
                            "message": "Cannot connect to proxied host",
                            "proxied_host": proxied_host,
                            "auto_detected": auto_detected,
                            "check_performed": True
                        }).encode())

                    except requests.exceptions.Timeout:
                        logging.debug("Proxy check timeout")
                        self._set_headers()
                        self.wfile.write(json.dumps({
                            "status": "timeout",
                            "message": "Connection to proxied host timed out",
                            "check_performed": True
                        }).encode())

                except BrokenPipeError:
                    logging.warning("Broken pipe error when checking proxy")
                    return
                except Exception as e:
                    logging.error(f"Error checking proxy: {e}")
                    try:
                        self.send_response(500)
                        self.end_headers()
                        self.wfile.write(json.dumps({"error": str(e)}).encode())
                    except BrokenPipeError:
                        logging.warning("Broken pipe error while sending error response")
                        return

            elif self.path == '/pluggie/api/mtls':
                try:
                    self._send_json(200, _mtls_view(mtls.get_status()))
                except BrokenPipeError:
                    logging.warning("Broken pipe error when returning mTLS status")
                    return
                except Exception as e:
                    logging.error(f"Error reading mTLS status: {e}")
                    try:
                        self._send_json(500, {"error": "Internal error"})
                    except BrokenPipeError:
                        return

            elif self.path in ('/pluggie/api/letsencrypt', '/pluggie/api/tls'):
                try:
                    if self.path == '/pluggie/api/tls':
                        view = tls_settings.get_status()
                    else:
                        view = _letsencrypt_view()
                    self._send_json(200, view, no_store=True)
                except BrokenPipeError:
                    logging.warning(f"Broken pipe error in {self.path}")
                    return
                except Exception as e:
                    logging.error(f"Error in {self.path}: {type(e).__name__}")
                    try:
                        self._send_json(500, {"error": "Internal error"})
                    except BrokenPipeError:
                        return

            elif self.path == '/pluggie/api/cert-verify':
                try:
                    result = get_last_result()
                    self._set_headers()
                    self.wfile.write(json.dumps(result).encode())
                except BrokenPipeError:
                    logging.warning("Broken pipe error when returning cert verify")
                    return
                except Exception as e:
                    logging.error(f"Error in cert-verify endpoint: {e}")
                    try:
                        self.send_response(500)
                        self.end_headers()
                        self.wfile.write(json.dumps({"error": str(e)}).encode())
                    except BrokenPipeError:
                        logging.warning("Broken pipe error while sending error response")
                        return

            elif self.path == '/pluggie/api/cert-verify/refresh':
                try:
                    result = run_verification()
                    from cert_verify import _save_result
                    # A postponed check keeps the last result
                    if result.get("status") != "deferred":
                        _save_result(result)
                    self._set_headers()
                    self.wfile.write(json.dumps(result).encode())
                except BrokenPipeError:
                    logging.warning("Broken pipe error when refreshing cert verify")
                    return
                except Exception as e:
                    logging.error(f"Error in cert-verify refresh: {e}")
                    try:
                        self.send_response(500)
                        self.end_headers()
                        self.wfile.write(json.dumps({"error": str(e)}).encode())
                    except BrokenPipeError:
                        logging.warning("Broken pipe error while sending error response")
                        return

            else:
                try:
                    self.send_response(404)
                    self.end_headers()
                except BrokenPipeError:
                    logging.warning("Broken pipe error while sending 404 response")
                    return
        except BrokenPipeError:
            logging.warning("Broken pipe error in do_GET")
            return
        except Exception as e:
            logging.error(f"Unexpected error in do_GET: {e}")
            return


    def do_POST(self):
        try:
            if self.path == '/pluggie/api/options':
                try:
                    content_length = int(self.headers['Content-Length'])
                    post_data = self.rfile.read(content_length)
                    raw_options = json.loads(post_data.decode('utf-8'))

                    delay_apply = (
                        raw_options.pop('delay_apply', False)
                        if isinstance(raw_options, dict) else False
                    )
                    options = _sanitize_options(raw_options)

                    # Validate proxied_host if present
                    if 'proxied_host' in options and options['proxied_host']:
                        is_valid, error_message = validate_url(options['proxied_host'])
                        if not is_valid:
                            self._set_headers()
                            self.wfile.write(json.dumps({
                                "status": "error",
                                "message": error_message,
                                "field": "proxied_host"
                            }).encode())
                            return

                    # Let's Encrypt and TLS settings: invalid input saves nothing
                    try:
                        options.update(le_settings.validate(options))
                    except le_settings.SettingsError as e:
                        self._send_json(400, {
                            "status": "error",
                            "message": e.message,
                            "field": e.field,
                        })
                        return
                    tls12 = options.pop('tls12_enabled', None)
                    if tls12 is not None and not isinstance(tls12, bool):
                        self._send_json(400, {
                            "status": "error",
                            "message": "tls12_enabled must be true or false",
                            "field": "tls12_enabled",
                        })
                        return

                    current_options, access_key_changed, le_before = \
                        _merge_options(options)
                    le_changed = (le_settings.settings_view(current_options)
                                  != le_before)
                    if le_changed:
                        # user change: issue again now, not at the renewal
                        le_settings.request_reissue()
                        logging.debug(
                            "USER_ACTIVITY: letsencrypt_settings_changed "
                            + " ".join(
                                f"{k}={le_settings.settings_view(current_options)[k]}"
                                for k in ('key_type', 'elliptic_curve')))

                    if tls12 is not None:
                        try:
                            old_tls12, _ = tls_settings.set_tls12(tls12)
                        except tls_settings.TlsError as e:
                            self._send_json(e.status, {
                                "status": "error",
                                "message": e.message,
                                "field": "tls12_enabled",
                            })
                            return
                        if old_tls12 != tls12:
                            _report_tls12_change()

                    self._set_headers()
                    response = {"status": "success"}

                    if access_key_changed:
                        response["message"] = "Access key updated, container will restart. Please wait."
                    elif le_changed:
                        response["certificate_update"] = True

                    self.wfile.write(json.dumps(response).encode())

                    if le_changed and not access_key_changed:
                        # apply_config.sh first, then the certificate
                        start_certificate_update(apply_first=not delay_apply)
                    elif not delay_apply and not access_key_changed:
                        import threading

                        def apply_config_process():
                            try:
                                result = os.system("/usr/local/bin/apply_config.sh")
                            except Exception as e:
                                logging.error(f"Error applying configuration: {e}")

                        thread = threading.Thread(target=apply_config_process)
                        thread.daemon = True
                        thread.start()
                    elif access_key_changed:
                        import threading

                        def restart_process():
                            time.sleep(0.5)

                            try:
                                logging.info("Starting service restart process")
                                with open("/tmp/restart_reason", "w") as f:
                                    f.write("access_key_changed")

                                # Access key change means the tunnel is now
                                # owned by a different Pluggie account. The
                                # old WireGuard keypair is still registered
                                # under the previous account's tunnel on the
                                # apiserver, so reusing it would trigger a
                                # public_key collision (HTTP 409). Drop the
                                # persisted keypair so get_config.py's
                                # load_or_generate_keypair generates a fresh
                                # one on the next run.
                                if os.environ.get("SUPERVISOR_TOKEN"):
                                    pluggie_dir = "/ssl/pluggie"
                                else:
                                    pluggie_dir = "/data"
                                stale_key = f"{pluggie_dir}/wireguard/client_key"
                                try:
                                    os.remove(stale_key)
                                    logging.info(
                                        f"Removed stale WireGuard keypair "
                                        f"at {stale_key} so it will be "
                                        f"regenerated for the new access key"
                                    )
                                except FileNotFoundError:
                                    pass
                                except Exception as e:
                                    logging.warning(
                                        f"Failed to remove stale WireGuard "
                                        f"keypair {stale_key}: {e}"
                                    )

                                scripts = [
                                    "/etc/cont-finish.d/001-stop.sh",
                                    "/etc/cont-init.d/001-start.sh",
                                    "/etc/cont-init.d/005-config.sh",
                                    "/etc/cont-init.d/010-letsencrypt.sh",
                                    "/etc/services.d/connector1/run",
                                    "/etc/services.d/letsencrypt/run",
                                    "s6-svc -r /var/run/s6/legacy-services/status"
                                ]

                                for script in scripts:
                                    logging.debug(f"Executing script: {script}")
                                    return_code = os.system(script)

                                    if return_code != 0:
                                        logging.error(f"Script {script} failed with return code {return_code}")
                                    else:
                                        logging.debug(f"Script {script} completed successfully")
                            except Exception as e:
                                logging.error(f"Error during restart: {e}")

                        thread = threading.Thread(target=restart_process)
                        thread.daemon = True
                        thread.start()

                except BrokenPipeError as e:
                    logging.warning(f"Broken pipe error (expected during restarts): {e}")
                    return
                except Exception as e:
                    logging.error(f"Error updating options: {e}")
                    try:
                        self.send_response(500)
                        self.end_headers()
                        self.wfile.write(json.dumps({"error": str(e)}).encode())
                    except BrokenPipeError:
                        logging.warning("Broken pipe error while sending error response")
                        return

            elif self.path.startswith('/pluggie/api/mtls/'):
                self._handle_mtls_post()

            elif self.path == '/pluggie/api/ownership-proof':
                self._handle_ownership_proof()

            elif self.path == '/pluggie/api/tls':
                self._handle_tls_post()

            elif self.path in ('/pluggie/api/letsencrypt/update',
                               '/pluggie/api/letsencrypt/renew'):
                self._handle_letsencrypt_post()

            else:
                try:
                    self.send_response(404)
                    self.end_headers()
                except BrokenPipeError:
                    logging.warning("Broken pipe error while sending 404 response")
                    return
        except BrokenPipeError:
            logging.warning("Broken pipe error in do_POST")
            return
        except Exception as e:
            logging.error(f"Unexpected error in do_POST: {e}")
            return


    def do_HEAD(self):
        try:
            if self.path == '/pluggie/api/health':
                self._set_headers()
            else:
                self.send_response(404)
                self.end_headers()
        except BrokenPipeError:
            logging.warning("Broken pipe error in do_HEAD")
            return
        except Exception as e:
            logging.error(f"Unexpected error in do_HEAD: {e}")
            return


def run(server_class=HTTPServer, handler_class=AdminAPIHandler, port=8000):
    server_address = ('127.0.0.1', port)
    httpd = server_class(server_address, handler_class)
    logging.debug(f'Starting admin server on port {port}...')

    # Start certificate verification background thread
    start_verification_thread()
    start_doorbell_thread()

    httpd.serve_forever()


if __name__ == '__main__':
    run()
