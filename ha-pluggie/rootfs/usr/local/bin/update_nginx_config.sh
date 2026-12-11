#!/usr/bin/with-contenv bashio

log_level=$(bashio::config 'log_level' 'info')
bashio::log.level "${log_level}"

bashio::log.debug "Updating nginx configuration."

# Read configuration from /data/pluggie.json
PLUGGIE_HTTP_PORT=$(bashio::config 'pluggie_config.http_port' '54001')
PLUGGIE_HTTPS_PORT=$(bashio::config 'pluggie_config.https_port' '54002')
PLUGGIE_HTTPS_PROXY_PORT=$(bashio::config 'pluggie_config.https_proxy_port' '54003')
PLUGGIE_EDGE_IP=$(bashio::config 'pluggie_config.endpoint1_ip_int')
PLUGGIE_HOSTNAME=$(bashio::config 'pluggie_config.hostname' 'localhost')
PLUGGIE_USERAGENT=$(bashio::config 'user_agent')
DOMAIN=${PLUGGIE_HOSTNAME:-"localhost"}

# Validate config values used in nginx directives. Values come from the API
# response (TLS-trusted, server-side charset-validated) or pluggie.json
# (potentially hand-edited). Reject before writing config so a bad value
# cannot inject extra nginx directives via heredoc expansion.

_is_uint() {
    [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

_is_ipv4() {
    [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
    local IFS=.
    local octet
    for octet in $1; do
        [ $((10#${octet})) -le 255 ] || return 1
    done
}

_is_dns_name() {
    [ -n "$1" ] && [ ${#1} -le 253 ] && [[ "$1" =~ ^[A-Za-z0-9.-]+$ ]]
}

_is_clean_value() {
    # No control chars that could close an nginx directive mid-value.
    [ -n "$1" ] && ! [[ "$1" =~ [[:cntrl:]] ]]
}

HTPASSWD_DIR=/etc/nginx/auth
HTPASSWD_FILE=${HTPASSWD_DIR}/.htpasswd

# Owned by root, group nginx (workers read it): no chmod of a file owned by
# another user, so it works without CAP_FOWNER (restricted capabilities).
_write_htpasswd() {
    local tmp
    mkdir -p "${HTPASSWD_DIR}"
    chown root:nginx "${HTPASSWD_DIR}"
    chmod 750 "${HTPASSWD_DIR}"
    tmp=$(mktemp "${HTPASSWD_DIR}/.htpasswd.XXXXXX")
    printf '%s:%s\n' "$1" "$2" > "${tmp}"
    chown root:nginx "${tmp}"
    chmod 640 "${tmp}"
    mv -f "${tmp}" "${HTPASSWD_FILE}"
}

if ! _is_uint "${PLUGGIE_HTTP_PORT}"; then
    bashio::log.warning "Invalid http_port, falling back to 54001"
    PLUGGIE_HTTP_PORT=54001
fi
if ! _is_uint "${PLUGGIE_HTTPS_PORT}"; then
    bashio::log.warning "Invalid https_port, falling back to 54002"
    PLUGGIE_HTTPS_PORT=54002
fi
if ! _is_uint "${PLUGGIE_HTTPS_PROXY_PORT}" \
   || [ "${PLUGGIE_HTTPS_PROXY_PORT}" = "${PLUGGIE_HTTPS_PORT}" ] \
   || [ "${PLUGGIE_HTTPS_PROXY_PORT}" = "${PLUGGIE_HTTP_PORT}" ]; then
    bashio::log.warning "Invalid https_proxy_port, falling back to 54003"
    PLUGGIE_HTTPS_PROXY_PORT=54003
fi
PROXY_LISTEN=1
if [ "${PLUGGIE_HTTPS_PROXY_PORT}" = "${PLUGGIE_HTTPS_PORT}" ] || [ "${PLUGGIE_HTTPS_PROXY_PORT}" = "${PLUGGIE_HTTP_PORT}" ]; then
    bashio::log.warning "https_proxy_port collides with another port, PROXY protocol listener disabled"
    PROXY_LISTEN=0
fi
REALIP=1
if ! _is_ipv4 "${PLUGGIE_EDGE_IP}"; then
    bashio::log.warning "Invalid endpoint1_ip_int, real client IP will not be restored"
    REALIP=0
fi

HOSTNAME_VALID=1
if ! _is_dns_name "${PLUGGIE_HOSTNAME}"; then
    bashio::log.warning "Invalid hostname, HTTPS server block will be skipped"
    HOSTNAME_VALID=0
    PLUGGIE_HOSTNAME="localhost"
    DOMAIN="localhost"
fi

if [[ "${PLUGGIE_USERAGENT}" == *"Pluggie-Client-Docker"* ]]; then
    PLATFORM="docker-pluggie"
    PLUGGIE_DIR=/data
elif [[ "${PLUGGIE_USERAGENT}" == *"Pluggie-Client-HA"* ]]; then
    PLATFORM="ha-pluggie"
    PLUGGIE_DIR=/ssl/pluggie
else
    PLATFORM="unknown"
    PLUGGIE_DIR=/data
fi

CERT_DIR="${PLUGGIE_DIR}/letsencrypt/live/${PLUGGIE_HOSTNAME}"
NGINX_CONF="/etc/nginx/http.d/default.conf"
PLUGGIE_CONF="/etc/nginx/http.d/pluggie.conf"
WEBSOCKETMAPS_CONF="/etc/nginx/http.d/websocket-map.conf"

cat <<EOF > ${WEBSOCKETMAPS_CONF}
map \$http_upgrade \$connection_upgrade {
    default upgrade;
    ''      close;
}
EOF

# HA edition: admin interface only for the ingress proxy and loopback
ADMIN_ACCESS=""
if [[ -n "${SUPERVISOR_TOKEN:-}" ]]; then
    ADMIN_ACCESS="include /etc/nginx/pluggie-admin-ha.conf;"
fi

cat <<EOF > ${NGINX_CONF}
server {
    listen ${PLUGGIE_HTTP_PORT} default_server;

    access_log off;
    error_log /dev/null;

    # Everything is a 404
    location / {
        return 404;
    }

    # You may need this to prevent return 404 recursion.
    location = /404.html {
        internal;
    }
}

# admin interface
server {
    listen 8099 default_server;
    root /usr/local/www;
    index index.html;
    ${ADMIN_ACCESS}

    access_log off;
    error_log /dev/null;

    location /pluggie/api/ {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
EOF

HA_DEFAULT_HOST="http://${PLUGGIE_HA_HOST}:${PLUGGIE_HA_PORT}"
PROXIED_HOST_FILE="/var/lib/wireguard/proxied_host"

# Probe default port, then 80 (new Home Assistant OS installs since 2026.8).
# /manifest.json needs no auth (unlike /api/, which HA counts as a failed login); "Home Assistant" in body = HA
_detect_ha_host() {
    local port body
    for port in ${PLUGGIE_HA_PORT} 80; do
        body=$(curl -s -m 2 "http://${PLUGGIE_HA_HOST}:${port}/manifest.json" 2>/dev/null)
        if printf '%s' "${body}" | grep -q '"name": *"Home Assistant"'; then
            bashio::log.info "Home Assistant detected on port ${port}"
            echo "http://${PLUGGIE_HA_HOST}:${port}"
            return 0
        fi
    done
    bashio::log.warning "Home Assistant not detected on port ${PLUGGIE_HA_PORT} or 80, using ${HA_DEFAULT_HOST}"
    echo "${HA_DEFAULT_HOST}"
}

PROXIED_HOST=$(bashio::config 'proxied_host')
if [ -z "$PROXIED_HOST" ]; then
    if [ "$PLATFORM" = "ha-pluggie" ]; then
        bashio::log.debug "Home Assistant Pluggie detected, using default proxied_host"
        PROXIED_HOST="${HA_DEFAULT_HOST}"
    else
        bashio::log.debug "Empty proxied_host, skipping HTTPS configuration"

        if [ -f "${PLUGGIE_CONF}" ]; then
            rm -f "${PLUGGIE_CONF}"
            bashio::log.debug "Removed existing ${PLUGGIE_CONF}"
        fi
    fi
fi

if [ "$PLATFORM" = "ha-pluggie" ] && [ "${PROXIED_HOST}" = "${HA_DEFAULT_HOST}" ]; then
    PROXIED_HOST=$(_detect_ha_host)
fi
echo "${PROXIED_HOST}" > "${PROXIED_HOST_FILE}"

# No basic_auth allowed if proxied_host = HA URL
IS_HOMEASSISTANT=0
if [[ "${PROXIED_HOST}" == *"homeassistant"* || "${PROXIED_HOST}" == *"hass"* ]]; then
    IS_HOMEASSISTANT=1
    bashio::log.debug "Home Assistant URL detected: ${PROXIED_HOST}"

    if bashio::config.has_value "basic_auth_username" && bashio::config.has_value "basic_auth_password"; then
        bashio::log.warning "Basic authentication cannot be used with Home Assistant URLs. Your basic_auth settings will be ignored, use client certificates (mTLS) instead."
    fi
fi

PROXIED_PROTOCOL=$(echo "${PROXIED_HOST}" | sed -E 's#^(https?)://.*$#\1#')
PROXIED_HOSTNAME=$(echo "${PROXIED_HOST}" | sed -E 's#^https?://([^:/]+).*$#\1#')

# Validate proxied target before generating HTTPS config. CR/LF or other
# control chars in any of these values would close the current nginx
# directive and inject new ones.
PROXIED_VALID=1
if ! _is_clean_value "${PROXIED_HOST}"; then
    bashio::log.warning "proxied_host contains control characters, skipping HTTPS configuration"
    PROXIED_VALID=0
fi
if ! _is_dns_name "${PROXIED_HOSTNAME}"; then
    bashio::log.warning "Invalid proxied hostname, skipping HTTPS configuration"
    PROXIED_VALID=0
fi
if [ "${PROXIED_PROTOCOL}" != "http" ] && [ "${PROXIED_PROTOCOL}" != "https" ]; then
    bashio::log.warning "Invalid proxied protocol, skipping HTTPS configuration"
    PROXIED_VALID=0
fi

# Client certificates (mTLS): snippets must exist before pluggie.conf includes them
MTLS_SNIPPET_DIR="/etc/nginx/pluggie-mtls"
if ! MTLS_MODE=$(/usr/local/bin/mtls.py render) || [ -z "${MTLS_MODE}" ]; then
    bashio::log.warning "Could not render client certificate (mTLS) configuration, client certificates disabled"
    MTLS_MODE="off"
    mkdir -p "${MTLS_SNIPPET_DIR}"
    cat <<'EOF' > /etc/nginx/http.d/pluggie-mtls-map.conf
map "$ssl_client_verify:$ssl_client_fingerprint" $pluggie_mtls_ok {
    default 0;
}
log_format pluggie_mtls '$time_iso8601 $ssl_client_fingerprint';
EOF
    echo "access_log off;" > "${MTLS_SNIPPET_DIR}/server.conf"
    : > "${MTLS_SNIPPET_DIR}/location.conf"
fi

if [ ${HOSTNAME_VALID} -eq 1 ] && [ ${PROXIED_VALID} -eq 1 ] \
   && [ -f "${CERT_DIR}/fullchain.pem" ] && [ -f "${CERT_DIR}/privkey.pem" ]; then
    cat <<EOF > ${PLUGGIE_CONF}
server {
    listen                        ${PLUGGIE_HTTPS_PORT} ssl;
EOF

    if [ ${PROXY_LISTEN} -eq 1 ]; then
        cat <<EOF >> ${PLUGGIE_CONF}
    listen                        ${PLUGGIE_HTTPS_PROXY_PORT} ssl proxy_protocol;
EOF
    fi

    cat <<EOF >> ${PLUGGIE_CONF}
    server_name                   ${DOMAIN};
    ssl_certificate               ${CERT_DIR}/fullchain.pem;
    ssl_certificate_key           ${CERT_DIR}/privkey.pem;
EOF

    if [ ${REALIP} -eq 1 ]; then
        cat <<EOF >> ${PLUGGIE_CONF}

    # real client IP from the edge (PROXY protocol listener only)
    set_real_ip_from              ${PLUGGIE_EDGE_IP};
    real_ip_header                proxy_protocol;
EOF
    fi

    cat <<EOF >> ${PLUGGIE_CONF}

    error_log /dev/null;

    # access_log and client certificate (mTLS) settings for the current mode
    include                       ${MTLS_SNIPPET_DIR}/server.conf;

    # Intercept proxy errors to show helpful error pages
    proxy_intercept_errors on;
    error_page 400 /400.html;

    location = /400.html {
        root /usr/local/www;
        internal;
    }

    # Basic location block
    location / {
        include                   ${MTLS_SNIPPET_DIR}/location.conf;

EOF

    BASIC_AUTH_ON=0
    if [ ${IS_HOMEASSISTANT} -eq 0 ] && bashio::config.has_value "basic_auth_username" && bashio::config.has_value "basic_auth_password"; then
        basic_user=$(bashio::config 'basic_auth_username')
        basic_pass=$(bashio::config 'basic_auth_password')

        if ! _is_clean_value "${basic_user}" || [[ "${basic_user}" == *:* ]]; then
            bashio::log.warning "Invalid basic_auth_username, skipping basic auth"
        elif ! _is_clean_value "${basic_pass}"; then
            bashio::log.warning "Invalid basic_auth_password, skipping basic auth"
        else
            # Pipe password via stdin so it doesn't appear in process args (ps).
            hashed_pass=$(printf '%s' "${basic_pass}" | openssl passwd -apr1 -stdin)
            _write_htpasswd "${basic_user}" "${hashed_pass}"
            BASIC_AUTH_ON=1

            cat <<EOF >> ${PLUGGIE_CONF}
        # Basic authentication
        auth_basic "Restricted Access";
        auth_basic_user_file ${HTPASSWD_FILE};

EOF
        fi
    fi
    # No stale credentials once Basic Authentication is off
    if [ ${BASIC_AUTH_ON} -eq 0 ]; then
        rm -f "${HTPASSWD_FILE}"
    fi

    cat <<EOF >> ${PLUGGIE_CONF}
        proxy_pass                ${PROXIED_HOST};
        proxy_redirect            ${PROXIED_PROTOCOL}://${PROXIED_HOSTNAME}/ \$scheme://\$server_name/;
        proxy_http_version        1.1;
        proxy_set_header          Host ${PROXIED_HOSTNAME};
        proxy_set_header          X-Real-IP \$remote_addr;
        proxy_set_header          X-Forwarded-Host ${PROXIED_HOSTNAME};
        proxy_set_header          X-Forwarded-For \$remote_addr;
        proxy_set_header          X-Forwarded-Proto \$scheme;
        proxy_set_header          Upgrade \$http_upgrade;
        proxy_set_header          Connection \$connection_upgrade;
        proxy_set_header          Accept-Encoding "";
        proxy_read_timeout        3600s;
        proxy_send_timeout        3600s;
EOF

    if [ ${IS_HOMEASSISTANT} -eq 1 ]; then
        bashio::log.debug "Preserving Authorization header for Home Assistant URL"
    else
        cat <<EOF >> ${PLUGGIE_CONF}
        proxy_set_header          Authorization "";
EOF
    fi

    cat <<EOF >> ${PLUGGIE_CONF}
        proxy_buffering           off;
        proxy_request_buffering   off;

        # SSL
        proxy_ssl_server_name     on;
    }
}
EOF

    bashio::log.debug "HTTPS configuration created successfully"
else
    bashio::log.warning "SSL certificates not found. Skipping HTTPS configuration"
fi

if [ "${MTLS_MODE}" != "off" ] && ! nginx -t -q >/dev/null 2>&1; then
    /usr/local/bin/mtls.py render --off >/dev/null
    if nginx -t -q >/dev/null 2>&1; then
        bashio::log.warning "nginx rejected the client certificate (mTLS) configuration, switching client certificates off"
        /usr/local/bin/mtls.py disable >/dev/null
    else
        /usr/local/bin/mtls.py render >/dev/null
    fi
fi

bashio::log.debug "NGINX configuration updated successfully"
