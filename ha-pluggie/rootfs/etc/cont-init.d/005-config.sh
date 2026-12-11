#!/usr/bin/with-contenv bashio

declare -a list
declare config1
declare post_up1
declare post_down1
declare addon_version
declare is_ha_environment

# Home Assistant default proxied host (HA edition); exported for other scripts and admin_api.py
PLUGGIE_HA_HOST="homeassistant.local.hass.io"
PLUGGIE_HA_PORT=8123
printf '%s' "${PLUGGIE_HA_HOST}" > /run/s6/container_environment/PLUGGIE_HA_HOST
printf '%s' "${PLUGGIE_HA_PORT}" > /run/s6/container_environment/PLUGGIE_HA_PORT

log_level=$(bashio::config 'log_level' 'info')
bashio::log.level "${log_level}"
export LOG_LEVEL=$(bashio::config 'log_level' 'info')

if [ -n "${PLUGGIE_VERSION}" ]; then
    addon_version="${PLUGGIE_VERSION}"
else
    addon_version="Default"
fi

if [[ -n "${SUPERVISOR_TOKEN:-}" ]]; then
    is_ha_environment=true
    PLUGGIE_DIR=/ssl/pluggie
    rm -f /data/pluggie.json
    ln -s ${PLUGGIE_DIR}/pluggie.json /data/pluggie.json
    user_agent="Pluggie-Client-HA/${addon_version}"
    bashio::log.debug "Detected Home Assistant environment"
else
    is_ha_environment=false
    PLUGGIE_DIR=/data
    user_agent="Pluggie-Client-Docker/${addon_version}"
    bashio::log.debug "Detected Docker environment"
    if [ -r /proc/self/mountinfo ] \
        && ! awk '$5 == "/data" { found = 1 } END { exit !found }' /proc/self/mountinfo; then
        bashio::log.warning "/data is not a mounted directory: the access key, certificates and client certificates are lost when the container is recreated (for example on update). Mount a host directory on /data (see the documentation); client certificates cannot be turned on until then."
    fi
fi

if ! bashio::fs.directory_exists "${PLUGGIE_DIR}"; then
    mkdir -p ${PLUGGIE_DIR} ||
        bashio::exit.nok "Could not create ${PLUGGIE_DIR} folder!"
fi

bashio::log.debug "User-Agent: ${user_agent}"

export ERR=0

ADDON_OPTIONS="${PLUGGIE_DIR}/pluggie.json"

if ! bashio::fs.file_exists "${ADDON_OPTIONS}"; then
    bashio::log.debug "Creating new pluggie.json file with default configuration"

    if [ "${is_ha_environment}" = true ]; then
        # empty = Home Assistant, port auto-detected by update_nginx_config.sh
        proxied_host=""
    else
        proxied_host="http://localhost:8080"
    fi

    cat <<EOF > "${ADDON_OPTIONS}"
{
  "configuration": {
    "access_key": "XXXXX"
  },
  "log_level": "info",
  "proxied_host": "${proxied_host}",
  "user_agent": "${user_agent}",
  "pluggie_config": {
    "apiserver": "api.pluggie.net",
    "dns": "1.1.1.1",
    "doh_resolvers": ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
    "http_port": 54001
  }
}
EOF
chmod 600 "${ADDON_OPTIONS}"

else
    current_user_agent=$(jq -r '.user_agent // ""' "${ADDON_OPTIONS}")

    if [ "${current_user_agent}" != "${user_agent}" ]; then
        bashio::log.debug "Updating User-Agent in pluggie.json"
        temp_file=$(mktemp)

        jq --arg user_agent "${user_agent}" \
           '.user_agent = $user_agent' \
           "${ADDON_OPTIONS}" > "${temp_file}" && mv "${temp_file}" "${ADDON_OPTIONS}"
    fi
fi

if ! bashio::fs.directory_exists "${PLUGGIE_DIR}/wireguard"; then
    mkdir -p ${PLUGGIE_DIR}/wireguard ||
        bashio::exit.nok "Could not create wireguard storage folder!"
fi

# Local API Status
if ! bashio::fs.directory_exists '/var/lib/wireguard'; then
    mkdir -p /var/lib/wireguard \
        || bashio::exit.nok "Could not create status API storage folder!"
fi

access_key=$(bashio::config 'configuration.access_key')
if [ "${access_key}" = "XXXXX" ] || [ -z "${access_key}" ]; then
    bashio::log.warning "Default Access Key is set. Please configure your Access Key in admin interface."
    echo "invalid_key" > "/etc/pluggie.state"
fi

# Create nginx configuration directory
if [ ! -d "/etc/nginx/http.d" ]; then
    mkdir -p "/etc/nginx/http.d"
fi

PLUGGIE_HTTP_PORT=$(bashio::config 'pluggie_config.http_port' '54001')

# One-time: the old Let's Encrypt form default becomes the Pluggie default
LOG_LEVEL="${log_level}" /usr/local/bin/le_settings.py migrate >/dev/null \
    || bashio::log.warning "Let's Encrypt settings migration failed"

# TLS protocols (TLS 1.2 can be turned off in the admin interface)
if ! LOG_LEVEL="${log_level}" /usr/local/bin/tls_settings.py render >/dev/null; then
    bashio::log.warning "Could not read the TLS 1.2 setting, TLS 1.2 stays allowed"
    echo "ssl_protocols TLSv1.2 TLSv1.3;" > /etc/nginx/pluggie-tls.conf
fi

# Check if brotli module is available
BROTLI_AVAILABLE=false
if [ -f "/usr/lib/nginx/modules/ngx_http_brotli_filter_module.so" ]; then
    BROTLI_AVAILABLE=true
    bashio::log.debug "Brotli module detected, enabling compression"
fi

# /etc/nginx/nginx.conf
cat <<EOF > "/etc/nginx/nginx.conf"
user nginx;
worker_processes auto;
pcre_jit on;
error_log /dev/null;
include /etc/nginx/modules/*.conf;
events {
    worker_connections 1024;
}
http {
    include /etc/nginx/mime.types;
    default_type application/octet-stream;
    server_tokens off;
    client_max_body_size 1m;
    sendfile on;
    tcp_nopush on;

    # SSL settings; ssl_protocols from tls_settings.py (TLS 1.2 setting)
    include /etc/nginx/pluggie-tls.conf;
    ssl_ecdh_curve X25519MLKEM768/X25519:prime256v1:secp384r1;
    ssl_prefer_server_ciphers on;
    ssl_session_cache shared:SSL:2m;
    ssl_session_timeout 1h;
    ssl_session_tickets off;

    # Gzip compression (fallback)
    gzip on;
    gzip_vary on;
    gzip_proxied any;
    gzip_comp_level 5;
    gzip_min_length 256;
    gzip_types
        text/plain
        text/css
        text/xml
        text/javascript
        application/javascript
        application/json
        application/xml
        application/xml+rss
        image/svg+xml;

EOF

# Add brotli compression if available
if [ "${BROTLI_AVAILABLE}" = true ]; then
    cat <<EOF >> "/etc/nginx/nginx.conf"
    # Brotli compression (primary)
    brotli on;
    brotli_comp_level 5;
    brotli_min_length 256;
    brotli_types
        text/plain
        text/css
        text/xml
        text/javascript
        application/javascript
        application/json
        application/xml
        application/xml+rss
        image/svg+xml;

EOF
fi

cat <<EOF >> "/etc/nginx/nginx.conf"
    # Must precede the first map; mTLS map keys (SUCCESS:<sha1>) exceed the 64-byte default
    map_hash_bucket_size 128;

    map \$http_upgrade \$connection_upgrade {
        default upgrade;
        '' close;
    }

    log_format main '\$remote_addr - \$remote_user [\$time_local] "\$request" '
            '\$status \$body_bytes_sent "\$http_referer" '
            '"\$http_user_agent" "\$http_x_forwarded_for"';
    access_log off;

    include /etc/nginx/http.d/*.conf;
}
EOF

# HA edition: admin interface only for the ingress proxy and loopback
admin_access=""
if [ "${is_ha_environment}" = true ]; then
    admin_access="include /etc/nginx/pluggie-admin-ha.conf;"
fi

# /etc/nginx/http.d/default.conf
cat <<EOF > "/etc/nginx/http.d/default.conf"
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

# Pluggie Admin Interface
server {
    listen 8099 default_server;
    root /usr/local/www;
    index index.html;
    ${admin_access}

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

# Check nginx running
if pgrep nginx &>/dev/null; then
    # Reload nginx
    bashio::log.debug "Nginx is running, performing configuration reload"
    nginx -s reload
else
    # Start nginx
    bashio::log.debug "Starting nginx with new configuration"
    nginx -c /etc/nginx/nginx.conf
fi

api_connected=0

bashio::log.debug "api_connected: ${api_connected}"

while [ ${api_connected} -eq 0 ]; do
    bashio::log.debug "Connecting to Pluggie API..."
    if /usr/local/bin/get_config.py; then
        # Check tunnel state
        if [ -f "/etc/pluggie.state" ] && [ "$(cat /etc/pluggie.state)" = "disabled" ]; then
            bashio::log.warning "Tunnel is disabled. Will check again in 60 seconds..."
            sleep 60
        elif [ -f "/etc/pluggie.state" ] && [ "$(cat /etc/pluggie.state)" = "connectivity_issue" ]; then
            # If we have connectivity issues but we also have existing configuration
            # just carry on as there are no issues
            bashio::log.warning "Connectivity issues detected, but continuing with existing configuration."
            api_connected=1
            bashio::log.debug "Using existing configuration due to connectivity issues."
        else
            api_connected=1
            bashio::log.debug "Configuration written successfully."
        fi
    else
        ret=$?
        if [ $ret -eq 1 ]; then
            current_state=""
            if [ -f "/etc/pluggie.state" ]; then
                current_state=$(cat /etc/pluggie.state)
            fi

            if [ "${current_state}" = "connectivity_issue" ]; then
                # API unreachable but we have existing WG configuration
                bashio::log.warning "Connectivity issues detected, continuing with existing configuration."
                api_connected=1

            elif [ "${current_state}" = "no_connection" ]; then
                # API unreachable and no existing WG configuration — just retry
                bashio::log.warning "Cannot reach API server and no existing configuration. Retrying in 30 seconds..."
                sleep 30

            elif [ "${current_state}" = "endpoint_unreachable" ]; then
                # API works but Pluggie endpoint is down, no existing WG config — retry
                bashio::log.warning "Pluggie endpoint unreachable and no existing configuration. Retrying in 30 seconds..."
                sleep 30

            elif [ "${current_state}" = "invalid_key" ]; then
                # Truly invalid access key (confirmed by API server with 401)
                # Remove obsolete tunnel configuration from pluggie.json
                temp_file=$(mktemp)
                jq '.pluggie_config = (.pluggie_config // {}) |
                    del(.pluggie_config.interface1) |
                    del(.pluggie_config.hostname) |
                    del(.pluggie_config.email) |
                    del(.pluggie_config.keyfile) |
                    del(.pluggie_config.certfile) |
                    del(.pluggie_config.http_port) |
                    del(.pluggie_config.https_port) |
                    del(.pluggie_config.https_proxy_port) |
                    del(.pluggie_config.endpoint1_short) |
                    del(.pluggie_config.endpoint1_ip) |
                    del(.pluggie_config.endpoint1_ip_int)' /data/pluggie.json > "${temp_file}" && mv "${temp_file}" /data/pluggie.json

                api_connected=1
                bashio::log.warning "Invalid Access Key. Please check settings in web interface."

            else
                # Unknown state — treat as connectivity problem, retry
                bashio::log.warning "get_config.py failed (state: '${current_state}'). Retrying in 30 seconds..."
                sleep 30
            fi
        fi
    fi
done
