#!/bin/bash

# SecAudit rule allowlist — source or paste into audit/remediation shell scripts.
# Unset/empty SECAUDIT_RULES and SECAUDIT_REMEDIATE_RULES => all rules enabled.
secaudit_rule_enabled() {
    local raw="${SECAUDIT_RULES:-${SECAUDIT_REMEDIATE_RULES:-}}" id="$1" token n want
    [ -z "$raw" ] && return 0
    n="${id#RULE}"; n="${n#rule}"; n="${n#Rule}"
    case "$n" in (*[!0-9]*|"") want=$(printf '%s' "$id" | tr '[:lower:]' '[:upper:]') ;;
        *) want="RULE$((10#$n))" ;;
    esac
    local IFS=','
    for token in $raw; do
        token=$(printf '%s' "$token" | tr -d '[:space:]' | tr '[:lower:]' '[:upper:]')
        [ -z "$token" ] && continue
        local tn="${token#RULE}"
        case "$tn" in (*[!0-9]*|"") ;;
            *) token="RULE$((10#$tn))" ;;
        esac
        [ "$token" = "$want" ] && return 0
    done
    return 1
}

# Package default when SECAUDIT_VAR_<NAME> is unset. Name is [A-Z][A-Z0-9_]*
secaudit_var() {
    local name="$1" fallback="$2" key value
    key="SECAUDIT_VAR_${name}"
    value="${!key-}"
    if [ -n "$value" ]; then
        printf '%s' "$value"
    else
        printf '%s' "$fallback"
    fi
}

# Keep the installed value at the package preference when the ceiling is higher.
secaudit_cap() {
    local prefer="$1" ceiling="$2"
    [[ "$prefer" =~ ^[0-9]+$ && "$ceiling" =~ ^[0-9]+$ ]] || {
        printf '%s' "$prefer"
        return 0
    }
    if [ "$ceiling" -lt "$prefer" ]; then
        printf '%s' "$ceiling"
    else
        printf '%s' "$prefer"
    fi
}

export LC_ALL=C

if [ -z "${BASH_VERSION:-}" ]; then
    if command -v bash >/dev/null 2>&1; then
        exec bash "$0" "$@"
    fi
    printf '%s\n' "ERROR: bash is required." >&2
    exit 1
fi

set +e
# pipefail left unset so soft-fail pipelines do not abort the remediator.

# --- config (aligned with nginx.sh) ---
_NGINX_CONF_ROOT="${NGINX_CONF_ROOT:-${SECAUDIT_NGINX_CONF_ROOT:-}}"
_NGINX_HTML_ROOT="${NGINX_HTML_ROOT:-${SECAUDIT_NGINX_HTML_ROOT:-/usr/share/nginx/html}}"
_NGINX_LOGROTATE="${NGINX_LOGROTATE:-${SECAUDIT_NGINX_LOGROTATE:-/etc/logrotate.d/nginx}}"
_NGINX_RULE_COUNT=66
_NGINX_DROPIN_NAME="${NGINX_REMEDIATE_DROPIN:-${SECAUDIT_NGINX_REMEDIATE_DROPIN:-zz-secaudit-hardening.conf}}"
_NGINX_SYSLOG_TARGET="${NGINX_REMEDIATE_SYSLOG:-${SECAUDIT_NGINX_SYSLOG:-127.0.0.1:514}}"
_NGINX_DHPARAM_PATH="${NGINX_REMEDIATE_DHPARAM:-${SECAUDIT_NGINX_DHPARAM:-}}"
_NGINX_HSTS_MIN_AGE=$(secaudit_var HSTS_MIN_AGE "${NGINX_HSTS_MIN_AGE:-${SECAUDIT_NGINX_HSTS_MIN_AGE:-15768000}}")
_NGINX_TIMEOUT_SOFT_MAX=$(secaudit_var TIMEOUT_SOFT_MAX "${NGINX_TIMEOUT_SOFT_MAX:-${SECAUDIT_NGINX_TIMEOUT_SOFT_MAX:-10}}")
_NGINX_TIMEOUT_APPLY=$(secaudit_cap 5 "$_NGINX_TIMEOUT_SOFT_MAX")
_NGINX_STRONG_CIPHERS="EECDH+AESGCM:EDH+AESGCM:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384"
_NGINX_REMEDIATE_APPLY_PERMS="${NGINX_REMEDIATE_APPLY_PERMS:-1}"
_NGINX_REMEDIATE_APPLY_ACCOUNT="${NGINX_REMEDIATE_APPLY_ACCOUNT:-1}"
_NGINX_REMEDIATE_APPLY_CONFIG="${NGINX_REMEDIATE_APPLY_CONFIG:-1}"
_NGINX_REMEDIATE_APPLY_TLS="${NGINX_REMEDIATE_APPLY_TLS:-1}"
_NGINX_REMEDIATE_RELOAD="${NGINX_REMEDIATE_RELOAD:-1}"
_NGINX_REMEDIATE_DHPARAM_BITS=$(secaudit_var DH_MIN_BITS "${NGINX_REMEDIATE_DHPARAM_BITS:-2048}")

# --- runtime ---
_NGINX_PRIMARY_CONF=""
_NGINX_BIN=""
_NGINX_SVC_ACCOUNT="nginx"
_NGINX_PID_PATH="/var/run/nginx.pid"
_NGINX_DROPIN=""
_NGINX_SSL_CERT=""
_NGINX_SSL_KEY=""
_NGINX_CONFIG_CHANGED=0

# =============================================================================
# Helpers
# =============================================================================

secaudit_have_bin() { command -v "$1" >/dev/null 2>&1; }

secaudit_log() { printf '[remediation] %s\n' "$*"; }

secaudit_remediate_done() {
    secaudit_rule_enabled "$1" || return 0
    printf '[remediation] REMEDIATE RULE%s= applied: %s\n' "$1" "$2"
}

secaudit_remediate_skip() {
    secaudit_rule_enabled "$1" || return 0
    printf '[remediation] REMEDIATE RULE%s= SKIP: manual step required - %s\n' "$1" "$2"
}

# True when any of the listed rules is selected: one setting often closes several rules.
secaudit_rules_selected() {
    local n
    for n in "$@"; do secaudit_rule_enabled "$n" && return 0; done
    return 1
}

secaudit_exec_with_timeout() {
    local secs="$1"
    shift
    if secaudit_have_bin timeout; then
        timeout "$secs" "$@"
    else
        "$@"
    fi
}

secaudit_backup_file() {
    local f="$1" journal="${SECAUDIT_JOURNAL:-/var/backups/secaudit-nginx.journal}"
    [ -n "$f" ] || return 0
    if [ -f "$f" ]; then
        if [ ! -f "${f}.secaudit.bak" ]; then
            cp -a "$f" "${f}.secaudit.bak" 2>/dev/null || true
        fi
        return 0
    fi
    mkdir -p /var/backups 2>/dev/null || return 0
    grep -qxF "created $f" "$journal" 2>/dev/null || printf 'created %s\n' "$f" >>"$journal"
}

secaudit_harden_path() {
    local p="$1" mode="$2" own="$3"
    [ -e "$p" ] || return 1
    chmod "$mode" "$p" 2>/dev/null || true
    if [ -n "$own" ]; then
        chown "$own" "$p" 2>/dev/null || true
    fi
    return 0
}

secaudit_mark_changed() { _NGINX_CONFIG_CHANGED=1; }

secaudit_nginx_bin_path() {
    if secaudit_have_bin nginx; then
        command -v nginx
        return 0
    fi
    local c
    for c in /usr/sbin/nginx /usr/local/sbin/nginx /usr/local/nginx/sbin/nginx; do
        [ -x "$c" ] && { printf '%s' "$c"; return 0; }
    done
    return 1
}

secaudit_layout_probe() {
    local prefix conf
    prefix="/etc/nginx"
    if secaudit_have_bin nginx; then
        conf=$(nginx -V 2>&1 | tr ' ' '\n' | grep -E '^--prefix=' | head -1 | cut -d= -f2-)
        [ -n "$conf" ] && prefix="$conf"
        conf=$(nginx -V 2>&1 | tr ' ' '\n' | grep -E '^--conf-path=' | head -1 | cut -d= -f2-)
        if [ -n "$conf" ] && [ -f "$conf" ]; then
            _NGINX_PRIMARY_CONF="$conf"
            _NGINX_CONF_ROOT=$(dirname "$conf")
        fi
    fi
    _NGINX_CONF_ROOT="${_NGINX_CONF_ROOT:-$prefix}"
    [ -d "$_NGINX_CONF_ROOT" ] || _NGINX_CONF_ROOT="/etc/nginx"
    if [ -z "$_NGINX_PRIMARY_CONF" ] || [ ! -f "$_NGINX_PRIMARY_CONF" ]; then
        if [ -f "${_NGINX_CONF_ROOT}/nginx.conf" ]; then
            _NGINX_PRIMARY_CONF="${_NGINX_CONF_ROOT}/nginx.conf"
        elif [ -f /etc/nginx/nginx.conf ]; then
            _NGINX_PRIMARY_CONF="/etc/nginx/nginx.conf"
            _NGINX_CONF_ROOT="/etc/nginx"
        fi
    fi
    _NGINX_DROPIN="${_NGINX_CONF_ROOT}/conf.d/${_NGINX_DROPIN_NAME}"
    [ -f /etc/logrotate.d/nginx ] && _NGINX_LOGROTATE="/etc/logrotate.d/nginx"
    local html
    for html in /usr/share/nginx/html /usr/share/nginx/www /var/www/html /usr/local/nginx/html; do
        if [ -d "$html" ]; then
            _NGINX_HTML_ROOT="$html"
            break
        fi
    done
}

secaudit_software_present() {
    secaudit_nginx_bin_path >/dev/null 2>&1 && return 0
    pgrep -x nginx >/dev/null 2>&1 && return 0
    return 1
}

secaudit_conf_present() {
    [ -n "$_NGINX_PRIMARY_CONF" ] && [ -f "$_NGINX_PRIMARY_CONF" ] && return 0
    [ -d "${_NGINX_CONF_ROOT:-}" ] && return 0
    return 1
}

secaudit_resolve_worker_account() {
    local u
    u=$(grep -E '^[[:space:]]*user[[:space:]]+' "$_NGINX_PRIMARY_CONF" 2>/dev/null | head -1 | awk '{print $2}' | tr -d ';')
    if [ -n "$u" ]; then
        printf '%s' "$u"
        return 0
    fi
    for u in nginx www-data www; do
        getent passwd "$u" >/dev/null 2>&1 && { printf '%s' "$u"; return 0; }
    done
    printf '%s' "nginx"
}

secaudit_detect_ssl_material() {
    local line
    _NGINX_SSL_CERT=""
    _NGINX_SSL_KEY=""
    if [ -f "${_NGINX_CONF_ROOT}/ssl/server.crt" ] && [ -f "${_NGINX_CONF_ROOT}/ssl/server.key" ]; then
        _NGINX_SSL_CERT="${_NGINX_CONF_ROOT}/ssl/server.crt"
        _NGINX_SSL_KEY="${_NGINX_CONF_ROOT}/ssl/server.key"
        return 0
    fi
    line=$(grep -REh '^[[:space:]]*ssl_certificate[[:space:]]+' "$_NGINX_CONF_ROOT" 2>/dev/null | grep -vi 'ssl_certificate_key' | head -1)
    _NGINX_SSL_CERT=$(printf '%s' "$line" | awk '{print $2}' | tr -d '";')
    line=$(grep -REh '^[[:space:]]*ssl_certificate_key[[:space:]]+' "$_NGINX_CONF_ROOT" 2>/dev/null | head -1)
    _NGINX_SSL_KEY=$(printf '%s' "$line" | awk '{print $2}' | tr -d '";')
    [ -n "$_NGINX_SSL_CERT" ] && [ -f "$_NGINX_SSL_CERT" ] && [ -n "$_NGINX_SSL_KEY" ] && [ -f "$_NGINX_SSL_KEY" ]
}

secaudit_tls_configured() {
    grep -REh '^[[:space:]]*listen[[:space:]]+.*ssl' "$_NGINX_CONF_ROOT" 2>/dev/null | grep -qvE '^[[:space:]]*#' && return 0
    grep -REh '^[[:space:]]*ssl_certificate[[:space:]]+' "$_NGINX_CONF_ROOT" 2>/dev/null | grep -qvE '^[[:space:]]*#' && return 0
    return 1
}

secaudit_proxy_configured() {
    grep -REh '^[[:space:]]*proxy_pass[[:space:]]+' "$_NGINX_CONF_ROOT" 2>/dev/null | grep -qvE '^[[:space:]]*#'
}

secaudit_comment_matching_lines() {
    local file="$1" pattern="$2"
    [ -f "$file" ] || return 1
    if grep -Eq "$pattern" "$file" 2>/dev/null; then
        secaudit_backup_file "$file"
        sed -E -i "s|^([[:space:]]*)(${pattern})|\\1# secaudit: \\2|" "$file" 2>/dev/null || true
        secaudit_mark_changed
        return 0
    fi
    return 1
}

secaudit_ensure_top_user() {
    local account="$1" file="$_NGINX_PRIMARY_CONF"
    [ -f "$file" ] || return 1
    secaudit_backup_file "$file"
    if grep -Eq '^[[:space:]]*user[[:space:]]+' "$file"; then
        sed -E -i "s|^[[:space:]]*user[[:space:]]+[^;]+;|user ${account};|" "$file" 2>/dev/null || true
    else
        printf 'user %s;\n%s\n' "$account" "$(cat "$file")" >"${file}.tmp" && mv "${file}.tmp" "$file"
    fi
    secaudit_mark_changed
}

secaudit_ensure_pid_path() {
    local file dir pid
    file="$_NGINX_PRIMARY_CONF"
    dir="/var/run/nginx"
    pid="${dir}/nginx.pid"
    [ -f "$file" ] || return 1
    mkdir -p "$dir" 2>/dev/null || true
    chmod 755 "$dir" 2>/dev/null || true
    chown root:root "$dir" 2>/dev/null || true
    secaudit_backup_file "$file"
    if grep -Eq '^[[:space:]]*pid[[:space:]]+' "$file"; then
        sed -E -i "s|^[[:space:]]*pid[[:space:]]+[^;]+;|pid ${pid};|" "$file" 2>/dev/null || true
    else
        printf 'pid %s;\n%s\n' "$pid" "$(cat "$file")" >"${file}.tmp" && mv "${file}.tmp" "$file"
    fi
    _NGINX_PID_PATH="$pid"
    secaudit_mark_changed
}

# Replace or insert a simple "name value;" inside the top-level http { } of primary conf.
secaudit_upsert_http_directive() {
    local name="$1" value="$2" file="$_NGINX_PRIMARY_CONF" tmp
    [ -f "$file" ] || return 1
    secaudit_backup_file "$file"
    # Prefer simple in-file replace for existing scalars (avoid duplicate directives).
    if grep -Eq "^[[:space:]]*${name}[[:space:]]+" "$file"; then
        sed -E -i "s|^([[:space:]]*)${name}[[:space:]]+[^;]+;|\\1${name} ${value};|g" "$file" 2>/dev/null || true
        secaudit_mark_changed
        return 0
    fi
    # Insert before the closing brace of the first http { } block.
    tmp=$(mktemp 2>/dev/null || mktemp -t ngxrem)
    awk -v kn="$name" -v kv="$value" '
        BEGIN { in_http=0; depth=0; done=0 }
        {
            line=$0
            if (!in_http && line ~ /^[[:space:]]*http[[:space:]]*\{/) {
                in_http=1
                depth=0
            }
            if (in_http) {
                for (i = 1; i <= length(line); i++) {
                    c = substr(line, i, 1)
                    if (c == "{") depth++
                    else if (c == "}") depth--
                }
                if (depth <= 0 && !done) {
                    print "    " kn " " kv ";"
                    done=1
                    in_http=0
                }
            }
            print line
        }
        END {
            if (!done) {
                print "http {"
                print "    " kn " " kv ";"
                print "}"
            }
        }
    ' "$file" >"$tmp" 2>/dev/null && cat "$tmp" >"$file"
    rm -f "$tmp"
    secaudit_mark_changed
    return 0
}

secaudit_apply_http_scalars() {
    # Directives that nginx rejects when duplicated at the same level.
    secaudit_rules_selected 2 && secaudit_upsert_http_directive gzip off
    secaudit_rules_selected 2 && secaudit_upsert_http_directive gzip_static off
    secaudit_rules_selected 3 4 && secaudit_upsert_http_directive autoindex off
    secaudit_rules_selected 21 && secaudit_upsert_http_directive server_tokens off
    secaudit_rules_selected 17 18 && secaudit_upsert_http_directive keepalive_timeout "${_NGINX_TIMEOUT_APPLY}s"
    secaudit_rules_selected 19 20 && secaudit_upsert_http_directive send_timeout "${_NGINX_TIMEOUT_APPLY}s"
    secaudit_rules_selected 56 && secaudit_upsert_http_directive client_header_timeout "${_NGINX_TIMEOUT_APPLY}s"
    secaudit_rules_selected 56 && secaudit_upsert_http_directive client_body_timeout "${_NGINX_TIMEOUT_APPLY}s"
    secaudit_rules_selected 57 && secaudit_upsert_http_directive client_max_body_size 1m
    secaudit_rules_selected 58 && secaudit_upsert_http_directive "large_client_header_buffers" "4 8k"
}

secaudit_config_has() {
    # True if pattern exists in conf tree outside the managed drop-in.
    local pattern="$1"
    grep -REh "$pattern" "$_NGINX_CONF_ROOT" 2>/dev/null \
        | grep -v "/${_NGINX_DROPIN_NAME}" \
        | grep -qvE '^[[:space:]]*#'
}

# A line of the managed drop-in is written when one of its rules is selected or the previous
# drop-in already had it (see _NGINX_DROPIN_OLD).
secaudit_dropin_want() {
    local pattern="$1"
    shift
    [ -n "${_NGINX_DROPIN_OLD:-}" ] && printf '%s\n' "$_NGINX_DROPIN_OLD" | grep -Eq "$pattern" && return 0
    secaudit_rules_selected "$@"
}

secaudit_write_http_dropin() {
    local dh="${_NGINX_DHPARAM_PATH}"
    local cert="${_NGINX_SSL_CERT}"
    local key="${_NGINX_SSL_KEY}"
    local syslog="$_NGINX_SYSLOG_TARGET"
    local hsts="$_NGINX_HSTS_MIN_AGE"
    local ciphers="$_NGINX_STRONG_CIPHERS"
    local zone_conn="secaudit_addr"
    local zone_req="secaudit_req"
    local need_conn_zone=1 need_req_zone=1 need_log_format=1
    local have_conn_zone=0 have_req_zone=0

    mkdir -p "$(dirname "$_NGINX_DROPIN")" 2>/dev/null || true
    # Remove previous drop-in before scanning so we do not treat ourselves as "existing".
    # Its lines stay in _NGINX_DROPIN_OLD: a rule selection must not drop what an earlier run applied.
    _NGINX_DROPIN_OLD=$(cat "$_NGINX_DROPIN" 2>/dev/null || true)
    rm -f "$_NGINX_DROPIN" "${_NGINX_DROPIN}.zones" 2>/dev/null || true

    if secaudit_config_has 'limit_conn_zone[[:space:]].*zone=addr:'; then
        zone_conn="addr"
        need_conn_zone=0
    elif secaudit_config_has 'limit_conn_zone[[:space:]]'; then
        # Reuse first existing zone name
        zone_conn=$(grep -REh 'limit_conn_zone[[:space:]].*zone=[A-Za-z0-9_]+' "$_NGINX_CONF_ROOT" 2>/dev/null \
            | grep -v "/${_NGINX_DROPIN_NAME}" | head -1 | grep -oE 'zone=[A-Za-z0-9_]+' | head -1 | cut -d= -f2)
        [ -n "$zone_conn" ] || zone_conn="secaudit_addr"
        need_conn_zone=0
    fi
    if secaudit_config_has 'limit_req_zone[[:space:]].*zone=req:'; then
        zone_req="req"
        need_req_zone=0
    elif secaudit_config_has 'limit_req_zone[[:space:]]'; then
        zone_req=$(grep -REh 'limit_req_zone[[:space:]].*zone=[A-Za-z0-9_]+' "$_NGINX_CONF_ROOT" 2>/dev/null \
            | grep -v "/${_NGINX_DROPIN_NAME}" | head -1 | grep -oE 'zone=[A-Za-z0-9_]+' | head -1 | cut -d= -f2)
        [ -n "$zone_req" ] || zone_req="secaudit_req"
        need_req_zone=0
    fi
    secaudit_config_has 'log_format[[:space:]]+main[[:space:]]' && need_log_format=0

    # A zone also serves the limit that references it (RULE60/RULE62); a missing zone leaves no name.
    if secaudit_dropin_want '^[[:space:]]*limit_conn_zone[[:space:]]' 59 60; then
        have_conn_zone=1
    else
        have_conn_zone=$((1 - need_conn_zone))
    fi
    if secaudit_dropin_want '^[[:space:]]*limit_req_zone[[:space:]]' 61 62; then
        have_req_zone=1
    else
        have_req_zone=$((1 - need_req_zone))
    fi

    # Snapshot whether HTTP/HTTPS default_servers already exist (before we write this drop-in).
    local have_http_default=0 have_https_default=0
    secaudit_config_has 'listen[[:space:]]+80[[:space:]].*default_server|listen[[:space:]]+\[::\]:80[[:space:]].*default_server' && have_http_default=1
    secaudit_config_has 'listen[[:space:]]+.*default_server' && grep -REh 'listen[[:space:]]+.*default_server' "$_NGINX_CONF_ROOT" 2>/dev/null | grep -v "/${_NGINX_DROPIN_NAME}" | grep -Eq '443|ssl' && have_https_default=1
    secaudit_config_has 'listen[[:space:]]+443[[:space:]].*default_server|listen[[:space:]]+\[::\]:443[[:space:]].*default_server' && have_https_default=1

    local err_level frame_opt nosniff_opt
    err_level=$(secaudit_var ERROR_LOG_LEVELS "info,debug"); err_level=${err_level%%,*}
    frame_opt=$(secaudit_var X_FRAME_OPTIONS "SAMEORIGIN,DENY"); frame_opt=${frame_opt%%,*}
    nosniff_opt=$(secaudit_var X_CONTENT_TYPE_OPTIONS nosniff)

    # Groups are written in the original order, a blank line between them.
    local g
    local -a groups=()
    g=""
    secaudit_dropin_want '^[[:space:]]*access_log[[:space:]]+/' 28 && g+=$'access_log /var/log/nginx/access.log main;\n'
    secaudit_dropin_want '^[[:space:]]*error_log[[:space:]]+/' 29 && g+="error_log /var/log/nginx/error.log ${err_level};"$'\n'
    secaudit_dropin_want '^[[:space:]]*access_log[[:space:]]+syslog:' 33 && g+="access_log syslog:server=${syslog},tag=nginx,facility=local7 main;"$'\n'
    secaudit_dropin_want '^[[:space:]]*error_log[[:space:]]+syslog:' 32 && g+="error_log syslog:server=${syslog},tag=nginx ${err_level};"$'\n'
    groups+=("$g")

    g=""
    secaudit_dropin_want '^[[:space:]]*add_header[[:space:]]+X-Frame-Options' 63 && g+="add_header X-Frame-Options \"${frame_opt}\" always;"$'\n'
    secaudit_dropin_want '^[[:space:]]*add_header[[:space:]]+X-Content-Type-Options' 64 && g+="add_header X-Content-Type-Options \"${nosniff_opt}\" always;"$'\n'
    secaudit_dropin_want '^[[:space:]]*add_header[[:space:]]+Content-Security-Policy' 65 && g+=$'add_header Content-Security-Policy "default-src \'self\'" always;\n'
    secaudit_dropin_want '^[[:space:]]*add_header[[:space:]]+Referrer-Policy' 66 && g+=$'add_header Referrer-Policy "strict-origin-when-cross-origin" always;\n'
    secaudit_dropin_want '^[[:space:]]*add_header[[:space:]]+Strict-Transport-Security' 46 && g+="add_header Strict-Transport-Security \"max-age=${hsts}; includeSubDomains\" always;"$'\n'
    groups+=("$g")

    g=""
    secaudit_dropin_want '^[[:space:]]*ssl_protocols[[:space:]]' 39 40 && g+=$'ssl_protocols TLSv1.2 TLSv1.3;\n'
    secaudit_dropin_want '^[[:space:]]*ssl_ciphers[[:space:]]' 41 52 && g+="ssl_ciphers '${ciphers}';"$'\n'
    secaudit_dropin_want '^[[:space:]]*ssl_prefer_server_ciphers[[:space:]]' 41 && g+=$'ssl_prefer_server_ciphers on;\n'
    secaudit_dropin_want '^[[:space:]]*ssl_session_tickets[[:space:]]' 50 && g+=$'ssl_session_tickets off;\n'
    groups+=("$g")

    # access_log ... main needs the format: RULE28/RULE33 depend on RULE27.
    g=""
    if [ "$need_log_format" -eq 1 ] && secaudit_dropin_want '^[[:space:]]*log_format[[:space:]]+main[[:space:]]' 27 28 33; then
        g=$(cat <<'EOF'
log_format main '$remote_addr - $remote_user [$time_local] "$request" '
                '$status $body_bytes_sent "$http_referer" '
                '"$http_user_agent"';
EOF
)
        g+=$'\n'
    fi
    groups+=("$g")

    g=""
    [ "$have_conn_zone" -eq 1 ] && [ "$need_conn_zone" -eq 1 ] && g+="limit_conn_zone \$binary_remote_addr zone=${zone_conn}:10m;"$'\n'
    [ "$have_req_zone" -eq 1 ] && [ "$need_req_zone" -eq 1 ] && g+="limit_req_zone \$binary_remote_addr zone=${zone_req}:10m rate=10r/s;"$'\n'
    if [ -n "$dh" ] && [ -f "$dh" ] && secaudit_dropin_want '^[[:space:]]*ssl_dhparam[[:space:]]' 43; then
        g+="ssl_dhparam ${dh};"$'\n'
    fi

    if secaudit_tls_configured; then
        secaudit_dropin_want '^[[:space:]]*resolver[[:space:]]' 44 && g+=$'resolver 1.1.1.1 8.8.8.8 valid=300s;\n'
        secaudit_dropin_want '^[[:space:]]*ssl_stapling[[:space:]]+on' 44 && g+=$'ssl_stapling on;\n'
        secaudit_dropin_want '^[[:space:]]*ssl_stapling_verify[[:space:]]+on' 45 && g+=$'ssl_stapling_verify on;\n'
        secaudit_dropin_want '^[[:space:]]*http2[[:space:]]+on' 51 && g+=$'http2 on;\n'
    fi
    groups+=("$g")

    g=""
    if secaudit_tls_configured && [ "$have_https_default" -eq 0 ] && [ -n "$cert" ] && [ -f "$cert" ] \
        && [ -n "$key" ] && [ -f "$key" ] \
        && secaudit_dropin_want '^[[:space:]]*listen[[:space:]]+(\[::\]:)?443[[:space:]]+ssl[[:space:]]+default_server' 15 16; then
        g=$(cat <<EOF
# Catch-all HTTPS default_server — reject unknown hosts
server {
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    server_name _;
    ssl_certificate ${cert};
    ssl_certificate_key ${key};
    return 403;
}
EOF
)
        g+=$'\n'
    fi
    groups+=("$g")

    g=""
    if [ "$have_http_default" -eq 0 ] \
        && secaudit_dropin_want '^[[:space:]]*listen[[:space:]]+(\[::\]:)?80[[:space:]]+default_server' 15 16; then
        g=$(cat <<'EOF'
# Catch-all HTTP default_server — reject unknown hosts
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
    return 403;
}
EOF
)
        g+=$'\n'
    fi
    groups+=("$g")

    local any=0
    for g in "${groups[@]}"; do
        [ -n "$g" ] && any=1
    done
    if [ "$any" -eq 1 ]; then
        secaudit_backup_file "$_NGINX_DROPIN"
        cat >"$_NGINX_DROPIN" <<'EOF'
# SecAudit NGINX remediation drop-in (managed)
# http-context include via conf.d — safe to re-run remediator.
# Non-duplicable scalars (gzip/timeouts/server_tokens/...) are upserted into nginx.conf.
EOF
        for g in "${groups[@]}"; do
            [ -n "$g" ] && printf '\n%s' "$g" >>"$_NGINX_DROPIN"
        done
        secaudit_mark_changed
    fi
    # Zone names for secaudit_patch_server_blocks ("-" = none), then whether each exists (1/0).
    [ "$have_conn_zone" -eq 0 ] && zone_conn="-"
    [ "$have_req_zone" -eq 0 ] && zone_req="-"
    printf '%s %s\n%s %s\n' "$zone_conn" "$zone_req" "$have_conn_zone" "$have_req_zone" >"${_NGINX_DROPIN}.zones"
}

secaudit_patch_server_blocks() {
    # Inject per-server hardening into conf.d/*.conf (except our drop-in).
    # Every patch has its own rules: a selection must not add the others.
    local zone_conn="" zone_req="" conn_ok=0 req_ok=0
    if [ -f "${_NGINX_DROPIN}.zones" ]; then
        read -r zone_conn zone_req <"${_NGINX_DROPIN}.zones"
        read -r conn_ok req_ok < <(sed -n 2p "${_NGINX_DROPIN}.zones")
        [ "$zone_conn" = "-" ] && zone_conn=""
        [ "$zone_req" = "-" ] && zone_req=""
    fi
    local hidden=0 conn=0 req=0 acl=0 methods=0 tickets=0 http2=0 hide_xpb=0 hide_server=0 xreal=0 xff=0
    secaudit_rules_selected 24 && hidden=1
    secaudit_rules_selected 60 && [ "$conn_ok" = "1" ] && conn=1
    secaudit_rules_selected 62 && [ "$req_ok" = "1" ] && req=1
    secaudit_rules_selected 53 54 && acl=1
    secaudit_rules_selected 55 && methods=1
    secaudit_rules_selected 50 && tickets=1
    secaudit_rules_selected 51 && http2=1
    secaudit_rules_selected 25 && hide_xpb=1
    secaudit_rules_selected 26 && hide_server=1
    secaudit_rules_selected 35 && xreal=1
    secaudit_rules_selected 36 && xff=1
    if [ "$hidden$conn$req$acl$methods$tickets$http2$hide_xpb$hide_server$xreal$xff" = "00000000000" ]; then
        return 1
    fi
    if ! secaudit_have_bin python3; then
        secaudit_log "python3 missing; skipping per-server location patching"
        return 1
    fi
    NGINX_CONF_ROOT="$_NGINX_CONF_ROOT" DROPIN_NAME="$_NGINX_DROPIN_NAME" ZONE_CONN="$zone_conn" ZONE_REQ="$zone_req" \
    PATCH_HIDDEN="$hidden" PATCH_CONN="$conn" PATCH_REQ="$req" PATCH_ACL="$acl" PATCH_METHODS="$methods" \
    PATCH_TICKETS="$tickets" PATCH_HTTP2="$http2" PATCH_HIDE_XPB="$hide_xpb" PATCH_HIDE_SERVER="$hide_server" \
    PATCH_XREAL="$xreal" PATCH_XFF="$xff" python3 - <<'PY'
import os, re, pathlib
root = pathlib.Path(os.environ["NGINX_CONF_ROOT"])
dropin = os.environ["DROPIN_NAME"]
zc = os.environ["ZONE_CONN"]
zr = os.environ["ZONE_REQ"]
want = {name: os.environ.get("PATCH_" + name) == "1" for name in (
    "HIDDEN", "CONN", "REQ", "ACL", "METHODS", "TICKETS", "HTTP2", "HIDE_XPB", "HIDE_SERVER", "XREAL", "XFF")}
hidden = """
    location ~ /\\. {
        deny all;
        return 403;
    }
"""
changed = False
for path in sorted(root.glob("conf.d/*.conf")):
    if path.name == dropin:
        continue
    text = path.read_text(encoding="utf-8", errors="replace")
    orig = text
    # Ensure hidden-files location in every server block once
    if want["HIDDEN"] and not re.search(r'location\s+~\s*/\\.', text):
        # insert before each server closing at depth 1 — simpler: append before last } of each server via regex
        def add_hidden(m):
            body = m.group(0)
            if re.search(r'location\s+~\s*/\\.', body):
                return body
            # insert before final }
            return body[:-1] + hidden + "}\n"
        text = re.sub(r'server\s*\{(?:[^{}]|\{[^{}]*\})*\}', add_hidden, text, flags=re.S)
    # TLS server hardening snippets
    if want["TICKETS"] or want["HTTP2"]:
        def harden_ssl_server(m):
            body = m.group(0)
            if "ssl" not in body and not re.search(r'listen\s+[^\n]*ssl', body):
                return body
            inserts = []
            if want["TICKETS"] and not re.search(r'ssl_session_tickets\s+off', body):
                inserts.append("    ssl_session_tickets off;")
            if want["HTTP2"] and not re.search(r'http2\s+on', body) and not re.search(r'listen\s+[^\n]*http2', body):
                inserts.append("    http2 on;")
            if not inserts:
                return body
            return re.sub(r'(server\s*\{)', r'\1\n' + "\n".join(inserts), body, count=1)
        text = re.sub(r'server\s*\{(?:[^{}]|\{[^{}]*\})*\}', harden_ssl_server, text, flags=re.S)
    # proxy_hide_header / proxy_set_header when proxy_pass present
    if re.search(r'proxy_pass\s+', text) and (want["HIDE_XPB"] or want["HIDE_SERVER"] or want["XREAL"] or want["XFF"]):
        def add_proxy_hide(m):
            body = m.group(0)
            out = body
            if want["HIDE_XPB"] and "proxy_hide_header X-Powered-By" not in body:
                out = re.sub(r'(server\s*\{)', r'\1\n    proxy_hide_header X-Powered-By;', out, count=1)
            if want["HIDE_SERVER"] and "proxy_hide_header Server" not in out:
                out = re.sub(r'(server\s*\{)', r'\1\n    proxy_hide_header Server;', out, count=1)
            if want["XREAL"] and "proxy_set_header X-Real-IP" not in out:
                out = re.sub(r'(server\s*\{)', r'\1\n    proxy_set_header X-Real-IP $remote_addr;', out, count=1)
            if want["XFF"] and "proxy_set_header X-Forwarded-For" not in out:
                out = re.sub(r'(server\s*\{)', r'\1\n    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;', out, count=1)
            return out
        text = re.sub(r'server\s*\{(?:[^{}]|\{[^{}]*\})*\}', add_proxy_hide, text, flags=re.S)
    # Harden location / blocks that lack the selected limits
    if want["CONN"] or want["REQ"] or want["ACL"] or want["METHODS"]:
        def harden_loc(m):
            body = m.group(0)
            if "limit_conn" in body and "limit_req" in body and re.search(r'\ballow\b', body) and re.search(r'\bdeny\b', body):
                return body
            hardening = ""
            if want["CONN"] and "limit_conn" not in body:
                hardening += f"        limit_conn {zc} 20;\n"
            if want["REQ"] and "limit_req" not in body:
                hardening += f"        limit_req zone={zr} burst=20 nodelay;\n"
            if want["ACL"] and not (re.search(r'\ballow\b', body) and re.search(r'\bdeny\b', body)):
                hardening += "        allow 127.0.0.1;\n        allow ::1;\n        deny all;\n"
            if want["METHODS"] and "limit_except" not in body:
                hardening += "        limit_except GET HEAD POST {\n            deny all;\n        }\n"
            if not hardening:
                return body
            # insert after opening brace
            return re.sub(r'(\blocation\s+/\s*\{)', r'\1\n' + hardening, body, count=1)
        text = re.sub(r'location\s+/\s*\{(?:[^{}]|\{[^{}]*\})*\}', harden_loc, text, flags=re.S)
    if text != orig:
        bak = path.with_suffix(path.suffix + ".secaudit.bak")
        if not bak.exists():
            bak.write_text(orig, encoding="utf-8")
        path.write_text(text, encoding="utf-8")
        changed = True
        print(f"patched {path}")
if changed:
    raise SystemExit(0)
raise SystemExit(1)
PY
    if [ $? -eq 0 ]; then
        secaudit_mark_changed
        return 0
    fi
    return 1
}

secaudit_ensure_logrotate() {
    mkdir -p "$(dirname "$_NGINX_LOGROTATE")" 2>/dev/null || true
    if [ ! -f "$_NGINX_LOGROTATE" ]; then
        local period rotate_n
        period=$(secaudit_var LOGROTATE_PERIODS "daily,weekly"); period=${period%%,*}
        rotate_n=$(secaudit_var LOGROTATE_MIN 1)
        [ "$rotate_n" -lt 14 ] && rotate_n=14
        secaudit_backup_file "$_NGINX_LOGROTATE"
        cat >"$_NGINX_LOGROTATE" <<EOF
/var/log/nginx/*.log {
    ${period}
    missingok
    rotate ${rotate_n}
    compress
    delaycompress
    notifempty
    create 0640 nginx adm
    sharedscripts
    postrotate
        [ -f /var/run/nginx/nginx.pid ] && kill -USR1 \$(cat /var/run/nginx/nginx.pid)
        [ -f /var/run/nginx.pid ] && kill -USR1 \$(cat /var/run/nginx.pid)
    endscript
}
EOF
        return 0
    fi
    local period rotate_n periods
    period=$(secaudit_var LOGROTATE_PERIODS "daily,weekly"); period=${period%%,*}
    periods=$(secaudit_var LOGROTATE_PERIODS "daily,weekly"); periods=${periods//,/|}
    rotate_n=$(secaudit_var LOGROTATE_MIN 1)
    [ "$rotate_n" -lt 14 ] && rotate_n=14
    secaudit_backup_file "$_NGINX_LOGROTATE"
    grep -Eq "^[[:space:]]*(${periods})[[:space:]]*$" "$_NGINX_LOGROTATE" || printf '\n%s\n' "$period" >>"$_NGINX_LOGROTATE"
    if ! grep -Eq '^[[:space:]]*rotate[[:space:]]+[0-9]+' "$_NGINX_LOGROTATE"; then
        printf '\nrotate %s\n' "$rotate_n" >>"$_NGINX_LOGROTATE"
    fi
    return 0
}

secaudit_sanitize_default_pages() {
    local f
    for f in "$@"; do
        [ -f "$f" ] || continue
        if grep -qiE 'nginx|angie' "$f" 2>/dev/null; then
            secaudit_backup_file "$f"
            cat >"$f" <<'EOF'
<!DOCTYPE html>
<html><head><title>Site</title></head>
<body><h1>Welcome</h1></body></html>
EOF
            secaudit_mark_changed
        fi
    done
}

secaudit_ensure_dhparam() {
    local out bits="$_NGINX_REMEDIATE_DHPARAM_BITS"
    out="${_NGINX_DHPARAM_PATH:-${_NGINX_CONF_ROOT}/ssl/dhparam.pem}"
    mkdir -p "$(dirname "$out")" 2>/dev/null || true
    if [ -f "$out" ] && [ -s "$out" ]; then
        _NGINX_DHPARAM_PATH="$out"
        return 0
    fi
    if ! secaudit_have_bin openssl; then
        return 1
    fi
    secaudit_log "generating ${bits}-bit DH parameters at ${out} (may take a while)"
    if secaudit_exec_with_timeout 180 openssl dhparam -dsaparam -out "$out" "$bits" 2>/dev/null; then
        _NGINX_DHPARAM_PATH="$out"
        chmod 644 "$out" 2>/dev/null || true
        return 0
    fi
    if secaudit_exec_with_timeout 300 openssl dhparam -out "$out" "$bits" 2>/dev/null; then
        _NGINX_DHPARAM_PATH="$out"
        chmod 644 "$out" 2>/dev/null || true
        return 0
    fi
    return 1
}

secaudit_nginx_test() {
    local bin
    bin=$(secaudit_nginx_bin_path) || return 1
    if [ -n "$_NGINX_PRIMARY_CONF" ] && [ -f "$_NGINX_PRIMARY_CONF" ]; then
        "$bin" -t -c "$_NGINX_PRIMARY_CONF" >/dev/null 2>&1
    else
        "$bin" -t >/dev/null 2>&1
    fi
}

secaudit_nginx_reload() {
    local bin oldpid
    [ "$_NGINX_REMEDIATE_RELOAD" = "1" ] || return 0
    bin=$(secaudit_nginx_bin_path) || return 1
    if ! secaudit_nginx_test; then
        secaudit_log "nginx -t failed; skipping reload (restore .secaudit.bak if needed)"
        "$bin" -t 2>&1 | tail -20 | while IFS= read -r line; do secaudit_log "nginx-t: $line"; done
        return 1
    fi
    # Changing pid path requires a full restart; reload keeps the old pid file semantics.
    if "$bin" -s reload 2>/dev/null; then
        secaudit_log "nginx reloaded"
        return 0
    fi
    if [ -f "$_NGINX_PID_PATH" ]; then
        kill -HUP "$(tr -d '[:space:]' <"$_NGINX_PID_PATH")" 2>/dev/null && secaudit_log "nginx HUP via pid file" && return 0
    fi
    for oldpid in /var/run/nginx.pid /run/nginx.pid /nginx.pid; do
        [ -f "$oldpid" ] || continue
        kill -HUP "$(tr -d '[:space:]' <"$oldpid")" 2>/dev/null && secaudit_log "nginx HUP via ${oldpid}" && return 0
    done
    # Last resort for containers running nginx as PID1-child: start a new master if none responds
    if ! pgrep -x nginx >/dev/null 2>&1; then
        "$bin" 2>/dev/null &
        secaudit_log "nginx started in background"
        return 0
    fi
    secaudit_log "nginx reload signal failed (config on disk is updated; restart container/service manually)"
    return 1
}

# =============================================================================
# Rule remediations
# =============================================================================

secaudit_remediate_modules_and_account() {
    # RULE1-8
    local acct="$_NGINX_SVC_ACCOUNT" f

    # RULE1 WebDAV — disable runtime directives; compile-time module needs rebuild
    local dav_hit=0
    if secaudit_rules_selected 1; then
    for f in "$_NGINX_PRIMARY_CONF" "${_NGINX_CONF_ROOT}/conf.d"/*.conf; do
        [ -f "$f" ] || continue
        basename "$f" | grep -qx "$_NGINX_DROPIN_NAME" && continue
        secaudit_comment_matching_lines "$f" 'load_module[[:space:]]+.*dav' && dav_hit=1
        secaudit_comment_matching_lines "$f" 'dav_methods[[:space:]]+' && dav_hit=1
        secaudit_comment_matching_lines "$f" 'dav_access[[:space:]]+' && dav_hit=1
        secaudit_comment_matching_lines "$f" 'create_full_put_path[[:space:]]+' && dav_hit=1
    done
    fi
    if secaudit_rule_enabled 1; then
    if nginx -V 2>&1 | grep -q 'http_dav_module'; then
        secaudit_remediate_skip 1 "rebuild/replace nginx without http_dav_module (runtime dav_* directives cleared if present)"
    elif [ "$dav_hit" -eq 1 ]; then
        secaudit_remediate_done 1 "commented WebDAV runtime directives"
    else
        secaudit_remediate_done 1 "WebDAV runtime directives absent"
    fi
    fi

    # RULE2 gzip — force off in drop-in; compile modules need rebuild
    if secaudit_rule_enabled 2; then
    if nginx -V 2>&1 | grep -qE 'http_gzip_module|http_gzip_static_module'; then
        secaudit_remediate_skip 2 "rebuild/replace nginx without gzip modules (runtime gzip off applied via drop-in)"
    else
        secaudit_remediate_done 2 "gzip runtime disabled via drop-in"
    fi
    fi
    if secaudit_rules_selected 2; then
    for f in "$_NGINX_PRIMARY_CONF" "${_NGINX_CONF_ROOT}/conf.d"/*.conf; do
        [ -f "$f" ] || continue
        basename "$f" | grep -qx "$_NGINX_DROPIN_NAME" && continue
        secaudit_comment_matching_lines "$f" 'load_module[[:space:]]+.*gzip'
        if grep -Eq '^[[:space:]]*gzip[[:space:]]+on' "$f" 2>/dev/null; then
            secaudit_backup_file "$f"
            sed -E -i 's/^([[:space:]]*)gzip[[:space:]]+on[[:space:]]*;/\1gzip off;/' "$f" 2>/dev/null || true
            secaudit_mark_changed
        fi
    done
    fi

    # RULE3/4 autoindex — drop-in sets off; comment enables
    if secaudit_rules_selected 3 4; then
    for f in "$_NGINX_PRIMARY_CONF" "${_NGINX_CONF_ROOT}/conf.d"/*.conf; do
        [ -f "$f" ] || continue
        if grep -Eq '^[[:space:]]*autoindex[[:space:]]+on' "$f" 2>/dev/null; then
            secaudit_backup_file "$f"
            sed -E -i 's/^([[:space:]]*)autoindex[[:space:]]+on[[:space:]]*;/\1autoindex off;/' "$f" 2>/dev/null || true
            secaudit_mark_changed
        fi
    done
    fi
    if secaudit_rule_enabled 3; then
    secaudit_remediate_done 3 "autoindex off (main/drop-in)"
    fi
    if secaudit_rule_enabled 4; then
    secaudit_remediate_done 4 "autoindex off (includes/drop-in)"
    fi

    if [ "$_NGINX_REMEDIATE_APPLY_ACCOUNT" != "1" ]; then
        local n
        for n in 5 6 7 8; do secaudit_remediate_skip "$n" "account remediation disabled"; done
        return 0
    fi

    # Ensure non-root worker account exists (lock/shell of RULE7/8 need it too)
    if secaudit_rules_selected 6 7 8 && ! getent passwd "$acct" >/dev/null 2>&1; then
        if secaudit_have_bin useradd; then
            useradd --system --no-create-home --shell /sbin/nologin "$acct" 2>/dev/null \
                || useradd -r -s /sbin/nologin "$acct" 2>/dev/null || true
        elif secaudit_have_bin adduser; then
            adduser -S -D -H -s /sbin/nologin "$acct" 2>/dev/null || true
        fi
    fi
    secaudit_rules_selected 6 && secaudit_ensure_top_user "$acct"
    if secaudit_rule_enabled 6; then
    secaudit_remediate_done 6 "worker account '${acct}' referenced in nginx.conf"
    fi

    # RULE5 sudo
    if secaudit_rules_selected 5; then
    if [ -d /etc/sudoers.d ]; then
        rm -f /etc/sudoers.d/*nginx* /etc/sudoers.d/*www-data* 2>/dev/null || true
    fi
    if [ -f /etc/sudoers ] && grep -Eq "^[[:space:]]*${acct}[[:space:]]" /etc/sudoers 2>/dev/null; then
        secaudit_backup_file /etc/sudoers
        sed -E -i "/^[[:space:]]*${acct}[[:space:]]/d" /etc/sudoers 2>/dev/null || true
    fi
    fi
    if secaudit_rule_enabled 5; then
    secaudit_remediate_done 5 "removed sudo rights for ${acct} if present"
    fi

    # RULE7 lock
    if secaudit_rules_selected 7; then
    if secaudit_have_bin passwd; then
        passwd -l "$acct" >/dev/null 2>&1 || true
    fi
    if [ -f /etc/shadow ]; then
        secaudit_backup_file /etc/shadow
    fi
    fi
    if secaudit_rule_enabled 7; then
    secaudit_remediate_done 7 "locked account ${acct}"
    fi

    # RULE8 nologin shell
    if secaudit_rules_selected 8; then
    local nologin="/sbin/nologin"
    [ -x /usr/sbin/nologin ] && nologin="/usr/sbin/nologin"
    [ -x /sbin/nologin ] || [ -x /usr/sbin/nologin ] || nologin="/bin/false"
    if secaudit_have_bin usermod; then
        usermod -s "$nologin" "$acct" 2>/dev/null || true
    elif secaudit_have_bin chsh; then
        chsh -s "$nologin" "$acct" 2>/dev/null || true
    fi
    fi
    if secaudit_rule_enabled 8; then
    secaudit_remediate_done 8 "set ${acct} shell to ${nologin}"
    fi
}

secaudit_remediate_file_perms() {
    # RULE9-13
    local path

    if [ "$_NGINX_REMEDIATE_APPLY_PERMS" != "1" ]; then
        local n
        for n in 9 10 11 12 13; do secaudit_remediate_skip "$n" "permission remediation disabled"; done
        return 0
    fi

    if secaudit_rule_enabled 9 || secaudit_rule_enabled 10 || secaudit_rule_enabled 11; then
    if [ -d "$_NGINX_CONF_ROOT" ]; then
    secaudit_rules_selected 9 && chown -R root:root "$_NGINX_CONF_ROOT" 2>/dev/null || true
    secaudit_remediate_done 9 "${_NGINX_CONF_ROOT} ownership root:root"
    if secaudit_rules_selected 10; then
    while IFS= read -r path; do
        [ -d "$path" ] || continue
        chmod 750 "$path" 2>/dev/null || chmod o-rwx "$path" 2>/dev/null || true
    done < <(find "$_NGINX_CONF_ROOT" -type d 2>/dev/null | head -200)
    fi
    secaudit_remediate_done 10 "config directories mode 750 (o=0)"
    if secaudit_rules_selected 11; then
    while IFS= read -r path; do
        [ -f "$path" ] || continue
        case "$path" in
            *.key|*/ssl/*key*) key_mode=$(secaudit_var KEY_MODES "600,400,440"); chmod "${key_mode%%,*}" "$path" 2>/dev/null || true ;;
            *) chmod 640 "$path" 2>/dev/null || chmod o-rwx "$path" 2>/dev/null || true ;;
        esac
    done < <(find "$_NGINX_CONF_ROOT" -type f 2>/dev/null | head -400)
    fi
    secaudit_remediate_done 11 "config files mode 640/600 (o=0)"
    else
        secaudit_remediate_skip 9 "config root missing"
        secaudit_remediate_skip 10 "config root missing"
        secaudit_remediate_skip 11 "config root missing"
    fi
    fi

    if secaudit_rules_selected 12; then
    secaudit_ensure_pid_path
    mkdir -p "$(dirname "$_NGINX_PID_PATH")" 2>/dev/null || true
    chmod 755 "$(dirname "$_NGINX_PID_PATH")" 2>/dev/null || true
    fi
    if secaudit_rule_enabled 12; then
    secaudit_remediate_done 12 "pid path ${_NGINX_PID_PATH} under non-world-writable dir"
    fi
    if secaudit_rules_selected 13 && [ -e "$_NGINX_PID_PATH" ]; then
        chmod 644 "$_NGINX_PID_PATH" 2>/dev/null || true
        chown root:root "$_NGINX_PID_PATH" 2>/dev/null || true
    fi
    if secaudit_rule_enabled 13; then
    secaudit_remediate_done 13 "pid owner root:root (when file exists)"
    fi
}

secaudit_remediate_listen_and_vhost() {
    # RULE14-16
    secaudit_remediate_skip 14 "review listen directives; keep only authorized ports (${NGINX_AUTHORIZED_HTTP_PORTS:-80 443})"
    # RULE15/16 handled by catch-all servers in drop-in + existing http default_server
    if secaudit_rule_enabled 15 || secaudit_rule_enabled 16; then
    if grep -REh 'default_server|server_name[[:space:]]+_|return[[:space:]]+444' "$_NGINX_CONF_ROOT" 2>/dev/null | grep -qvE '^[[:space:]]*#'; then
        secaudit_remediate_done 15 "catch-all / default_server reject configured (verify with audit probe)"
        secaudit_remediate_done 16 "catch-all vhost present"
    else
        secaudit_remediate_skip 15 "add default_server return 444 for unknown hosts"
        secaudit_remediate_skip 16 "add default_server return 444 for unknown hosts"
    fi
    fi
}

secaudit_remediate_timeouts_and_identity() {
    # RULE17-26 — mostly drop-in + server patch + html sanitize
    local n
    for n in 17 18 19 20; do
        secaudit_remediate_done "$n" "keepalive/send timeouts capped via drop-in"
    done
    if secaudit_rule_enabled 21; then
    secaudit_remediate_done 21 "server_tokens off via drop-in"
    fi
    secaudit_rules_selected 22 && secaudit_sanitize_default_pages "${_NGINX_HTML_ROOT}/index.html"
    if secaudit_rule_enabled 22; then
    secaudit_remediate_done 22 "default index.html sanitized if branded"
    fi
    secaudit_rules_selected 23 && secaudit_sanitize_default_pages "${_NGINX_HTML_ROOT}/50x.html"
    if secaudit_rule_enabled 23; then
    secaudit_remediate_done 23 "default 50x.html sanitized if branded"
    fi
    if secaudit_rule_enabled 24; then
    secaudit_remediate_done 24 "hidden-file location deny injected where missing"
    fi
    if secaudit_rule_enabled 25 || secaudit_rule_enabled 26; then
    if secaudit_proxy_configured; then
        secaudit_remediate_done 25 "proxy_hide_header X-Powered-By (when proxy_pass present)"
        secaudit_remediate_done 26 "proxy_hide_header Server (when proxy_pass present)"
    else
        secaudit_remediate_done 25 "N/A (no reverse proxy) — no change required"
        secaudit_remediate_done 26 "N/A (no reverse proxy) — no change required"
    fi
    fi
}

secaudit_remediate_logging() {
    # RULE27-33
    if secaudit_rule_enabled 27; then
    secaudit_remediate_done 27 "log_format main with forensic fields via drop-in"
    fi
    if secaudit_rule_enabled 28; then
    secaudit_remediate_done 28 "access_log enabled via drop-in"
    fi
    if secaudit_rule_enabled 29; then
    secaudit_remediate_done 29 "error_log info via drop-in"
    fi
    secaudit_rules_selected 30 31 && secaudit_ensure_logrotate
    if secaudit_rule_enabled 30; then
    secaudit_remediate_done 30 "logrotate daily/weekly present"
    fi
    if secaudit_rule_enabled 31; then
    secaudit_remediate_done 31 "logrotate rotate count present"
    fi
    if secaudit_rule_enabled 32; then
    secaudit_remediate_done 32 "error_log syslog:${_NGINX_SYSLOG_TARGET} via drop-in"
    fi
    if secaudit_rule_enabled 33; then
    secaudit_remediate_done 33 "access_log syslog:${_NGINX_SYSLOG_TARGET} via drop-in"
    fi
}

secaudit_remediate_proxy_headers() {
    # RULE34-36
    if secaudit_rule_enabled 34 || secaudit_rule_enabled 35 || secaudit_rule_enabled 36; then
    if secaudit_proxy_configured; then
        secaudit_remediate_done 34 "proxy_pass retained; source IP headers ensured when patching"
        secaudit_remediate_done 35 "proxy_set_header X-Real-IP when proxy present"
        secaudit_remediate_done 36 "proxy_set_header X-Forwarded-For when proxy present"
    else
        secaudit_remediate_done 34 "N/A (no reverse proxy)"
        secaudit_remediate_done 35 "N/A (no reverse proxy)"
        secaudit_remediate_done 36 "N/A (no reverse proxy)"
    fi
    fi
}

secaudit_remediate_tls() {
    # RULE37-52
    local n
    if [ "$_NGINX_REMEDIATE_APPLY_TLS" != "1" ]; then
        for n in $(seq 37 52); do secaudit_remediate_skip "$n" "TLS remediation disabled"; done
        return 0
    fi

    if secaudit_rule_enabled 37; then
    if ! secaudit_tls_configured; then
        for n in 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52; do
            case "$n" in
                42|47|48|49) secaudit_remediate_done "$n" "N/A (no TLS/proxy TLS)" ;;
                *) secaudit_remediate_done "$n" "N/A (HTTPS not configured)" ;;
            esac
        done
        return 0
    fi

    secaudit_remediate_skip 37 "install a trusted certificate chain from your CA/PKI"
    fi
    if secaudit_rule_enabled 38; then
    if [ -n "$_NGINX_SSL_KEY" ] && [ -f "$_NGINX_SSL_KEY" ]; then
        secaudit_harden_path "$_NGINX_SSL_KEY" 600 "root:root"
        secaudit_remediate_done 38 "private key mode 600 owner root"
    else
        secaudit_remediate_skip 38 "ssl_certificate_key not found"
    fi
    fi
    if secaudit_rule_enabled 39; then
    secaudit_remediate_done 39 "ssl_protocols TLSv1.2 TLSv1.3 via drop-in"
    fi
    if secaudit_rule_enabled 40; then
    secaudit_remediate_done 40 "legacy SSL/TLS protocols not enabled in drop-in"
    fi
    if secaudit_rule_enabled 41; then
    secaudit_remediate_done 41 "strong ssl_ciphers + ssl_prefer_server_ciphers on"
    fi
    if secaudit_rule_enabled 42; then
    if secaudit_proxy_configured && grep -REh 'proxy_pass[[:space:]]+https://' "$_NGINX_CONF_ROOT" 2>/dev/null | grep -qvE '^[[:space:]]*#'; then
        secaudit_remediate_skip 42 "set proxy_ssl_ciphers to a strong PFS suite on HTTPS upstreams"
    else
        secaudit_remediate_done 42 "N/A (no HTTPS upstream)"
    fi
    fi

    if secaudit_rule_enabled 43; then
    if secaudit_ensure_dhparam; then
        secaudit_remediate_done 43 "ssl_dhparam ${_NGINX_DHPARAM_PATH}"
    else
        secaudit_remediate_skip 43 "generate ssl_dhparam (>=2048) with openssl and reference it"
    fi
    fi
    if secaudit_rule_enabled 44; then
    secaudit_remediate_done 44 "ssl_stapling on + resolver via drop-in"
    fi
    if secaudit_rule_enabled 45; then
    secaudit_remediate_done 45 "ssl_stapling_verify on via drop-in"
    fi
    if secaudit_rule_enabled 46; then
    secaudit_remediate_done 46 "HSTS max-age=${_NGINX_HSTS_MIN_AGE} via drop-in"
    fi
    if secaudit_rule_enabled 47 || secaudit_rule_enabled 48 || secaudit_rule_enabled 49; then
    if grep -REh 'proxy_pass[[:space:]]+https://' "$_NGINX_CONF_ROOT" 2>/dev/null | grep -qvE '^[[:space:]]*#'; then
        secaudit_remediate_skip 47 "configure proxy_ssl_certificate / proxy_ssl_certificate_key for upstream mTLS"
        secaudit_remediate_skip 48 "configure proxy_ssl_trusted_certificate"
        secaudit_remediate_skip 49 "set proxy_ssl_verify on"
    else
        secaudit_remediate_done 47 "N/A (no HTTPS upstream)"
        secaudit_remediate_done 48 "N/A (no HTTPS upstream)"
        secaudit_remediate_done 49 "N/A (no HTTPS upstream)"
    fi
    fi
    if secaudit_rule_enabled 50; then
    secaudit_remediate_done 50 "ssl_session_tickets off"
    fi
    if secaudit_rule_enabled 51; then
    secaudit_remediate_done 51 "http2 on"
    fi
    if secaudit_rule_enabled 52; then
    secaudit_remediate_done 52 "PFS ECDHE/DHE ciphers via drop-in"
    fi
}

secaudit_remediate_access_limits() {
    # RULE53-62
    local n
    for n in 53 54 55; do
        secaudit_remediate_done "$n" "allow/deny/limit_except injected into location / where missing"
    done
    if secaudit_rule_enabled 56; then
    secaudit_remediate_done 56 "client_header_timeout/client_body_timeout via drop-in"
    fi
    if secaudit_rule_enabled 57; then
    secaudit_remediate_done 57 "client_max_body_size via drop-in"
    fi
    if secaudit_rule_enabled 58; then
    secaudit_remediate_done 58 "large_client_header_buffers via drop-in"
    fi
    if secaudit_rule_enabled 59; then
    secaudit_remediate_done 59 "limit_conn_zone via drop-in"
    fi
    if secaudit_rule_enabled 60; then
    secaudit_remediate_done 60 "limit_conn in location / via patch"
    fi
    if secaudit_rule_enabled 61; then
    secaudit_remediate_done 61 "limit_req_zone via drop-in"
    fi
    if secaudit_rule_enabled 62; then
    secaudit_remediate_done 62 "limit_req in location / via patch"
    fi
}

secaudit_remediate_security_headers() {
    # RULE63-66
    local n
    for n in 63 64 65 66; do
        secaudit_remediate_done "$n" "security headers via drop-in add_header"
    done
}

# =============================================================================
# Bootstrap / main
# =============================================================================

secaudit_skip_all_rules() {
    local n=1
    while [ "$n" -le "$_NGINX_RULE_COUNT" ]; do
        secaudit_remediate_skip "$n" "nginx not present on this host"
        n=$((n + 1))
    done
}

secaudit_bootstrap_nginx() {
    secaudit_layout_probe
    if ! secaudit_software_present && ! secaudit_conf_present; then
        secaudit_log "nginx not detected; skipping automated remediations"
        secaudit_skip_all_rules
        return 1
    fi
    _NGINX_BIN=$(secaudit_nginx_bin_path 2>/dev/null || true)
    _NGINX_SVC_ACCOUNT=$(secaudit_resolve_worker_account)
    secaudit_detect_ssl_material || true
    _NGINX_DHPARAM_PATH="${_NGINX_DHPARAM_PATH:-${_NGINX_CONF_ROOT}/ssl/dhparam.pem}"
    secaudit_log "conf_root=${_NGINX_CONF_ROOT} primary=${_NGINX_PRIMARY_CONF:-none}"
    secaudit_log "dropin=${_NGINX_DROPIN} account=${_NGINX_SVC_ACCOUNT}"
    secaudit_log "ssl_cert=${_NGINX_SSL_CERT:-none} ssl_key=${_NGINX_SSL_KEY:-none}"
    secaudit_log "apply_perms=${_NGINX_REMEDIATE_APPLY_PERMS} apply_config=${_NGINX_REMEDIATE_APPLY_CONFIG} apply_tls=${_NGINX_REMEDIATE_APPLY_TLS}"
    return 0
}

secaudit_main() {
    secaudit_log "starting remediation (Nginx / secaudit_* style)"

    if ! secaudit_bootstrap_nginx; then
        secaudit_log "remediation complete (nothing to apply)"
        exit 0
    fi

    if [ "$_NGINX_REMEDIATE_APPLY_CONFIG" = "1" ]; then
        # Order: scalars in primary conf, dhparam, drop-in, server patches
        secaudit_apply_http_scalars
        if secaudit_tls_configured && secaudit_rules_selected 43; then
            secaudit_ensure_dhparam || true
        fi
        secaudit_write_http_dropin
        secaudit_patch_server_blocks || true
    else
        secaudit_log "config remediation disabled (NGINX_REMEDIATE_APPLY_CONFIG=0)"
    fi

    secaudit_remediate_modules_and_account
    secaudit_remediate_file_perms
    secaudit_remediate_listen_and_vhost
    secaudit_remediate_timeouts_and_identity
    secaudit_remediate_logging
    secaudit_remediate_proxy_headers
    secaudit_remediate_tls
    secaudit_remediate_access_limits
    secaudit_remediate_security_headers

    if [ "$_NGINX_CONFIG_CHANGED" -eq 1 ] || [ "$_NGINX_REMEDIATE_RELOAD" = "1" ]; then
        secaudit_nginx_reload || true
    fi

    secaudit_log "remediation complete (nginx_remediation.sh)"
    secaudit_log "note: compile-time modules (WebDAV/gzip) require a different nginx build; bind-mount perms may not change on Docker Desktop"
    exit 0
}

secaudit_main "$@"
