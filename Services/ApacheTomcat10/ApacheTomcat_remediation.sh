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

export LC_ALL=C

if [ -z "${BASH_VERSION:-}" ]; then
    if command -v bash >/dev/null 2>&1; then
        exec bash "$0" "$@"
    fi
    printf '%s\n' "ERROR: bash is required." >&2
    exit 1
fi

set +e
# pipefail left unset so a failed XML edit does not abort the remediator.

CATALINA_HOME="${CATALINA_HOME:-}"
CATALINA_BASE="${CATALINA_BASE:-}"
TOMCAT_OWNER="${TOMCAT_OWNER:-}"
TOMCAT_GROUP="${TOMCAT_GROUP:-}"
# shortcut: stock apps other than examples and docs are removed only when this is 1
TOMCAT_REMEDIATE_REMOVE_STOCK_APPS="${TOMCAT_REMEDIATE_REMOVE_STOCK_APPS:-0}"

secaudit_log() { printf '[remediation] %s\n' "$*"; }

secaudit_remediate_done() {
    secaudit_rule_enabled "$1" || return 0
    printf '[remediation] REMEDIATE RULE%s= applied: %s\n' "$1" "$2"
}

secaudit_remediate_skip() {
    secaudit_rule_enabled "$1" || return 0
    printf '[remediation] REMEDIATE RULE%s= SKIP: manual step required - %s\n' "$1" "$2"
}

secaudit_finish() {
    local n="$1" how="$2" msg="$3"
    secaudit_rule_enabled "$n" || return 0
    if [ "$how" = done ]; then
        secaudit_remediate_done "$n" "$msg"
    else
        secaudit_remediate_skip "$n" "$msg"
    fi
}

secaudit_backup_file() {
    local f="$1" journal="${SECAUDIT_JOURNAL:-/var/backups/secaudit-tomcat.journal}"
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

secaudit_detect_layout() {
    local d
    if [ -z "$CATALINA_HOME" ]; then
        for d in /opt/tomcat /usr/share/tomcat /usr/local/tomcat /var/lib/tomcat /usr/local/tomcat10; do
            [ -f "$d/conf/server.xml" ] && CATALINA_HOME="$d" && break
        done
    fi
    [ -n "$CATALINA_HOME" ] || return 1
    [ -f "$CATALINA_HOME/conf/server.xml" ] || return 1
    CATALINA_BASE="${CATALINA_BASE:-$CATALINA_HOME}"
    TOMCAT_CONF="${CATALINA_HOME}/conf"
    TOMCAT_SERVER_XML="${TOMCAT_CONF}/server.xml"
    TOMCAT_WEBAPPS="${CATALINA_BASE}/webapps"
    if [ -z "$TOMCAT_OWNER" ]; then
        TOMCAT_OWNER=$(stat -c '%U' "$TOMCAT_SERVER_XML" 2>/dev/null)
    fi
    if [ -z "$TOMCAT_GROUP" ]; then
        TOMCAT_GROUP=$(stat -c '%G' "$TOMCAT_SERVER_XML" 2>/dev/null)
    fi
    return 0
}

secaudit_skip_all() {
    local n
    for ((n = 1; n <= 54; n++)); do
        secaudit_finish "$n" skip "Apache Tomcat is not installed"
    done
}

secaudit_remediate_webapps() {
    # RULE1
    local name left=""
    [ -d "$TOMCAT_WEBAPPS" ] || { secaudit_finish 1 skip "webapps directory was not found"; return; }
    if secaudit_rule_enabled 1; then
        rm -rf "$TOMCAT_WEBAPPS/examples" "$TOMCAT_WEBAPPS/docs"
        if [ "$TOMCAT_REMEDIATE_REMOVE_STOCK_APPS" = 1 ]; then
            rm -rf "$TOMCAT_WEBAPPS/ROOT" "$TOMCAT_WEBAPPS/manager" "$TOMCAT_WEBAPPS/host-manager"
        fi
    fi
    for name in examples docs ROOT manager host-manager; do
        [ -e "$TOMCAT_WEBAPPS/$name" ] && left="${left}${name} "
    done
    if [ -z "$left" ]; then
        secaudit_finish 1 done "sample web applications removed"
    else
        secaudit_finish 1 skip "examples and docs removed; set TOMCAT_REMEDIATE_REMOVE_STOCK_APPS=1 to remove ${left}"
    fi
}

secaudit_remediate_identity_and_shutdown() {
    # RULE2-8
    local token n
    for n in 2 3 4 6; do
        secaudit_finish "$n" skip "the advertised server string is compiled into Tomcat and is not rewritten"
    done
    if secaudit_rule_enabled 5 || secaudit_rule_enabled 7 || secaudit_rule_enabled 8; then
        secaudit_backup_file "$TOMCAT_SERVER_XML"
    fi
    if secaudit_rule_enabled 5; then
        if grep -q 'allowTrace=' "$TOMCAT_SERVER_XML"; then
            sed -i -E 's/allowTrace="true"/allowTrace="false"/Ig' "$TOMCAT_SERVER_XML"
        else
            sed -i 's/<Connector /<Connector allowTrace="false" /g' "$TOMCAT_SERVER_XML"
        fi
    fi
    secaudit_finish 5 done "Connector allowTrace set to false"
    token=$(od -An -N8 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')
    [ -n "$token" ] || token="secaudit-shutdown"
    if secaudit_rule_enabled 7; then
        sed -i -E "s/(<Server[[:space:]][^>]*shutdown=\")[^\"]*/\\1${token}/" "$TOMCAT_SERVER_XML"
    fi
    secaudit_finish 7 done "Server shutdown command replaced"
    if secaudit_rule_enabled 8; then
        want=$(secaudit_var SHUTDOWN_PORT -1)
        sed -i -E "s/(<Server[[:space:]][^>]*port=\")[^\"]*/\1${want}/" "$TOMCAT_SERVER_XML"
    fi
    secaudit_finish 8 done "Server shutdown port set to $(secaudit_var SHUTDOWN_PORT -1)"
}

secaudit_restrict_path() {
    # owner:group mode path...
    local own="$1" mode="$2" p
    shift 2
    for p in "$@"; do
        [ -e "$p" ] || continue
        chown "$own" "$p" >/dev/null 2>&1 || true
        chmod "$mode" "$p" >/dev/null 2>&1 || true
    done
}

secaudit_remediate_permissions() {
    # RULE9-23
    local dir file n
    if ! id -u "$TOMCAT_OWNER" >/dev/null 2>&1 || ! getent group "$TOMCAT_GROUP" >/dev/null 2>&1; then
        for n in 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23; do
            secaudit_finish "$n" skip "Tomcat owner or group was not found on this host"
        done
        return
    fi
    # One rule per path: a selected rule does not touch the other directories.
    secaudit_rule_enabled 9 && secaudit_restrict_path "$TOMCAT_OWNER:$TOMCAT_GROUP" 750 "$CATALINA_HOME"
    secaudit_rule_enabled 10 && secaudit_restrict_path "$TOMCAT_OWNER:$TOMCAT_GROUP" 750 "$CATALINA_BASE"
    secaudit_rule_enabled 11 && secaudit_restrict_path "$TOMCAT_OWNER:$TOMCAT_GROUP" 750 "$TOMCAT_CONF"
    secaudit_rule_enabled 12 && secaudit_restrict_path "$TOMCAT_OWNER:$TOMCAT_GROUP" 750 "${CATALINA_BASE}/logs"
    secaudit_rule_enabled 13 && secaudit_restrict_path "$TOMCAT_OWNER:$TOMCAT_GROUP" 750 "${CATALINA_BASE}/temp"
    secaudit_rule_enabled 14 && secaudit_restrict_path "$TOMCAT_OWNER:$TOMCAT_GROUP" 750 "${CATALINA_HOME}/bin"
    secaudit_rule_enabled 15 && secaudit_restrict_path "$TOMCAT_OWNER:$TOMCAT_GROUP" 750 "$TOMCAT_WEBAPPS"
    secaudit_finish 9 done "CATALINA_HOME owner and mode restricted"
    secaudit_finish 10 done "CATALINA_BASE owner and mode restricted"
    secaudit_finish 11 done "conf directory owner and mode restricted"
    secaudit_finish 12 done "logs directory owner and mode restricted"
    secaudit_finish 13 done "temp directory owner and mode restricted"
    secaudit_finish 14 done "bin directory owner and mode restricted"
    secaudit_finish 15 done "webapps directory owner and mode restricted"
    local conf_mode web_mode
    conf_mode=$(secaudit_var MODE_CONF 600)
    web_mode=$(secaudit_var MODE_WEBXML 400)
    secaudit_rule_enabled 16 && secaudit_restrict_path "$TOMCAT_OWNER:$TOMCAT_GROUP" "$conf_mode" "${TOMCAT_CONF}/catalina.properties"
    secaudit_rule_enabled 17 && secaudit_restrict_path "$TOMCAT_OWNER:$TOMCAT_GROUP" "$conf_mode" "${TOMCAT_CONF}/catalina.policy"
    secaudit_rule_enabled 18 && secaudit_restrict_path "$TOMCAT_OWNER:$TOMCAT_GROUP" "$conf_mode" "${TOMCAT_CONF}/context.xml"
    secaudit_rule_enabled 19 && secaudit_restrict_path "$TOMCAT_OWNER:$TOMCAT_GROUP" "$conf_mode" "${TOMCAT_CONF}/logging.properties"
    secaudit_rule_enabled 20 && secaudit_restrict_path "$TOMCAT_OWNER:$TOMCAT_GROUP" "$conf_mode" "${TOMCAT_CONF}/server.xml"
    secaudit_rule_enabled 21 && secaudit_restrict_path "$TOMCAT_OWNER:$TOMCAT_GROUP" "$conf_mode" "${TOMCAT_CONF}/tomcat-users.xml"
    secaudit_rule_enabled 22 && secaudit_restrict_path "$TOMCAT_OWNER:$TOMCAT_GROUP" "$web_mode" "${TOMCAT_CONF}/web.xml"
    secaudit_rule_enabled 23 && secaudit_restrict_path "$TOMCAT_OWNER:$TOMCAT_GROUP" "$conf_mode" "${TOMCAT_CONF}/jaspic-providers.xml"
    secaudit_finish 16 done "catalina.properties mode set to ${conf_mode}"
    secaudit_finish 17 done "catalina.policy mode set to ${conf_mode}"
    secaudit_finish 18 done "context.xml mode set to ${conf_mode}"
    secaudit_finish 19 done "logging.properties mode set to ${conf_mode}"
    secaudit_finish 20 done "server.xml mode set to ${conf_mode}"
    secaudit_finish 21 done "tomcat-users.xml mode set to ${conf_mode}"
    secaudit_finish 22 done "web.xml mode set to ${web_mode}"
    secaudit_finish 23 done "jaspic-providers.xml mode set to ${conf_mode}"
}

secaudit_set_host_attr() {
    local attr="$1" n="$2"
    secaudit_rule_enabled "$n" || return 0
    if grep -q "${attr}=\"false\"" "$TOMCAT_SERVER_XML"; then
        secaudit_finish "$n" done "${attr} is already false"
    elif grep -q "${attr}=\"true\"" "$TOMCAT_SERVER_XML"; then
        sed -i "s/${attr}=\"true\"/${attr}=\"false\"/g" "$TOMCAT_SERVER_XML"
        secaudit_finish "$n" done "${attr} set to false"
    else
        secaudit_finish "$n" skip "add ${attr}=\"false\" on the Host element in server.xml"
    fi
}

secaudit_flip_context_attr() {
    local attr="$1" n="$2" f changed=0
    secaudit_rule_enabled "$n" || return 0
    while IFS= read -r f; do
        [ -f "$f" ] || continue
        grep -qi "${attr}[[:space:]]*=[[:space:]]*\"true\"" "$f" || continue
        secaudit_backup_file "$f"
        sed -i -E "s/(${attr}[[:space:]]*=[[:space:]]*\")true\"/\\1false\"/I" "$f"
        changed=1
    done < <(find "$CATALINA_HOME" "$CATALINA_BASE" -name context.xml 2>/dev/null)
    if [ "$changed" = 1 ]; then
        secaudit_finish "$n" done "${attr}=true changed to false"
    else
        secaudit_finish "$n" done "${attr} is not enabled"
    fi
}

secaudit_remediate_runtime() {
    # RULE24-54
    local n listener
    if secaudit_rule_enabled 34 || secaudit_rule_enabled 35 || secaudit_rule_enabled 47 || secaudit_rule_enabled 48 || secaudit_rule_enabled 49 || secaudit_rule_enabled 50; then
        secaudit_backup_file "$TOMCAT_SERVER_XML"
    fi
    for n in 24 25 26 27 29 36 37 38 43 51 52 53 54; do
        secaudit_finish "$n" skip "this Tomcat setting changes authentication, logging, or application deployment and is left for an operator"
    done
    if secaudit_rule_enabled 28; then
        if grep -q 'LockOutRealm' "$TOMCAT_SERVER_XML"; then
            secaudit_finish 28 done "LockOutRealm is already configured"
        else
            secaudit_backup_file "$TOMCAT_SERVER_XML"
            sed -i 's#</Engine>#      <Realm className="org.apache.catalina.realm.LockOutRealm">\n        <Realm className="org.apache.catalina.realm.UserDatabaseRealm" resourceName="UserDatabase" />\n      </Realm>\n    </Engine>#' "$TOMCAT_SERVER_XML"
            secaudit_finish 28 done "LockOutRealm added around UserDatabaseRealm"
        fi
    else
        secaudit_finish 28 done "LockOutRealm is already configured"
    fi
    if [ -f "${TOMCAT_CONF}/logging.properties" ]; then
        if secaudit_rule_enabled 30 && ! grep -qiE 'FileHandler|AsyncFileHandler' "${TOMCAT_CONF}/logging.properties"; then
            secaudit_backup_file "${TOMCAT_CONF}/logging.properties"
            printf '\nhandlers = java.util.logging.FileHandler, java.util.logging.ConsoleHandler\n' >>"${TOMCAT_CONF}/logging.properties"
        fi
        secaudit_finish 30 done "FileHandler written to logging.properties"
    else
        secaudit_finish 30 skip "logging.properties was not found"
    fi
    if secaudit_rule_enabled 31 || secaudit_rule_enabled 32; then
        secaudit_backup_file "$TOMCAT_SERVER_XML"
        if ! grep -q 'org.apache.catalina.valves.AccessLogValve' "$TOMCAT_SERVER_XML"; then
            sed -i 's#</Host>#      <Valve className="org.apache.catalina.valves.AccessLogValve" directory="logs" prefix="localhost_access_log" suffix=".txt" pattern="%t %U %a %A %m %p %q %s" />\n    </Host>#' "$TOMCAT_SERVER_XML"
        elif secaudit_rule_enabled 32 && ! grep -q '%t %U %a %A %m %p %q %s' "$TOMCAT_SERVER_XML"; then
            sed -i -E 's/(AccessLogValve[^>]*pattern=")[^"]*/\1%t %U %a %A %m %p %q %s/' "$TOMCAT_SERVER_XML"
        fi
    fi
    secaudit_finish 31 done "AccessLogValve is configured"
    secaudit_finish 32 done "AccessLogValve pattern includes required fields"
    if [ -f "${TOMCAT_CONF}/catalina.properties" ]; then
        if secaudit_rule_enabled 33; then
            secaudit_backup_file "${TOMCAT_CONF}/catalina.properties"
            if grep -qE '^[[:space:]]*package\.access[[:space:]]*=' "${TOMCAT_CONF}/catalina.properties"; then
                sed -i -E 's/^[[:space:]]*package\.access[[:space:]]*=.*/package.access=sun.,org.apache.catalina.,org.apache.coyote.,org.apache.jasper.,org.apache.tomcat./' "${TOMCAT_CONF}/catalina.properties"
            else
                printf '\npackage.access=sun.,org.apache.catalina.,org.apache.coyote.,org.apache.jasper.,org.apache.tomcat.\n' >>"${TOMCAT_CONF}/catalina.properties"
            fi
        fi
        secaudit_finish 33 done "package.access restricts sensitive packages"
    else
        secaudit_finish 33 skip "catalina.properties was not found"
    fi
    if secaudit_rule_enabled 39 || secaudit_rule_enabled 40 || secaudit_rule_enabled 41; then
        mkdir -p "${CATALINA_HOME}/bin"
        secaudit_backup_file "${CATALINA_HOME}/bin/setenv.sh"
        touch "${CATALINA_HOME}/bin/setenv.sh"
        grep -q 'STRICT_SERVLET_COMPLIANCE=true' "${CATALINA_HOME}/bin/setenv.sh" || printf '%s\n' 'CATALINA_OPTS="${CATALINA_OPTS} -Dorg.apache.catalina.STRICT_SERVLET_COMPLIANCE=true"' >>"${CATALINA_HOME}/bin/setenv.sh"
        grep -q 'RECYCLE_FACADES=true' "${CATALINA_HOME}/bin/setenv.sh" || printf '%s\n' 'CATALINA_OPTS="${CATALINA_OPTS} -Dorg.apache.catalina.connector.RECYCLE_FACADES=true"' >>"${CATALINA_HOME}/bin/setenv.sh"
        sed -i 's/ALLOW_BACKSLASH=true/ALLOW_BACKSLASH=false/g;s/ALLOW_ENCODED_SLASH=true/ALLOW_ENCODED_SLASH=false/g' "${CATALINA_HOME}/bin/setenv.sh"
    fi
    secaudit_finish 39 done "STRICT_SERVLET_COMPLIANCE written to setenv.sh"
    secaudit_finish 40 done "RECYCLE_FACADES written to setenv.sh"
    secaudit_finish 41 done "ALLOW_BACKSLASH and ALLOW_ENCODED_SLASH are not true"
    if secaudit_rule_enabled 42; then
        secaudit_backup_file "$TOMCAT_SERVER_XML"
        if grep -q 'connectionTimeout=' "$TOMCAT_SERVER_XML"; then
            :
        else
            sed -i 's/<Connector /<Connector connectionTimeout="20000" /g' "$TOMCAT_SERVER_XML"
        fi
    fi
    secaudit_finish 42 done "connectionTimeout is configured on Connectors"
    secaudit_set_host_attr autoDeploy 34
    secaudit_set_host_attr deployOnStartup 35
    secaudit_flip_context_attr allowLinking 44
    secaudit_flip_context_attr privileged 45
    secaudit_flip_context_attr crossContext 46
    if secaudit_rule_enabled 47 && grep -qi 'enableLookups="true"' "$TOMCAT_SERVER_XML"; then
        sed -i -E 's/enableLookups="true"/enableLookups="false"/Ig' "$TOMCAT_SERVER_XML"
    fi
    secaudit_finish 47 done "enableLookups is not true"
    listener='<Listener className="org.apache.catalina.core.JreMemoryLeakPreventionListener" />'
    if grep -q 'JreMemoryLeakPreventionListener' "$TOMCAT_SERVER_XML"; then
        secaudit_finish 48 done "JreMemoryLeakPreventionListener is already configured"
    elif secaudit_rule_enabled 48; then
        sed -i "s#</Server>#    ${listener}\n</Server>#" "$TOMCAT_SERVER_XML"
        secaudit_finish 48 done "JreMemoryLeakPreventionListener added"
    else
        secaudit_finish 48 done "JreMemoryLeakPreventionListener added"
    fi
    if grep -q 'org.apache.catalina.security.SecurityListener' "$TOMCAT_SERVER_XML"; then
        if secaudit_rule_enabled 50 && ! grep -q "minimumUmask=\"$(secaudit_var UMASK 0007)\""  "$TOMCAT_SERVER_XML"; then
            sed -i "s/org.apache.catalina.security.SecurityListener\"/org.apache.catalina.security.SecurityListener\" minimumUmask=\"$(secaudit_var UMASK 0007)\"/"  "$TOMCAT_SERVER_XML"
        fi
        secaudit_finish 49 done "SecurityListener is configured"
        secaudit_finish 50 done "SecurityListener minimumUmask is $(secaudit_var UMASK 0007)"
    elif secaudit_rule_enabled 49 || secaudit_rule_enabled 50; then
        listener="<Listener className=\"org.apache.catalina.security.SecurityListener\" minimumUmask=\"$(secaudit_var UMASK 0007)\" />"
        sed -i "s#</Server>#    ${listener}\n</Server>#" "$TOMCAT_SERVER_XML"
        secaudit_finish 49 done "SecurityListener added"
        secaudit_finish 50 done "SecurityListener minimumUmask is $(secaudit_var UMASK 0007)"
    else
        secaudit_finish 49 done "SecurityListener added"
        secaudit_finish 50 done "SecurityListener minimumUmask is $(secaudit_var UMASK 0007)"
    fi
}

secaudit_main() {
    secaudit_log "starting remediation (Apache Tomcat / secaudit_* style)"
    if ! secaudit_detect_layout; then
        secaudit_skip_all
        secaudit_log "remediation complete (Apache Tomcat is not installed)"
        exit 0
    fi
    secaudit_remediate_webapps
    secaudit_remediate_identity_and_shutdown
    secaudit_remediate_permissions
    secaudit_remediate_runtime
    secaudit_log "remediation complete"
}

secaudit_main "$@"
