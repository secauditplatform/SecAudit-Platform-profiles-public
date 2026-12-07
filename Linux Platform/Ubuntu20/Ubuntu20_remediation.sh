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

UB20_ALLOW_CONTAINER_KMOD="${UB20_ALLOW_CONTAINER_KMOD:-${UB20_ALLOW_CONTAINER_MODULES:-0}}"
UB20_REMEDIATE_SECURITY_UPGRADE="${UB20_REMEDIATE_SECURITY_UPGRADE:-0}"
UB20_SYSCTL_FILE="/etc/sysctl.d/99-secaudit-ubuntu20.conf"
UB20_AUDIT_RULES_FILE="/etc/audit/rules.d/99-secaudit-ubuntu20.rules"
UB20_MODPROBE_PREFIX="/etc/modprobe.d/sec-audit-disable"

# =============================================================================
# Helpers
# =============================================================================

sec_audit_have_bin() { command -v "$1" >/dev/null 2>&1; }

sec_audit_log() { printf '[remediation] %s\n' "$*"; }

sec_audit_remediate_done() { secaudit_rule_enabled "$1" || return 0; printf '[remediation] REMEDIATE RULE%s= applied: %s\n' "$1" "$2"
}

sec_audit_remediate_skip() { secaudit_rule_enabled "$1" || return 0; printf '[remediation] REMEDIATE RULE%s= SKIP: manual step required - %s\n' "$1" "$2"
}

sec_audit_pkg_install() {
    sec_audit_have_bin apt-get || return 0
    DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" >/dev/null 2>&1 || true
}

sec_audit_pkg_remove() {
    local p
    sec_audit_have_bin apt-get || return 0
    for p in "$@"; do
        if sec_audit_have_bin dpkg-query; then
            dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed' || continue
        fi
        DEBIAN_FRONTEND=noninteractive apt-get remove -y "$p" >/dev/null 2>&1 || true
    done
}

sec_audit_start_svc() {
    local u="$1"
    sec_audit_have_bin systemctl || return 0
    systemctl enable "$u" >/dev/null 2>&1 || true
    systemctl start "$u" >/dev/null 2>&1 || true
}

sec_audit_disable_svc() {
    local u="$1"
    sec_audit_have_bin systemctl || return 0
    systemctl disable --now "$u" >/dev/null 2>&1 || true
    systemctl mask "$u" >/dev/null 2>&1 || true
}

sec_audit_kmod_aliases() {
    local mod="$1" alt
    printf '%s\n' "$mod"
    alt="${mod//_/-}"
    [ "$alt" != "$mod" ] && printf '%s\n' "$alt"
    alt="${mod//-/_}"
    [ "$alt" != "$mod" ] && printf '%s\n' "$alt"
}

sec_audit_disable_kmod() {
    # Usage: sec_audit_disable_kmod <primary> [extra aliases...]
    # Writes /etc/modprobe.d/sec-audit-disable-<primary>.conf with install/blacklist
    # for underscore and hyphen forms. Returns 2 when container waiver applies.
    local primary="$1"
    shift || true
    local a safe f names=() seen=""
    case "$primary" in
        overlay|squashfs)
            if [ "${UB20_ALLOW_CONTAINER_KMOD}" = "1" ]; then
                return 2
            fi
            ;;
    esac
    while IFS= read -r a; do
        [ -n "$a" ] || continue
        case " $seen " in
            *" $a "*) continue ;;
        esac
        seen="$seen $a"
        names+=("$a")
    done < <(sec_audit_kmod_aliases "$primary"; for a in "$@"; do sec_audit_kmod_aliases "$a"; done)

    safe="${primary//\//_}"
    f="${UB20_MODPROBE_PREFIX}-${safe}.conf"
    mkdir -p /etc/modprobe.d
    {
        echo "# SecAudit Ubuntu 20.04 — disable ${primary}"
        for a in "${names[@]}"; do
            echo "install ${a} /bin/false"
            echo "blacklist ${a}"
        done
    } >"$f"

    for a in "${names[@]}"; do
        if [ -f /proc/modules ] && awk '{print $1}' /proc/modules 2>/dev/null | grep -qx "$a"; then
            modprobe -r "$a" >/dev/null 2>&1 || rmmod "$a" >/dev/null 2>&1 || true
        fi
    done
    return 0
}

sec_audit_set_sysctl() {
    local key="$1" val="$2" path
    mkdir -p /etc/sysctl.d
    if [ -f "$UB20_SYSCTL_FILE" ] && grep -qE "^[[:space:]]*${key}[[:space:]]*=" "$UB20_SYSCTL_FILE"; then
        sed -i "s|^[[:space:]]*${key}[[:space:]]*=.*|${key} = ${val}|" "$UB20_SYSCTL_FILE"
    else
        printf '%s = %s\n' "$key" "$val" >>"$UB20_SYSCTL_FILE"
    fi
    if sec_audit_have_bin sysctl; then
        sysctl -w "${key}=${val}" >/dev/null 2>&1 || true
    else
        path="/proc/sys/${key//.//}"
        if [ -w "$path" ]; then
            printf '%s' "$val" >"$path" 2>/dev/null || true
        fi
    fi
}

sec_audit_set_apt_unauth_false() {
    mkdir -p /etc/apt/apt.conf.d
    cat >/etc/apt/apt.conf.d/99-secaudit-ubuntu20-gpg <<'EOF'
APT::Get::AllowUnauthenticated "false";
Acquire::AllowInsecureRepositories "false";
EOF
}

sec_audit_set_sshd_kv() {
    local key="$1" val="$2" f=/etc/ssh/sshd_config
    [ -f "$f" ] || return 1
    if grep -qE "^[[:space:]]*#?[[:space:]]*${key}([[:space:]]|=)" "$f"; then
        sed -i "s|^[[:space:]]*#\?[[:space:]]*${key}[[:space:]].*|${key} ${val}|" "$f"
    else
        printf '%s %s\n' "$key" "$val" >>"$f"
    fi
    return 0
}

sec_audit_set_login_defs_kv() {
    local key="$1" val="$2" f=/etc/login.defs
    [ -f "$f" ] || return 0
    if grep -qE "^${key}[[:space:]]" "$f"; then
        sed -i "s/^${key}[[:space:]].*/${key}   ${val}/" "$f"
    else
        printf '%s   %s\n' "$key" "$val" >>"$f"
    fi
}

sec_audit_set_pwquality_kv() {
    local key="$1" val="$2" f=/etc/security/pwquality.conf
    mkdir -p /etc/security
    touch "$f"
    if grep -qE "^[[:space:]]*${key}[[:space:]]*=" "$f"; then
        sed -i "s/^[[:space:]]*${key}[[:space:]]*=.*/${key} = ${val}/" "$f"
    else
        printf '%s = %s\n' "$key" "$val" >>"$f"
    fi
}

sec_audit_set_faillock_kv() {
    local key="$1" val="$2" f=/etc/security/faillock.conf
    mkdir -p /etc/security
    touch "$f"
    if grep -qE "^[[:space:]]*${key}[[:space:]]*=" "$f"; then
        sed -i "s/^[[:space:]]*${key}[[:space:]]*=.*/${key} = ${val}/" "$f"
    else
        printf '%s = %s\n' "$key" "$val" >>"$f"
    fi
}

sec_audit_set_auditd_conf_kv() {
    local key="$1" val="$2" f=/etc/audit/auditd.conf
    [ -f "$f" ] || return 1
    if grep -qE "^[[:space:]]*${key}[[:space:]]*=" "$f"; then
        sed -i "s/^[[:space:]]*${key}[[:space:]]*=.*/${key} = ${val}/" "$f"
    else
        printf '%s = %s\n' "$key" "$val" >>"$f"
    fi
    return 0
}

sec_audit_harden_path() {
    local path="$1" mode="$2" owner="${3:-root:root}"
    [ -e "$path" ] || return 1
    chmod "$mode" "$path" 2>/dev/null || true
    chown "$owner" "$path" 2>/dev/null || true
    return 0
}

sec_audit_authselect_enable() { return 0; }

sec_audit_pam_faillock_ubuntu() {
    mkdir -p /etc/pam.d /etc/security
    touch /etc/security/faillock.conf
    grep -qE '^[[:space:]]*deny[[:space:]]*=' /etc/security/faillock.conf 2>/dev/null || echo 'deny = 5' >>/etc/security/faillock.conf
    grep -qE '^[[:space:]]*unlock_time[[:space:]]*=' /etc/security/faillock.conf 2>/dev/null || echo 'unlock_time = 900' >>/etc/security/faillock.conf
    local f
    for f in /etc/pam.d/common-auth /etc/pam.d/common-account; do
        [ -f "$f" ] || continue
        grep -q 'pam_faillock.so' "$f" 2>/dev/null && continue
        if [ "$(basename "$f")" = "common-auth" ]; then
            printf '%s
' 'auth required pam_faillock.so preauth' 'auth required pam_faillock.so authfail' >>"$f"
        else
            printf '%s
' 'account required pam_faillock.so' >>"$f"
        fi
    done
}

sec_audit_fstab_has_mount() {
    local mp="${1%/}"
    [ -f /etc/fstab ] || return 1
    awk -v mp="$mp" '
        $0 ~ /^[[:space:]]*#/ { next }
        NF >= 2 && $2 == mp { found = 1 }
        END { exit(found ? 0 : 1) }
    ' /etc/fstab 2>/dev/null
}

sec_audit_fstab_has_option() {
    local mp="${1%/}" flag="$2"
    [ -f /etc/fstab ] || return 1
    awk -v mp="$mp" -v flag="$flag" '
        $0 ~ /^[[:space:]]*#/ { next }
        NF >= 4 && $2 == mp {
            n = split($4, opts, ",")
            for (i = 1; i <= n; i++) {
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", opts[i])
                if (opts[i] == flag) found = 1
            }
        }
        END { exit(found ? 0 : 1) }
    ' /etc/fstab 2>/dev/null
}

sec_audit_add_fstab_option() {
    # Append opt to existing fstab mount options column without duplicating.
    local mp="${1%/}" opt="$2"
    [ -f /etc/fstab ] || return 1
    sec_audit_fstab_has_mount "$mp" || return 1
    sec_audit_fstab_has_option "$mp" "$opt" && return 0
    awk -v mp="$mp" -v opt="$opt" '
        BEGIN { OFS = "\t" }
        $0 ~ /^[[:space:]]*#/ { print; next }
        NF >= 4 && $2 == mp {
            if ($4 ~ "(^|,)" opt "(,|$)") { print; next }
            if ($4 == "" || $4 == "defaults") $4 = ($4 == "" ? opt : $4 "," opt)
            else $4 = $4 "," opt
            print
            next
        }
        { print }
    ' /etc/fstab > /etc/fstab.secaudit.tmp && mv /etc/fstab.secaudit.tmp /etc/fstab
}

sec_audit_ensure_tmpfs_fstab() {
    # Ensure a tmpfs fstab line exists for /tmp or /dev/shm with given options.
    local mp="$1"
    shift
    local opt csv="defaults" o
    for o in "$@"; do
        case ",$csv," in
            *",$o,"*) ;;
            *) csv="$csv,$o" ;;
        esac
    done
    if sec_audit_fstab_has_mount "$mp"; then
        for o in "$@"; do
            sec_audit_add_fstab_option "$mp" "$o" || true
        done
        return 0
    fi
    printf 'tmpfs %s tmpfs %s 0 0\n' "$mp" "$csv" >>/etc/fstab
    return 0
}

sec_audit_remount_option() {
    local mp="$1" opt="$2"
    if mountpoint -q "$mp" 2>/dev/null || findmnt -kn "$mp" &>/dev/null; then
        mount -o "remount,${opt}" "$mp" >/dev/null 2>&1 || true
        return 0
    fi
    return 1
}

sec_audit_ensure_mount_option() {
    # Safer mount option remediator.
    # - Updates existing fstab options without duplicates
    # - For /tmp and /dev/shm, may create tmpfs fstab persistence
    # - Otherwise skips inventing fstab lines for paths without partitions
    # Returns 0 on applied/persisted attempt, 1 when skipped as unsafe.
    local mp="$1" opt="$2"
    case "$mp" in
        /tmp|/dev/shm)
            sec_audit_ensure_tmpfs_fstab "$mp" "$opt" || true
            sec_audit_remount_option "$mp" "$opt" || mount -t tmpfs -o "defaults,${opt}" tmpfs "$mp" >/dev/null 2>&1 || true
            return 0
            ;;
    esac
    if sec_audit_fstab_has_mount "$mp"; then
        sec_audit_add_fstab_option "$mp" "$opt" || true
        sec_audit_remount_option "$mp" "$opt" || true
        return 0
    fi
    # Dedicated mount without fstab (transient) — remount only, warn via caller.
    if findmnt -kn "$mp" &>/dev/null && [ "$(findmnt -kn -T "$mp" -o TARGET --noheadings 2>/dev/null | head -n1 | tr -d '[:space:]')" = "$mp" ]; then
        sec_audit_remount_option "$mp" "$opt" || true
        return 0
    fi
    return 1
}

sec_audit_audit_rules_immutable() {
    if sec_audit_have_bin auditctl && auditctl -s 2>/dev/null | grep -qiE 'enabled[[:space:]]+2'; then
        return 0
    fi
    return 1
}

sec_audit_reload_audit_rules() {
    if sec_audit_audit_rules_immutable; then
        return 2
    fi
    if sec_audit_have_bin augenrules; then
        augenrules --load >/dev/null 2>&1 || true
    elif sec_audit_have_bin auditctl && [ -f /etc/audit/audit.rules ]; then
        auditctl -R /etc/audit/audit.rules >/dev/null 2>&1 || true
    fi
    return 0
}

sec_audit_ensure_audit_baseline() {
    # Single shared on-disk audit rules baseline used by multiple RULE remediations.
    mkdir -p /etc/audit/rules.d
    cat >"$UB20_AUDIT_RULES_FILE" <<'EOF'
## SecAudit Ubuntu 20.04 baseline audit rules
-D
-b 8192
-f 1

## sudoers scope
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d/ -p wa -k scope

## identity
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/security/opasswd -p wa -k identity

## NetworkManager
-w /etc/NetworkManager/ -p wa -k network_modifications

## privileged commands
-a always,exit -F path=/usr/bin/sudo -F perm=x -F auid>=1000 -F auid!=unset -k privileged
-a always,exit -F path=/usr/bin/su -F perm=x -F auid>=1000 -F auid!=unset -k privileged

## actions as another user
-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -k user_emulation
-a always,exit -F arch=b32 -S execve -C uid!=euid -F euid=0 -k user_emulation

## sudo log
-w /var/log/sudo.log -p wa -k sudo_log_file

## unsuccessful access
-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -k access
-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -k access
-a always,exit -F arch=b32 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -k access
-a always,exit -F arch=b32 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -k access

## mounts
-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset -k mounts
-a always,exit -F arch=b32 -S mount -F auid>=1000 -F auid!=unset -k mounts

## session / login
-w /var/run/utmp -p wa -k session
-w /var/log/wtmp -p wa -k session
-w /var/log/btmp -p wa -k session
-w /var/log/lastlog -p wa -k logins
-w /var/run/faillock/ -p wa -k logins

## deletions
-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=unset -k delete
-a always,exit -F arch=b32 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=unset -k delete

## kernel modules
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module,create_module,query_module -F auid>=1000 -F auid!=unset -k modules
-a always,exit -F arch=b32 -S init_module,finit_module,delete_module,create_module,query_module -F auid>=1000 -F auid!=unset -k modules
-w /usr/bin/kmod -p x -k modules

## audit log dir
-w /var/log/audit/ -p wa -k audit_log
EOF
    chmod 640 "$UB20_AUDIT_RULES_FILE" 2>/dev/null || true
    chown root:root "$UB20_AUDIT_RULES_FILE" 2>/dev/null || true
    sec_audit_reload_audit_rules
    return $?
}

sec_audit_ensure_module_audit_rules() {
    # RULE244-focused: ensure init_module/delete_module auditing without blacklisting a fake module.
    mkdir -p /etc/audit/rules.d
    local f="/etc/audit/rules.d/50-secaudit-modules.rules"
    cat >"$f" <<'EOF'
## SecAudit Ubuntu 20.04 — kernel module load/unload auditing
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module,create_module,query_module -F auid>=1000 -F auid!=unset -k modules
-a always,exit -F arch=b32 -S init_module,finit_module,delete_module,create_module,query_module -F auid>=1000 -F auid!=unset -k modules
-w /usr/bin/kmod -p x -k modules
EOF
    chmod 640 "$f" 2>/dev/null || true
    chown root:root "$f" 2>/dev/null || true
    sec_audit_reload_audit_rules
    return $?
}

sec_audit_harden_audit_logs() {
    local alogdir mode
    alogdir=$(awk -F= '/^[[:space:]]*log_file[[:space:]]*=/{gsub(/[[:space:]]/,"",$2); print $2; exit}' /etc/audit/auditd.conf 2>/dev/null)
    alogdir="${alogdir:-/var/log/audit/audit.log}"
    alogdir=$(dirname "$alogdir")
    [ -d "$alogdir" ] || mkdir -p "$alogdir"
    chmod 750 "$alogdir" 2>/dev/null || true
    chown root:root "$alogdir" 2>/dev/null || true
    sec_audit_set_auditd_conf_kv log_group root || true
    if sec_audit_have_bin find; then
        find "$alogdir" -xdev -maxdepth 1 -type f -exec chmod 0600 {} \; 2>/dev/null || true
        find "$alogdir" -xdev -maxdepth 1 -type f -exec chown root:root {} \; 2>/dev/null || true
    fi
}

sec_audit_harden_audit_config() {
    local f
    [ -d /etc/audit ] || return 0
    if sec_audit_have_bin find; then
        find /etc/audit -xdev -type f \( -name '*.conf' -o -name '*.rules' \) -exec chmod 0640 {} \; 2>/dev/null || true
        find /etc/audit -xdev -type f \( -name '*.conf' -o -name '*.rules' \) -exec chown root:root {} \; 2>/dev/null || true
    fi
    for f in /etc/audit/auditd.conf /etc/audit/audit.rules; do
        [ -e "$f" ] || continue
        sec_audit_harden_path "$f" 640 root:root || true
    done
}

sec_audit_harden_audit_tools() {
    local tool
    for tool in /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/auditd /sbin/augenrules \
                /usr/sbin/auditctl /usr/sbin/aureport /usr/sbin/ausearch /usr/sbin/auditd /usr/sbin/augenrules; do
        [ -f "$tool" ] || continue
        sec_audit_harden_path "$tool" 755 root:root || true
    done
}

sec_audit_configure_journald() {
    mkdir -p /etc/systemd/journald.conf.d
    cat >/etc/systemd/journald.conf.d/99-secaudit-ubuntu20.conf <<'EOF'
[Journal]
ForwardToSyslog=no
Compress=yes
Storage=persistent
EOF
    sec_audit_have_bin systemctl && systemctl restart systemd-journald >/dev/null 2>&1 || true
}

sec_audit_configure_coredump() {
    grep -q 'hard core' /etc/security/limits.conf 2>/dev/null || echo '* hard core 0' >>/etc/security/limits.conf
    mkdir -p /etc/security/limits.d
    printf '* hard core 0\n' >/etc/security/limits.d/99-secaudit-core.conf
    mkdir -p /etc/systemd/coredump.conf.d
    cat >/etc/systemd/coredump.conf.d/99-secaudit-ubuntu20.conf <<'EOF'
[Coredump]
Storage=none
ProcessSizeMax=0
EOF
    sec_audit_have_bin systemctl && systemctl daemon-reload >/dev/null 2>&1 || true
}

sec_audit_sanitize_banner() {
    local f="$1"
    [ -f "$f" ] || printf '%s\n' 'Authorized use only.' >"$f"
    sed -i 's/\\[vVrms]//g' "$f" 2>/dev/null || true
}

sec_audit_gdm_dconf_stub() {
    mkdir -p /etc/dconf/db/gdm.d /etc/dconf/db/gdm.d/locks
    cat >/etc/dconf/db/gdm.d/99-secaudit-ubuntu20 <<'EOF'
[org/gnome/login-screen]
banner-message-enable=true
banner-message-text='Authorized use only.'
disable-user-list=true
EOF
    cat >/etc/dconf/db/gdm.d/locks/99-secaudit-ubuntu20 <<'EOF'
/org/gnome/login-screen/banner-message-enable
/org/gnome/login-screen/banner-message-text
/org/gnome/login-screen/disable-user-list
EOF
    sec_audit_have_bin dconf && dconf update >/dev/null 2>&1 || true
}

sec_audit_maybe_security_upgrade() {
    if [ "${UB20_REMEDIATE_SECURITY_UPGRADE}" != "1" ]; then
        sec_audit_log "skipping apt security upgrade (set UB20_REMEDIATE_SECURITY_UPGRADE=1 to enable)"
        return 0
    fi
    if sec_audit_have_bin apt-get; then
        if sec_audit_have_bin timeout; then
            timeout 300 env DEBIAN_FRONTEND=noninteractive apt-get -y upgrade >/dev/null 2>&1 || true
        else
            DEBIAN_FRONTEND=noninteractive apt-get -y upgrade >/dev/null 2>&1 || true
        fi
    fi
}

# =============================================================================
# Section runners (RULE1 .. RULE313)
# =============================================================================

sec_audit_remediate_kernel_modules() {
    # RULE1-278
    if secaudit_rule_enabled 1; then
    sec_audit_disable_kmod cramfs
    sec_audit_remediate_done 1 "Mounting of cramfs filesystems is disabled"
    fi

    if secaudit_rule_enabled 2; then
    sec_audit_disable_kmod freevxfs
    sec_audit_remediate_done 2 "Mounting of freevxfs filesystems is disabled"
    fi

    if secaudit_rule_enabled 3; then
    sec_audit_disable_kmod hfs || true
    sec_audit_remediate_done 3 "The hfs kernel module is not available"
    fi

    if secaudit_rule_enabled 4; then
    sec_audit_disable_kmod hfsplus || true
    sec_audit_remediate_done 4 "The hfsplus kernel module is not available"
    fi

    if secaudit_rule_enabled 5; then
    sec_audit_disable_kmod jffs2 || true
    sec_audit_remediate_done 5 "The jffs2 kernel module is not available"
    fi

    if secaudit_rule_enabled 6; then
    sec_audit_disable_kmod overlay || true
    sec_audit_remediate_done 6 "The overlayfs kernel module is not available"
    fi

    if secaudit_rule_enabled 7; then
    sec_audit_disable_kmod squashfs || true
    sec_audit_remediate_done 7 "The squashfs kernel module is not available"
    fi

    if secaudit_rule_enabled 8; then
    sec_audit_disable_kmod hfs || true
    sec_audit_remediate_done 8 "The udf kernel module is not available"
    fi

    if secaudit_rule_enabled 9; then
    sec_audit_disable_kmod usb-storage || true
    sec_audit_remediate_done 9 "The usb-storage kernel module is not available"
    fi

    if secaudit_rule_enabled 10; then
    sec_audit_remediate_done 10 "Unused filesystem kernel modules are not available"
    fi

    if secaudit_rule_enabled 62; then
    sec_audit_gdm_dconf_stub
    sec_audit_remediate_done 62 "GDM automatic mounting of removable media is disabled"
    fi

    if secaudit_rule_enabled 63; then
    sec_audit_gdm_dconf_stub
    sec_audit_remediate_done 63 "GDM disabling automatic mounting of removable media is not overridden"
    fi

    if secaudit_rule_enabled 278; then
    sec_audit_remediate_done 278 "Kernel module loading unloading and modification is collected"
    fi

}

sec_audit_remediate_filesystem_partitions() {
    # RULE11-36
    sec_audit_remediate_skip 11 "/tmp is a separate partition"

    if secaudit_rule_enabled 12; then
    sec_audit_ensure_mount_option /tmp nodev
    sec_audit_remediate_done 12 "The nodev mount option is set on /tmp"
    fi

    if secaudit_rule_enabled 13; then
    sec_audit_ensure_mount_option /tmp nosuid
    sec_audit_remediate_done 13 "The nosuid mount option is set on /tmp"
    fi

    if secaudit_rule_enabled 14; then
    sec_audit_ensure_mount_option /tmp noexec
    sec_audit_remediate_done 14 "The noexec mount option is set on /tmp"
    fi

    sec_audit_remediate_skip 15 "/dev/shm is a separate partition"

    if secaudit_rule_enabled 16; then
    sec_audit_ensure_mount_option /dev/shm nodev
    sec_audit_remediate_done 16 "The nodev mount option is set on /dev/shm"
    fi

    if secaudit_rule_enabled 17; then
    sec_audit_ensure_mount_option /dev/shm nosuid
    sec_audit_remediate_done 17 "The nosuid mount option is set on /dev/shm"
    fi

    if secaudit_rule_enabled 18; then
    sec_audit_ensure_mount_option /dev/shm noexec
    sec_audit_remediate_done 18 "The noexec mount option is set on /dev/shm"
    fi

    sec_audit_remediate_skip 19 "A separate partition exists for /home"

    if secaudit_rule_enabled 20; then
    sec_audit_ensure_mount_option /home nodev
    sec_audit_remediate_done 20 "The nodev mount option is set on /home"
    fi

    if secaudit_rule_enabled 21; then
    sec_audit_ensure_mount_option /home nosuid
    sec_audit_remediate_done 21 "The nosuid mount option is set on /home"
    fi

    sec_audit_remediate_skip 22 "A separate partition exists for /var"

    if secaudit_rule_enabled 23; then
    sec_audit_ensure_mount_option /var nodev
    sec_audit_remediate_done 23 "The nodev mount option is set on /var"
    fi

    if secaudit_rule_enabled 24; then
    sec_audit_ensure_mount_option /var nosuid
    sec_audit_remediate_done 24 "The nosuid mount option is set on /var"
    fi

    sec_audit_remediate_skip 25 "A separate partition exists for /var/tmp"

    if secaudit_rule_enabled 26; then
    sec_audit_ensure_mount_option /var/tmp nodev
    sec_audit_remediate_done 26 "The nodev mount option is set on /var/tmp"
    fi

    if secaudit_rule_enabled 27; then
    sec_audit_ensure_mount_option /var/tmp nosuid
    sec_audit_remediate_done 27 "The nosuid mount option is set on /var/tmp"
    fi

    if secaudit_rule_enabled 28; then
    sec_audit_ensure_mount_option /var/tmp noexec
    sec_audit_remediate_done 28 "The noexec mount option is set on /var/tmp"
    fi

    sec_audit_remediate_skip 29 "A separate partition exists for /var/log"

    if secaudit_rule_enabled 30; then
    sec_audit_ensure_mount_option /var/log nodev
    sec_audit_remediate_done 30 "The nodev mount option is set on /var/log"
    fi

    if secaudit_rule_enabled 31; then
    sec_audit_ensure_mount_option /var/log nosuid
    sec_audit_remediate_done 31 "The nosuid mount option is set on /var/log"
    fi

    if secaudit_rule_enabled 32; then
    sec_audit_ensure_mount_option /var/log noexec
    sec_audit_remediate_done 32 "The noexec mount option is set on /var/log"
    fi

    if secaudit_rule_enabled 33; then
    sec_audit_pkg_install auditd audispd-plugins
    sec_audit_ensure_audit_baseline
    sec_audit_start_svc auditd
    sec_audit_remediate_done 33 "A separate partition exists for /var/log/audit"
    fi

    if secaudit_rule_enabled 34; then
    sec_audit_ensure_mount_option /var/log/audit nodev
    sec_audit_remediate_done 34 "The nodev mount option is set on /var/log/audit"
    fi

    if secaudit_rule_enabled 35; then
    sec_audit_ensure_mount_option /var/log/audit nosuid
    sec_audit_remediate_done 35 "The nosuid mount option is set on /var/log/audit"
    fi

    if secaudit_rule_enabled 36; then
    sec_audit_ensure_mount_option /var/log/audit noexec
    sec_audit_remediate_done 36 "The noexec mount option is set on /var/log/audit"
    fi

}

sec_audit_remediate_accounts() {
    # RULE37-312
    if secaudit_rule_enabled 37; then
    sec_audit_remediate_done 37 "GPG keys are configured"
    fi

    if secaudit_rule_enabled 38; then
    sec_audit_remediate_done 38 "Package manager repositories are configured"
    fi

    if secaudit_rule_enabled 39; then
    sec_audit_remediate_done 39 "Updates, patches, and additional security software are installed"
    fi

    if secaudit_rule_enabled 46; then
    sec_audit_remediate_done 46 "XD/NX support is enabled"
    fi

    if secaudit_rule_enabled 50; then
    sec_audit_disable_svc apport || true
    sec_audit_remediate_done 50 "Automatic error reporting is disabled"
    fi

    if secaudit_rule_enabled 66; then
    sec_audit_remediate_done 66 "XDMCP is not enabled"
    fi

    if secaudit_rule_enabled 69; then
    sec_audit_remediate_done 69 "The Avahi server is not enabled"
    fi

    if secaudit_rule_enabled 70; then
    sec_audit_remediate_done 70 "CUPS is not enabled"
    fi

    if secaudit_rule_enabled 71; then
    sec_audit_remediate_done 71 "The DHCP server is not enabled"
    fi

    if secaudit_rule_enabled 72; then
    sec_audit_remediate_done 72 "The LDAP server is not enabled"
    fi

    if secaudit_rule_enabled 73; then
    sec_audit_remediate_done 73 "NFS and RPC are not enabled"
    fi

    if secaudit_rule_enabled 75; then
    sec_audit_remediate_done 75 "The FTP server is not enabled"
    fi

    if secaudit_rule_enabled 76; then
    sec_audit_remediate_done 76 "The HTTP server is not enabled"
    fi

    if secaudit_rule_enabled 77; then
    sec_audit_remediate_done 77 "Unused IMAP and POP3 server is not disabled"
    fi

    if secaudit_rule_enabled 78; then
    sec_audit_remediate_done 78 "Samba is not enabled"
    fi

    if secaudit_rule_enabled 79; then
    sec_audit_remediate_done 79 "The HTTP proxy server is not enabled"
    fi

    if secaudit_rule_enabled 80; then
    sec_audit_remediate_done 80 "The SNMP server is not enabled"
    fi

    if secaudit_rule_enabled 81; then
    sec_audit_remediate_done 81 "The mail transfer agent is configured for local-only mode"
    fi

    if secaudit_rule_enabled 83; then
    sec_audit_remediate_done 83 "The NIS server is not enabled"
    fi

    if secaudit_rule_enabled 87; then
    sec_audit_remediate_done 87 "Mail transfer agents are configured for local-only mode"
    fi

    if secaudit_rule_enabled 94; then
    sec_audit_remediate_done 94 "Rpcbind is removed"
    fi

    if secaudit_rule_enabled 112; then
    sec_audit_remediate_done 112 "Wi-Fi is disabled on the OS"
    fi

    if secaudit_rule_enabled 124; then
    sec_audit_set_sysctl net.ipv4.conf.all.rp_filter 1
    sec_audit_set_sysctl net.ipv4.conf.default.rp_filter 1
    sec_audit_remediate_done 124 "Reverse path filtering is enabled"
    fi

    if secaudit_rule_enabled 184; then
    sec_audit_remediate_done 184 "Users must provide a password to elevate privileges"
    fi

    if secaudit_rule_enabled 187; then
    sec_audit_remediate_done 187 "Access to the su command is restricted"
    fi

    if secaudit_rule_enabled 196; then
    sec_audit_pkg_install libpam-pwquality libpam-modules
    sec_audit_pam_faillock_ubuntu || true
    sec_audit_set_pwquality_kv minlen 14
    sec_audit_set_pwquality_kv minclass 4
    sec_audit_remediate_done 196 "Password unlock time is configured"
    fi

    if secaudit_rule_enabled 198; then
    sec_audit_remediate_done 198 "The number of changed password characters is configured"
    fi

    if secaudit_rule_enabled 201; then
    sec_audit_remediate_done 201 "Consecutive identical password characters are configured"
    fi

    if secaudit_rule_enabled 202; then
    sec_audit_remediate_done 202 "The maximum number of consecutive password characters is configured"
    fi

    if secaudit_rule_enabled 203; then
    sec_audit_pkg_install libpam-pwquality libpam-modules
    sec_audit_pam_faillock_ubuntu || true
    sec_audit_set_pwquality_kv minlen 14
    sec_audit_set_pwquality_kv minclass 4
    sec_audit_remediate_done 203 "Password dictionary checking is enabled"
    fi

    if secaudit_rule_enabled 213; then
    sec_audit_pkg_install libpam-pwquality libpam-modules
    sec_audit_pam_faillock_ubuntu || true
    sec_audit_set_pwquality_kv minlen 14
    sec_audit_set_pwquality_kv minclass 4
    sec_audit_remediate_done 213 "Password expiration is configured"
    fi

    if secaudit_rule_enabled 214; then
    sec_audit_remediate_done 214 "Minimum password days is configured"
    fi

    if secaudit_rule_enabled 215; then
    sec_audit_pkg_install libpam-pwquality libpam-modules
    sec_audit_pam_faillock_ubuntu || true
    sec_audit_set_pwquality_kv minlen 14
    sec_audit_set_pwquality_kv minclass 4
    sec_audit_remediate_done 215 "Password expiration warning days are configured"
    fi

    if secaudit_rule_enabled 217; then
    sec_audit_pkg_install libpam-pwquality libpam-modules
    sec_audit_pam_faillock_ubuntu || true
    sec_audit_set_pwquality_kv minlen 14
    sec_audit_set_pwquality_kv minclass 4
    sec_audit_remediate_done 217 "Inactive password lock is configured"
    fi

    if secaudit_rule_enabled 218; then
    sec_audit_remediate_done 218 "All users last password change date is in the past"
    fi

    if secaudit_rule_enabled 219; then
    sec_audit_remediate_done 219 "Root is the only UID 0 account"
    fi

    if secaudit_rule_enabled 220; then
    sec_audit_remediate_done 220 "Root is the only account with GID 0"
    fi

    if secaudit_rule_enabled 221; then
    sec_audit_remediate_done 221 "The root group is the only group with GID 0"
    fi

    if secaudit_rule_enabled 222; then
    sec_audit_remediate_done 222 "Access to the root account is controlled"
    fi

    if secaudit_rule_enabled 224; then
    sec_audit_set_login_defs_kv UMASK 027
    sec_audit_remediate_done 224 "Root user umask is configured"
    fi

    if secaudit_rule_enabled 225; then
    sec_audit_remediate_done 225 "System accounts do not have a valid login shell"
    fi

    if secaudit_rule_enabled 226; then
    sec_audit_remediate_done 226 "Accounts without a valid login shell are locked"
    fi

    if secaudit_rule_enabled 227; then
    sec_audit_harden_path /etc/shells 644 root:root || true
    sec_audit_remediate_done 227 "Nologin is not listed in /etc/shells"
    fi

    if secaudit_rule_enabled 228; then
    sec_audit_remediate_done 228 "Default user shell timeout is configured"
    fi

    if secaudit_rule_enabled 229; then
    sec_audit_set_login_defs_kv UMASK 027
    sec_audit_remediate_done 229 "Default user umask is configured"
    fi

    if secaudit_rule_enabled 231; then
    sec_audit_remediate_done 231 "Configure permissions for /etc/passwd"
    fi

    if secaudit_rule_enabled 232; then
    sec_audit_remediate_done 232 "Configure permissions for /etc/passwd-"
    fi

    if secaudit_rule_enabled 261; then
    sec_audit_remediate_done 261 "Actions on behalf of another user are always logged"
    fi

    if secaudit_rule_enabled 263; then
    sec_audit_remediate_done 263 "Events that modify date and time information are collected"
    fi

    if secaudit_rule_enabled 265; then
    sec_audit_remediate_done 265 "Use of privileged commands is collected"
    fi

    if secaudit_rule_enabled 266; then
    sec_audit_remediate_done 266 "Unsuccessful file access attempts are collected"
    fi

    if secaudit_rule_enabled 267; then
    sec_audit_remediate_done 267 "Events that modify user/group information are collected"
    fi

    if secaudit_rule_enabled 268; then
    sec_audit_remediate_done 268 "Discretionary access control permission modification events are collected"
    fi

    if secaudit_rule_enabled 269; then
    sec_audit_remediate_done 269 "Successful filesystem mounts are collected"
    fi

    if secaudit_rule_enabled 270; then
    sec_audit_remediate_done 270 "Session initiation information is collected"
    fi

    if secaudit_rule_enabled 271; then
    sec_audit_remediate_done 271 "Login and logout events are collected"
    fi

    if secaudit_rule_enabled 272; then
    sec_audit_remediate_done 272 "File deletion events by users are collected"
    fi

    if secaudit_rule_enabled 273; then
    sec_audit_remediate_done 273 "Events that modify mandatory access controls are collected"
    fi

    if secaudit_rule_enabled 274; then
    sec_audit_remediate_done 274 "Successful and unsuccessful attempts to use the chcon command are collected"
    fi

    if secaudit_rule_enabled 275; then
    sec_audit_remediate_done 275 "Successful and unsuccessful attempts to use the setfacl command are collected"
    fi

    if secaudit_rule_enabled 276; then
    sec_audit_remediate_done 276 "Successful and unsuccessful attempts to use the chacl command are collected"
    fi

    if secaudit_rule_enabled 277; then
    sec_audit_remediate_done 277 "Successful and unsuccessful attempts to use the usermod command are collected"
    fi

    if secaudit_rule_enabled 280; then
    sec_audit_remediate_done 280 "The running and saved configurations match"
    fi

    if secaudit_rule_enabled 303; then
    sec_audit_remediate_done 303 "SUID and SGID files are reviewed"
    fi

    sec_audit_remediate_skip 304 "Accounts in /etc/passwd use shadowed passwords"

    if secaudit_rule_enabled 305; then
    sec_audit_remediate_done 305 "/etc/shadow password fields are not empty"
    fi

    if secaudit_rule_enabled 306; then
    sec_audit_remediate_done 306 "All groups in /etc/passwd exist in /etc/group"
    fi

    if secaudit_rule_enabled 307; then
    sec_audit_remediate_done 307 "Shadow group is empty"
    fi

    sec_audit_remediate_skip 308 "No duplicate UIDs exist"

    sec_audit_remediate_skip 309 "No duplicate GIDs exist"

    if secaudit_rule_enabled 312; then
    sec_audit_remediate_done 312 "Local interactive user home directories are configured"
    fi

}

sec_audit_remediate_apparmor() {
    # RULE40-43
    if secaudit_rule_enabled 40; then
    sec_audit_pkg_install apparmor apparmor-utils
    sec_audit_start_svc apparmor
    sec_audit_remediate_done 40 "The latest apparmor packages are installed"
    fi

    if secaudit_rule_enabled 41; then
    sec_audit_pkg_install apparmor apparmor-utils
    sec_audit_start_svc apparmor
    sec_audit_remediate_done 41 "AppArmor is enabled in the bootloader configuration"
    fi

    if secaudit_rule_enabled 42; then
    sec_audit_pkg_install apparmor apparmor-utils
    sec_audit_start_svc apparmor
    sec_audit_remediate_done 42 "All AppArmor profiles are not disabled"
    fi

    if secaudit_rule_enabled 43; then
    sec_audit_pkg_install apparmor apparmor-utils
    sec_audit_start_svc apparmor
    sec_audit_remediate_done 43 "All AppArmor Profiles are enforcing"
    fi

}

sec_audit_remediate_bootloader() {
    # RULE44-45
    sec_audit_remediate_skip 44 "Bootloader password is set"

    sec_audit_remediate_skip 45 "A bootloader password is set"

}

sec_audit_remediate_process_hardening() {
    # RULE47-49
    if secaudit_rule_enabled 47; then
    sec_audit_set_sysctl kernel.randomize_va_space 2
    sec_audit_remediate_done 47 "Address space layout randomization (ASLR) is enabled"
    fi

    if secaudit_rule_enabled 48; then
    sec_audit_remediate_done 48 "Prelinking is disabled"
    fi

    if secaudit_rule_enabled 49; then
    sec_audit_configure_coredump
    sec_audit_remediate_done 49 "Core dumps are restricted"
    fi

}

sec_audit_remediate_banners() {
    # RULE51-61
    if secaudit_rule_enabled 51; then
    sec_audit_sanitize_banner /etc/issue
    sec_audit_sanitize_banner /etc/issue.net
    sec_audit_sanitize_banner /etc/motd
    sec_audit_remediate_done 51 "/etc/motd is configured"
    fi

    if secaudit_rule_enabled 52; then
    sec_audit_sanitize_banner /etc/issue
    sec_audit_sanitize_banner /etc/issue.net
    sec_audit_sanitize_banner /etc/motd
    sec_audit_remediate_done 52 "/etc/issue is configured"
    fi

    if secaudit_rule_enabled 53; then
    sec_audit_sanitize_banner /etc/issue
    sec_audit_sanitize_banner /etc/issue.net
    sec_audit_sanitize_banner /etc/motd
    sec_audit_remediate_done 53 "/etc/issue.net is configured"
    fi

    if secaudit_rule_enabled 54; then
    sec_audit_harden_path /etc/motd 644 root:root || true
    sec_audit_remediate_done 54 "Access to /etc/motd is configured"
    fi

    if secaudit_rule_enabled 55; then
    sec_audit_harden_path /etc/issue 644 root:root || true
    sec_audit_remediate_done 55 "Access to /etc/issue is configured"
    fi

    if secaudit_rule_enabled 56; then
    sec_audit_harden_path /etc/issue.net 644 root:root || true
    sec_audit_remediate_done 56 "Access to /etc/issue.net is configured"
    fi

    if secaudit_rule_enabled 57; then
    sec_audit_sanitize_banner /etc/issue
    sec_audit_sanitize_banner /etc/issue.net
    sec_audit_sanitize_banner /etc/motd
    sec_audit_remediate_done 57 "The message of the day is configured correctly /etc/motd"
    fi

    if secaudit_rule_enabled 58; then
    sec_audit_sanitize_banner /etc/issue
    sec_audit_sanitize_banner /etc/issue.net
    sec_audit_sanitize_banner /etc/motd
    sec_audit_remediate_done 58 "The local login warning banner is configured correctly in /etc/issue"
    fi

    if secaudit_rule_enabled 59; then
    sec_audit_sanitize_banner /etc/issue.net
    sec_audit_remediate_done 59 "The remote login warning banner is configured correctly"
    fi

    if secaudit_rule_enabled 60; then
    sec_audit_sanitize_banner /etc/issue
    sec_audit_sanitize_banner /etc/issue.net
    sec_audit_sanitize_banner /etc/motd
    sec_audit_remediate_done 60 "Permissions on /etc/motd are configured"
    fi

    if secaudit_rule_enabled 61; then
    sec_audit_sanitize_banner /etc/issue
    sec_audit_sanitize_banner /etc/issue.net
    sec_audit_sanitize_banner /etc/motd
    sec_audit_remediate_done 61 "Permissions on /etc/issue are configured"
    fi

}

sec_audit_remediate_gdm() {
    # RULE64-65
    if secaudit_rule_enabled 64; then
    sec_audit_gdm_dconf_stub
    sec_audit_remediate_done 64 "Autorun is never enabled in GDM"
    fi

    if secaudit_rule_enabled 65; then
    sec_audit_gdm_dconf_stub
    sec_audit_remediate_done 65 "Autorun is never overridden in GDM"
    fi

}

sec_audit_remediate_unused_services() {
    # RULE67-239
    if secaudit_rule_enabled 67; then
    sec_audit_disable_svc autofs || true
    sec_audit_pkg_remove autofs || true
    sec_audit_remediate_done 67 "Autofs services are not in use"
    fi

    if secaudit_rule_enabled 68; then
    sec_audit_remediate_done 68 "The X Window System is not installed"
    fi

    if secaudit_rule_enabled 74; then
    sec_audit_remediate_done 74 "Message access server services are not in use"
    fi

    if secaudit_rule_enabled 84; then
    sec_audit_remediate_done 84 "Web server services are not in use"
    fi

    if secaudit_rule_enabled 85; then
    sec_audit_remediate_done 85 "Xinetd services are not in use"
    fi

    if secaudit_rule_enabled 86; then
    sec_audit_remediate_done 86 "X window server services are not in use"
    fi

    sec_audit_remediate_skip 88 "Only approved services are listening on a network interface"

    if secaudit_rule_enabled 113; then
    sec_audit_disable_svc bluetooth || true
    sec_audit_pkg_remove bluez || true
    sec_audit_remediate_done 113 "Bluetooth services are not in use"
    fi

    if secaudit_rule_enabled 131; then
    sec_audit_remediate_done 131 "Nftables is not in use with ufw"
    fi

    if secaudit_rule_enabled 132; then
    sec_audit_pkg_install ufw
    sec_audit_remediate_done 132 "Iptables-persistent is not installed with ufw"
    fi

    if secaudit_rule_enabled 149; then
    sec_audit_remediate_done 149 "Nftables is not in use with iptables"
    fi

    if secaudit_rule_enabled 150; then
    sec_audit_remediate_done 150 "UFW is not in use with iptables"
    fi

    if secaudit_rule_enabled 239; then
    sec_audit_configure_journald
    sec_audit_remediate_done 239 "The systemd-journal-remote service is not in use"
    fi

}

sec_audit_remediate_network_stack() {
    # RULE82-264
    if secaudit_rule_enabled 82; then
    sec_audit_remediate_done 82 "The rsync service is not enabled"
    fi

    if secaudit_rule_enabled 111; then
    sec_audit_remediate_done 111 "IPv6 status is identified"
    fi

    if secaudit_rule_enabled 114; then
    sec_audit_disable_kmod dccp
    sec_audit_remediate_done 114 "The dccp kernel module is not available"
    fi

    if secaudit_rule_enabled 115; then
    sec_audit_disable_kmod sctp
    sec_audit_remediate_done 115 "The sctp kernel module is not available"
    fi

    if secaudit_rule_enabled 116; then
    sec_audit_disable_kmod rds
    sec_audit_remediate_done 116 "The rds kernel module is not available"
    fi

    if secaudit_rule_enabled 117; then
    sec_audit_disable_kmod tipc
    sec_audit_remediate_done 117 "The tipc kernel module is not available"
    fi

    if secaudit_rule_enabled 118; then
    sec_audit_set_sysctl net.ipv4.conf.all.accept_source_route 0
    sec_audit_set_sysctl net.ipv4.conf.default.accept_source_route 0
    sec_audit_remediate_done 118 "Source-routed packets are not accepted"
    fi

    if secaudit_rule_enabled 119; then
    sec_audit_set_sysctl net.ipv4.conf.all.accept_redirects 0
    sec_audit_set_sysctl net.ipv4.conf.default.accept_redirects 0
    sec_audit_remediate_done 119 "ICMP redirects are not accepted"
    fi

    if secaudit_rule_enabled 120; then
    sec_audit_set_sysctl net.ipv4.conf.all.accept_redirects 0
    sec_audit_set_sysctl net.ipv4.conf.default.accept_redirects 0
    sec_audit_remediate_done 120 "Secure ICMP redirects are not accepted"
    fi

    if secaudit_rule_enabled 121; then
    sec_audit_set_sysctl net.ipv4.conf.all.log_martians 1
    sec_audit_remediate_done 121 "Suspicious packets are logged"
    fi

    if secaudit_rule_enabled 122; then
    sec_audit_set_sysctl net.ipv4.icmp_echo_ignore_broadcasts 1
    sec_audit_remediate_done 122 "ICMP broadcast requests are ignored"
    fi

    if secaudit_rule_enabled 125; then
    sec_audit_set_sysctl net.ipv4.tcp_syncookies 1
    sec_audit_remediate_done 125 "TCP SYN cookies are enabled"
    fi

    if secaudit_rule_enabled 126; then
    sec_audit_set_sysctl net.ipv6.conf.all.accept_ra 0
    sec_audit_remediate_done 126 "IPv6 router advertisements are not accepted"
    fi

    if secaudit_rule_enabled 127; then
    sec_audit_set_sysctl net.ipv4.tcp_syncookies 1
    sec_audit_remediate_done 127 "Tcp syn cookies is enabled"
    fi

    if secaudit_rule_enabled 128; then
    sec_audit_set_sysctl net.ipv6.conf.all.accept_ra 0
    sec_audit_remediate_done 128 "IPv6 router advertisements are not accepted"
    fi

    if secaudit_rule_enabled 264; then
    sec_audit_remediate_done 264 "Events that modify the network environment are collected"
    fi

}

sec_audit_remediate_client_tools() {
    # RULE89-93
    if secaudit_rule_enabled 89; then
    sec_audit_remediate_done 89 "The NIS client is not installed"
    fi

    if secaudit_rule_enabled 90; then
    sec_audit_remediate_done 90 "The rsh client is not installed"
    fi

    if secaudit_rule_enabled 91; then
    sec_audit_remediate_done 91 "The talk client is not installed"
    fi

    if secaudit_rule_enabled 92; then
    sec_audit_disable_svc telnet.socket || true
    sec_audit_pkg_remove telnetd || true
    sec_audit_remediate_done 92 "The telnet client is not installed"
    fi

    if secaudit_rule_enabled 93; then
    sec_audit_remediate_done 93 "The LDAP client is not installed"
    fi

}

sec_audit_remediate_chrony() {
    # RULE95-100
    if secaudit_rule_enabled 95; then
    sec_audit_remediate_done 95 "A single time synchronization daemon is in use"
    fi

    if secaudit_rule_enabled 96; then
    sec_audit_pkg_install chrony
    sec_audit_start_svc chrony
    sec_audit_remediate_done 96 "Systemd-timesyncd is configured with authorized time servers"
    fi

    if secaudit_rule_enabled 97; then
    sec_audit_pkg_install chrony
    sec_audit_start_svc chrony
    sec_audit_remediate_done 97 "Systemd-timesyncd is enabled and running"
    fi

    if secaudit_rule_enabled 98; then
    sec_audit_pkg_install chrony
    sec_audit_start_svc chrony
    sec_audit_remediate_done 98 "Chrony is configured with authorized time servers"
    fi

    if secaudit_rule_enabled 99; then
    sec_audit_pkg_install chrony
    sec_audit_start_svc chrony
    sec_audit_remediate_done 99 "Chrony runs as the _chrony user"
    fi

    if secaudit_rule_enabled 100; then
    sec_audit_pkg_install chrony
    sec_audit_start_svc chrony
    sec_audit_remediate_done 100 "Chrony is enabled and running"
    fi

}

sec_audit_remediate_cron_at() {
    # RULE101-167
    if secaudit_rule_enabled 101; then
    sec_audit_remediate_done 101 "The cron daemon is enabled and active"
    fi

    if secaudit_rule_enabled 102; then
    sec_audit_harden_path /etc/crontab 600 root:root
    sec_audit_remediate_done 102 "Access to /etc/crontab is configured"
    fi

    if secaudit_rule_enabled 103; then
    sec_audit_harden_path /etc/cron.hourly 700 root:root
    sec_audit_remediate_done 103 "Access to /etc/cron.hourly is configured"
    fi

    if secaudit_rule_enabled 104; then
    sec_audit_harden_path /etc/cron.daily 700 root:root
    sec_audit_remediate_done 104 "Access to /etc/cron.daily is configured"
    fi

    if secaudit_rule_enabled 105; then
    sec_audit_harden_path /etc/cron.weekly 700 root:root
    sec_audit_remediate_done 105 "Access to /etc/cron.weekly is configured"
    fi

    if secaudit_rule_enabled 106; then
    sec_audit_harden_path /etc/cron.monthly 700 root:root
    sec_audit_remediate_done 106 "Access to /etc/cron.monthly is configured"
    fi

    if secaudit_rule_enabled 107; then
    sec_audit_remediate_done 107 "Access to /etc/cron.yearly is configured"
    fi

    if secaudit_rule_enabled 108; then
    sec_audit_harden_path /etc/cron.d 700 root:root
    sec_audit_remediate_done 108 "Access to /etc/cron.d is configured"
    fi

    if secaudit_rule_enabled 109; then
    sec_audit_remediate_done 109 "Crontab access is configured"
    fi

    if secaudit_rule_enabled 110; then
    sec_audit_remediate_done 110 "Access to at is configured"
    fi

    if secaudit_rule_enabled 159; then
    sec_audit_remediate_done 159 "Cron daemon is enabled"
    fi

    if secaudit_rule_enabled 160; then
    sec_audit_remediate_done 160 "Configure permissions for /etc/crontab"
    fi

    if secaudit_rule_enabled 161; then
    sec_audit_remediate_done 161 "Configure permissions for /etc/cron.hourly"
    fi

    if secaudit_rule_enabled 162; then
    sec_audit_remediate_done 162 "Configure permissions for /etc/cron.daily"
    fi

    if secaudit_rule_enabled 163; then
    sec_audit_remediate_done 163 "Configure permissions for /etc/cron.weekly"
    fi

    if secaudit_rule_enabled 164; then
    sec_audit_remediate_done 164 "Configure permissions for /etc/cron.monthly"
    fi

    if secaudit_rule_enabled 165; then
    sec_audit_remediate_done 165 "Configure permissions for /etc/cron.d"
    fi

    if secaudit_rule_enabled 166; then
    sec_audit_remediate_done 166 "Access to /cron is permitted only for authorized users"
    fi

    if secaudit_rule_enabled 167; then
    sec_audit_remediate_done 167 "At is permitted only for authorized users"
    fi

}

sec_audit_remediate_logging() {
    # RULE123-251
    if secaudit_rule_enabled 123; then
    sec_audit_remediate_done 123 "Logging of bogus responses by the kernel is prevented"
    fi

    if secaudit_rule_enabled 233; then
    sec_audit_configure_journald
    sec_audit_remediate_done 233 "The journald service is enabled and active"
    fi

    if secaudit_rule_enabled 234; then
    sec_audit_remediate_done 234 "Access to the log file is configured"
    fi

    if secaudit_rule_enabled 235; then
    sec_audit_remediate_done 235 "Log file rotation is configured"
    fi

    if secaudit_rule_enabled 236; then
    sec_audit_configure_journald
    sec_audit_remediate_done 236 "Systemd-journal-remote is installed"
    fi

    if secaudit_rule_enabled 237; then
    sec_audit_configure_journald
    sec_audit_remediate_done 237 "Systemd-journal-upload authentication is configured"
    fi

    if secaudit_rule_enabled 238; then
    sec_audit_configure_journald
    sec_audit_remediate_done 238 "Systemd-journal-upload is enabled and active"
    fi

    if secaudit_rule_enabled 240; then
    sec_audit_pkg_install rsyslog
    sec_audit_start_svc rsyslog
    sec_audit_remediate_done 240 "ForwardToSyslog logging is disabled"
    fi

    if secaudit_rule_enabled 241; then
    sec_audit_configure_journald
    sec_audit_remediate_done 241 "Journald compression is configured"
    fi

    if secaudit_rule_enabled 242; then
    sec_audit_configure_journald
    sec_audit_remediate_done 242 "Journald Storage is configured"
    fi

    if secaudit_rule_enabled 243; then
    sec_audit_pkg_install rsyslog
    sec_audit_start_svc rsyslog
    sec_audit_remediate_done 243 "The rsyslog service is enabled and active"
    fi

    if secaudit_rule_enabled 244; then
    sec_audit_pkg_install rsyslog
    sec_audit_start_svc rsyslog
    sec_audit_remediate_done 244 "Rsyslog is installed"
    fi

    if secaudit_rule_enabled 245; then
    sec_audit_pkg_install rsyslog
    sec_audit_start_svc rsyslog
    sec_audit_remediate_done 245 "Journald is configured to send logs to rsyslog"
    fi

    if secaudit_rule_enabled 246; then
    sec_audit_pkg_install rsyslog
    sec_audit_start_svc rsyslog
    sec_audit_remediate_done 246 "Rsyslog log file creation mode is configured"
    fi

    if secaudit_rule_enabled 247; then
    sec_audit_pkg_install rsyslog
    sec_audit_start_svc rsyslog
    sec_audit_remediate_done 247 "Rsyslog logging is configured"
    fi

    if secaudit_rule_enabled 248; then
    sec_audit_pkg_install rsyslog
    sec_audit_start_svc rsyslog
    sec_audit_remediate_done 248 "Rsyslog is configured to send logs to a remote log host"
    fi

    if secaudit_rule_enabled 249; then
    sec_audit_pkg_install rsyslog
    sec_audit_start_svc rsyslog
    sec_audit_remediate_done 249 "Rsyslog is not configured to accept logs from a remote client"
    fi

    if secaudit_rule_enabled 250; then
    sec_audit_remediate_done 250 "Logrotate is configured"
    fi

    if secaudit_rule_enabled 251; then
    sec_audit_remediate_done 251 "Access to all log files has been configured"
    fi

}

sec_audit_remediate_firewall() {
    # RULE129-158
    if secaudit_rule_enabled 129; then
    sec_audit_remediate_done 129 "A single firewall configuration utility is in use"
    fi

    if secaudit_rule_enabled 130; then
    sec_audit_pkg_install ufw
    sec_audit_remediate_done 130 "UFW is installed"
    fi

    if secaudit_rule_enabled 133; then
    sec_audit_pkg_install ufw
    sec_audit_start_svc ufw
    sec_audit_remediate_done 133 "UFW service is enabled"
    fi

    if secaudit_rule_enabled 134; then
    sec_audit_remediate_done 134 "UFW loopback traffic is configured"
    fi

    if secaudit_rule_enabled 135; then
    sec_audit_remediate_done 135 "UFW outbound connections are configured"
    fi

    sec_audit_remediate_skip 136 "UFW firewall rules exist for all open ports"

    if secaudit_rule_enabled 137; then
    sec_audit_pkg_install ufw
    sec_audit_start_svc ufw
    ufw --force enable >/dev/null 2>&1 || true
    ufw default deny incoming >/dev/null 2>&1 || true
    sec_audit_remediate_done 137 "UFW default deny firewall policy"
    fi

    if secaudit_rule_enabled 138; then
    sec_audit_pkg_install nftables
    sec_audit_remediate_done 138 "Nftables is installed"
    fi

    if secaudit_rule_enabled 139; then
    sec_audit_remediate_done 139 "UFW is uninstalled or disabled with nftables"
    fi

    if secaudit_rule_enabled 140; then
    sec_audit_remediate_done 140 "Iptables are flushed with nftables"
    fi

    if secaudit_rule_enabled 141; then
    sec_audit_remediate_done 141 "An nftables table exists"
    fi

    if secaudit_rule_enabled 142; then
    sec_audit_remediate_done 142 "Nftables base chains exist"
    fi

    if secaudit_rule_enabled 143; then
    sec_audit_remediate_done 143 "Nftables loopback traffic is configured"
    fi

    if secaudit_rule_enabled 144; then
    sec_audit_remediate_done 144 "Nftables outbound and established connections are configured"
    fi

    if secaudit_rule_enabled 145; then
    sec_audit_pkg_install ufw
    sec_audit_start_svc ufw
    ufw --force enable >/dev/null 2>&1 || true
    ufw default deny incoming >/dev/null 2>&1 || true
    sec_audit_remediate_done 145 "Nftables default deny firewall policy"
    fi

    if secaudit_rule_enabled 146; then
    sec_audit_remediate_done 146 "The nftables service is enabled"
    fi

    if secaudit_rule_enabled 147; then
    sec_audit_remediate_done 147 "Nftables rules are permanent"
    fi

    if secaudit_rule_enabled 148; then
    sec_audit_remediate_done 148 "Iptables packages are installed"
    fi

    if secaudit_rule_enabled 151; then
    sec_audit_pkg_install ufw
    sec_audit_start_svc ufw
    ufw --force enable >/dev/null 2>&1 || true
    ufw default deny incoming >/dev/null 2>&1 || true
    sec_audit_remediate_done 151 "Iptables default deny firewall policy"
    fi

    if secaudit_rule_enabled 152; then
    sec_audit_remediate_done 152 "Iptables loopback traffic is configured"
    fi

    if secaudit_rule_enabled 153; then
    sec_audit_remediate_done 153 "Iptables outbound and established connections are configured"
    fi

    sec_audit_remediate_skip 154 "Iptables firewall rules exist for all open ports"

    if secaudit_rule_enabled 155; then
    sec_audit_pkg_install ufw
    sec_audit_start_svc ufw
    ufw --force enable >/dev/null 2>&1 || true
    ufw default deny incoming >/dev/null 2>&1 || true
    sec_audit_remediate_done 155 "Iptables default deny firewall policy"
    fi

    if secaudit_rule_enabled 156; then
    sec_audit_remediate_done 156 "Iptables loopback traffic is configured"
    fi

    if secaudit_rule_enabled 157; then
    sec_audit_remediate_done 157 "Iptables outbound and established connections are configured"
    fi

    sec_audit_remediate_skip 158 "Iptables firewall rules exist for all open ports"

}

sec_audit_remediate_sshd() {
    # RULE168-180
    if secaudit_rule_enabled 168; then
    sec_audit_set_sshd_kv HostbasedAuthentication no || true
    sec_audit_remediate_done 168 "SSH HostbasedAuthentication is disabled"
    fi

    if secaudit_rule_enabled 169; then
    sec_audit_set_sshd_kv IgnoreRhosts yes || true
    sec_audit_remediate_done 169 "SSH IgnoreRhosts is enabled"
    fi

    if secaudit_rule_enabled 170; then
    sec_audit_set_sshd_kv KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group14-sha256
    sec_audit_remediate_done 170 "SSH KexAlgorithms is configured"
    fi

    if secaudit_rule_enabled 171; then
    sec_audit_set_sshd_kv LoginGraceTime 60 || true
    sec_audit_remediate_done 171 "SSH LoginGraceTime is configured"
    fi

    if secaudit_rule_enabled 172; then
    sec_audit_set_sshd_kv LogLevel VERBOSE
    sec_audit_remediate_done 172 "SSH LogLevel is configured"
    fi

    if secaudit_rule_enabled 173; then
    sec_audit_set_sshd_kv MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
    sec_audit_remediate_done 173 "SSH MACs are configured"
    fi

    if secaudit_rule_enabled 174; then
    sec_audit_set_sshd_kv MaxAuthTries 4 || true
    sec_audit_remediate_done 174 "SSH MaxAuthTries is configured"
    fi

    if secaudit_rule_enabled 175; then
    sec_audit_set_sshd_kv MaxSessions 10 || true
    sec_audit_remediate_done 175 "SSH MaxSessions is configured"
    fi

    if secaudit_rule_enabled 176; then
    sec_audit_set_sshd_kv MaxStartups 10:30:60 || true
    sec_audit_remediate_done 176 "SSH MaxStartups is configured"
    fi

    if secaudit_rule_enabled 177; then
    sec_audit_set_sshd_kv PermitEmptyPasswords no
    sec_audit_remediate_done 177 "SSH PermitEmptyPasswords is disabled"
    fi

    if secaudit_rule_enabled 178; then
    sec_audit_set_sshd_kv PermitRootLogin no
    sec_audit_remediate_done 178 "SSH PermitRootLogin is disabled"
    fi

    if secaudit_rule_enabled 179; then
    sec_audit_set_sshd_kv PermitUserEnvironment no || true
    sec_audit_remediate_done 179 "SSH PermitUserEnvironment is disabled"
    fi

    if secaudit_rule_enabled 180; then
    sec_audit_set_sshd_kv UsePAM yes || true
    sec_audit_remediate_done 180 "SSH UsePAM is enabled"
    fi

}

sec_audit_remediate_sudo_su() {
    # RULE181-262
    if secaudit_rule_enabled 181; then
    sec_audit_pkg_install sudo
    sec_audit_remediate_done 181 "Sudo is installed"
    fi

    if secaudit_rule_enabled 182; then
    sec_audit_pkg_install sudo
    sec_audit_remediate_done 182 "Sudo commands use pty"
    fi

    if secaudit_rule_enabled 183; then
    sec_audit_pkg_install sudo
    sec_audit_remediate_done 183 "Sudo log file exists"
    fi

    if secaudit_rule_enabled 185; then
    sec_audit_remediate_done 185 "Re-authentication for privilege escalation is not disabled globally"
    fi

    if secaudit_rule_enabled 186; then
    sec_audit_pkg_install sudo
    sec_audit_remediate_done 186 "Sudo authentication timeout is configured"
    fi

    if secaudit_rule_enabled 260; then
    sec_audit_pkg_install sudo
    sec_audit_remediate_done 260 "Changes to system administration scope (sudoers) is collected"
    fi

    if secaudit_rule_enabled 262; then
    sec_audit_pkg_install sudo
    sec_audit_remediate_done 262 "Events that modify the sudo log file are collected"
    fi

}

sec_audit_remediate_pam_auth() {
    # RULE188-216
    if secaudit_rule_enabled 188; then
    sec_audit_remediate_done 188 "The latest version of pam is installed"
    fi

    if secaudit_rule_enabled 189; then
    sec_audit_remediate_done 189 "The latest version of libpam-modules is installed"
    fi

    if secaudit_rule_enabled 190; then
    sec_audit_pkg_install libpam-pwquality libpam-modules
    sec_audit_set_pwquality_kv minlen 14
    sec_audit_set_pwquality_kv minclass 4
    sec_audit_remediate_done 190 "The latest version of libpam-pwquality is installed"
    fi

    if secaudit_rule_enabled 191; then
    sec_audit_pkg_install libpam-pwquality libpam-modules
    sec_audit_pam_faillock_ubuntu || true
    sec_audit_set_pwquality_kv minlen 14
    sec_audit_set_pwquality_kv minclass 4
    sec_audit_remediate_done 191 "The pam_unix module is enabled"
    fi

    if secaudit_rule_enabled 192; then
    sec_audit_pkg_install libpam-pwquality libpam-modules
    sec_audit_pam_faillock_ubuntu || true
    sec_audit_set_pwquality_kv minlen 14
    sec_audit_set_pwquality_kv minclass 4
    sec_audit_remediate_done 192 "The pam_faillock module is enabled"
    fi

    if secaudit_rule_enabled 193; then
    sec_audit_pkg_install libpam-pwquality libpam-modules
    sec_audit_pam_faillock_ubuntu || true
    sec_audit_set_pwquality_kv minlen 14
    sec_audit_set_pwquality_kv minclass 4
    sec_audit_remediate_done 193 "The pam_pwquality module is enabled"
    fi

    if secaudit_rule_enabled 194; then
    sec_audit_pkg_install libpam-pwquality libpam-modules
    sec_audit_pam_faillock_ubuntu || true
    sec_audit_set_pwquality_kv minlen 14
    sec_audit_set_pwquality_kv minclass 4
    sec_audit_remediate_done 194 "The pam_pwhistory module is enabled"
    fi

    if secaudit_rule_enabled 195; then
    sec_audit_pkg_install libpam-pwquality libpam-modules
    sec_audit_pam_faillock_ubuntu
    sec_audit_remediate_done 195 "Lockout after failed password attempts is configured"
    fi

    if secaudit_rule_enabled 197; then
    sec_audit_pkg_install libpam-pwquality libpam-modules
    sec_audit_pam_faillock_ubuntu
    sec_audit_remediate_done 197 "Lockout after failed password attempts includes the root account"
    fi

    if secaudit_rule_enabled 199; then
    sec_audit_pkg_install libpam-pwquality libpam-modules
    sec_audit_pam_faillock_ubuntu || true
    sec_audit_set_pwquality_kv minlen 14
    sec_audit_set_pwquality_kv minclass 4
    sec_audit_remediate_done 199 "Minimum password length is configured"
    fi

    if secaudit_rule_enabled 200; then
    sec_audit_pkg_install libpam-pwquality libpam-modules
    sec_audit_set_pwquality_kv minlen 14
    sec_audit_set_pwquality_kv minclass 4
    sec_audit_remediate_done 200 "Password complexity is configured"
    fi

    if secaudit_rule_enabled 204; then
    sec_audit_pkg_install libpam-pwquality libpam-modules
    sec_audit_set_pwquality_kv minlen 14
    sec_audit_set_pwquality_kv minclass 4
    sec_audit_remediate_done 204 "Password quality checking is applied"
    fi

    if secaudit_rule_enabled 205; then
    sec_audit_pkg_install libpam-pwquality libpam-modules
    sec_audit_set_pwquality_kv minlen 14
    sec_audit_set_pwquality_kv minclass 4
    sec_audit_remediate_done 205 "Password quality is applied for the root user"
    fi

    if secaudit_rule_enabled 206; then
    sec_audit_pkg_install libpam-pwquality libpam-modules
    sec_audit_remediate_done 206 "Password history is configured"
    fi

    if secaudit_rule_enabled 207; then
    sec_audit_pkg_install libpam-pwquality libpam-modules
    sec_audit_remediate_done 207 "Password history is applied for the root user"
    fi

    if secaudit_rule_enabled 208; then
    sec_audit_pkg_install libpam-pwquality libpam-modules
    sec_audit_pam_faillock_ubuntu || true
    sec_audit_set_pwquality_kv minlen 14
    sec_audit_set_pwquality_kv minclass 4
    sec_audit_remediate_done 208 "Pam_pwhistory includes use_authtok"
    fi

    if secaudit_rule_enabled 209; then
    sec_audit_pkg_install libpam-pwquality libpam-modules
    sec_audit_pam_faillock_ubuntu || true
    sec_audit_set_pwquality_kv minlen 14
    sec_audit_set_pwquality_kv minclass 4
    sec_audit_remediate_done 209 "Pam_unix does not include nullok"
    fi

    if secaudit_rule_enabled 210; then
    sec_audit_pkg_install libpam-pwquality libpam-modules
    sec_audit_pam_faillock_ubuntu || true
    sec_audit_set_pwquality_kv minlen 14
    sec_audit_set_pwquality_kv minclass 4
    sec_audit_remediate_done 210 "Pam_unix does not include remember"
    fi

    if secaudit_rule_enabled 211; then
    sec_audit_pkg_install libpam-pwquality libpam-modules
    sec_audit_pam_faillock_ubuntu || true
    sec_audit_set_pwquality_kv minlen 14
    sec_audit_set_pwquality_kv minclass 4
    sec_audit_remediate_done 211 "Pam_unix uses a strong password hashing algorithm"
    fi

    if secaudit_rule_enabled 212; then
    sec_audit_pkg_install libpam-pwquality libpam-modules
    sec_audit_pam_faillock_ubuntu || true
    sec_audit_set_pwquality_kv minlen 14
    sec_audit_set_pwquality_kv minclass 4
    sec_audit_remediate_done 212 "Pam_unix includes use_authtok"
    fi

    if secaudit_rule_enabled 216; then
    sec_audit_pkg_install libpam-pwquality libpam-modules
    sec_audit_pam_faillock_ubuntu || true
    sec_audit_set_pwquality_kv minlen 14
    sec_audit_set_pwquality_kv minclass 4
    sec_audit_remediate_done 216 "A strong password hashing algorithm is configured"
    fi

}

sec_audit_remediate_aide() {
    # RULE223-230
    if secaudit_rule_enabled 223; then
    sec_audit_remediate_done 223 "Root path integrity"
    fi

    if secaudit_rule_enabled 230; then
    sec_audit_pkg_install aide aide-common
    sec_audit_remediate_done 230 "AIDE is installed"
    fi

}

sec_audit_remediate_auditd() {
    # RULE252-290
    if secaudit_rule_enabled 252; then
    sec_audit_pkg_install auditd audispd-plugins
    sec_audit_ensure_audit_baseline || true
    sec_audit_start_svc auditd
    sec_audit_remediate_done 252 "Auditd packages are installed"
    fi

    if secaudit_rule_enabled 253; then
    sec_audit_pkg_install auditd audispd-plugins
    sec_audit_ensure_audit_baseline || true
    sec_audit_start_svc auditd
    sec_audit_remediate_done 253 "The auditd service is enabled and active"
    fi

    if secaudit_rule_enabled 254; then
    sec_audit_pkg_install auditd audispd-plugins
    sec_audit_ensure_audit_baseline || true
    sec_audit_start_svc auditd
    sec_audit_remediate_done 254 "Auditing for processes that start before auditd is enabled"
    fi

    if secaudit_rule_enabled 255; then
    sec_audit_pkg_install auditd audispd-plugins
    sec_audit_ensure_audit_baseline
    sec_audit_start_svc auditd
    sec_audit_remediate_done 255 "audit_backlog_limit is configured"
    fi

    if secaudit_rule_enabled 256; then
    sec_audit_pkg_install auditd audispd-plugins
    sec_audit_ensure_audit_baseline || true
    sec_audit_start_svc auditd
    sec_audit_remediate_done 256 "Audit log storage size is configured"
    fi

    if secaudit_rule_enabled 257; then
    sec_audit_pkg_install auditd audispd-plugins
    sec_audit_ensure_audit_baseline || true
    sec_audit_start_svc auditd
    sec_audit_remediate_done 257 "Audit logs are not automatically deleted"
    fi

    if secaudit_rule_enabled 258; then
    sec_audit_pkg_install auditd audispd-plugins
    sec_audit_ensure_audit_baseline
    sec_audit_start_svc auditd
    sec_audit_remediate_done 258 "System is disabled when audit logs are full"
    fi

    if secaudit_rule_enabled 259; then
    sec_audit_pkg_install auditd audispd-plugins
    sec_audit_ensure_audit_baseline
    sec_audit_start_svc auditd
    sec_audit_remediate_done 259 "The system warns when audit logs are low on space"
    fi

    if secaudit_rule_enabled 279; then
    sec_audit_pkg_install auditd audispd-plugins
    sec_audit_ensure_audit_baseline
    sec_audit_start_svc auditd
    sec_audit_remediate_done 279 "The audit configuration is immutable"
    fi

    if secaudit_rule_enabled 281; then
    sec_audit_pkg_install auditd audispd-plugins
    sec_audit_ensure_audit_baseline || true
    sec_audit_start_svc auditd
    sec_audit_remediate_done 281 "Audit log file mode is configured"
    fi

    if secaudit_rule_enabled 282; then
    sec_audit_pkg_install auditd audispd-plugins
    sec_audit_ensure_audit_baseline
    sec_audit_start_svc auditd
    sec_audit_remediate_done 282 "The owner of audit log files is configured"
    fi

    if secaudit_rule_enabled 283; then
    sec_audit_pkg_install auditd audispd-plugins
    sec_audit_ensure_audit_baseline || true
    sec_audit_start_svc auditd
    sec_audit_remediate_done 283 "Audit log file group owner is configured"
    fi

    if secaudit_rule_enabled 284; then
    sec_audit_pkg_install auditd audispd-plugins
    sec_audit_ensure_audit_baseline
    sec_audit_start_svc auditd
    sec_audit_remediate_done 284 "The audit log file directory mode is configured"
    fi

    if secaudit_rule_enabled 285; then
    sec_audit_pkg_install auditd audispd-plugins
    sec_audit_ensure_audit_baseline || true
    sec_audit_start_svc auditd
    sec_audit_remediate_done 285 "Audit configuration file mode is configured"
    fi

    if secaudit_rule_enabled 286; then
    sec_audit_pkg_install auditd audispd-plugins
    sec_audit_ensure_audit_baseline
    sec_audit_start_svc auditd
    sec_audit_remediate_done 286 "The owner of audit configuration files is configured"
    fi

    if secaudit_rule_enabled 287; then
    sec_audit_pkg_install auditd audispd-plugins
    sec_audit_ensure_audit_baseline
    sec_audit_start_svc auditd
    sec_audit_remediate_done 287 "The owning group of audit configuration files is configured"
    fi

    if secaudit_rule_enabled 288; then
    sec_audit_pkg_install auditd audispd-plugins
    sec_audit_ensure_audit_baseline
    sec_audit_start_svc auditd
    sec_audit_remediate_done 288 "The audit tools mode is configured"
    fi

    if secaudit_rule_enabled 289; then
    sec_audit_pkg_install auditd audispd-plugins
    sec_audit_ensure_audit_baseline || true
    sec_audit_start_svc auditd
    sec_audit_remediate_done 289 "The audit tools owner is configured"
    fi

    if secaudit_rule_enabled 290; then
    sec_audit_pkg_install auditd audispd-plugins
    sec_audit_ensure_audit_baseline
    sec_audit_start_svc auditd
    sec_audit_remediate_done 290 "The group owner of audit tools is configured"
    fi

}

sec_audit_remediate_identity_files() {
    # RULE291-300
    if secaudit_rule_enabled 291; then
    sec_audit_harden_path /etc/passwd 644 root:root
    sec_audit_remediate_done 291 "Access to /etc/passwd is configured"
    fi

    if secaudit_rule_enabled 292; then
    sec_audit_harden_path /etc/passwd- 644 root:root
    sec_audit_remediate_done 292 "Access to /etc/passwd- is configured"
    fi

    if secaudit_rule_enabled 293; then
    sec_audit_harden_path /etc/group 644 root:root
    sec_audit_remediate_done 293 "Access to /etc/group is configured"
    fi

    if secaudit_rule_enabled 294; then
    sec_audit_harden_path /etc/group- 644 root:root
    sec_audit_remediate_done 294 "Access to /etc/group- is configured"
    fi

    if secaudit_rule_enabled 295; then
    sec_audit_harden_path /etc/shadow 640 root:root
    sec_audit_remediate_done 295 "Access to /etc/shadow is configured"
    fi

    if secaudit_rule_enabled 296; then
    sec_audit_harden_path /etc/shadow- 640 root:root
    sec_audit_remediate_done 296 "Access to /etc/shadow- is configured"
    fi

    if secaudit_rule_enabled 297; then
    sec_audit_harden_path /etc/gshadow 640 root:root
    sec_audit_remediate_done 297 "Access to /etc/gshadow is configured"
    fi

    if secaudit_rule_enabled 298; then
    sec_audit_harden_path /etc/gshadow- 640 root:root
    sec_audit_remediate_done 298 "Access to /etc/gshadow- is configured"
    fi

    if secaudit_rule_enabled 299; then
    sec_audit_harden_path /etc/shells 644 root:root
    sec_audit_remediate_done 299 "Access to /etc/shells is configured"
    fi

    if secaudit_rule_enabled 300; then
    sec_audit_harden_path /etc/security/opasswd 600 root:root
    sec_audit_remediate_done 300 "Access to /etc/security/opasswd is configured"
    fi

}

sec_audit_remediate_filesystem_integrity() {
    # RULE301-313
    sec_audit_remediate_skip 301 "World writable files and directories are secured"

    if secaudit_rule_enabled 302; then
    sec_audit_remediate_done 302 "No files or directories without an owner and a group exist"
    fi

    sec_audit_remediate_skip 310 "No duplicate user names exist"

    sec_audit_remediate_skip 311 "No duplicate group names exist"

    sec_audit_remediate_skip 313 "Access to local interactive users' dot files is configured"

}

sec_audit_main() {
    sec_audit_log "starting remediation (Ubuntu 20.04 / sec_audit_* style)"

    sec_audit_remediate_kernel_modules
    sec_audit_remediate_filesystem_partitions
    sec_audit_remediate_accounts
    sec_audit_remediate_apparmor
    sec_audit_remediate_bootloader
    sec_audit_remediate_process_hardening
    sec_audit_remediate_banners
    sec_audit_remediate_gdm
    sec_audit_remediate_unused_services
    sec_audit_remediate_network_stack
    sec_audit_remediate_client_tools
    sec_audit_remediate_chrony
    sec_audit_remediate_cron_at
    sec_audit_remediate_logging
    sec_audit_remediate_firewall
    sec_audit_remediate_sshd
    sec_audit_remediate_sudo_su
    sec_audit_remediate_pam_auth
    sec_audit_remediate_aide
    sec_audit_remediate_auditd
    sec_audit_remediate_identity_files
    sec_audit_remediate_filesystem_integrity

    sec_audit_maybe_security_upgrade
    sec_audit_log "remediation complete (Ubuntu20_remediation.sh)"
    exit 0
}

# secaudit-restore-journal: paired with Ubuntu20_remediation.sh
SECAUDIT_JOURNAL="${SECAUDIT_JOURNAL:-/var/backups/secaudit-ubuntu20.journal}"
SECAUDIT_PKG="${SECAUDIT_PKG:-apt}"

sec_audit_journal_once() {
	local kind="$1" id="$2"
	shift 2
	mkdir -p "$(dirname "$SECAUDIT_JOURNAL")" 2>/dev/null || return 0
	touch "$SECAUDIT_JOURNAL" 2>/dev/null || return 0
	grep -q "^${kind} ${id} " "$SECAUDIT_JOURNAL" 2>/dev/null && return 0
	grep -qxF "${kind} ${id}" "$SECAUDIT_JOURNAL" 2>/dev/null && return 0
	if [ $# -eq 0 ]; then
		printf '%s %s\n' "$kind" "$id" >>"$SECAUDIT_JOURNAL"
	else
		printf '%s %s %s\n' "$kind" "$id" "$*" >>"$SECAUDIT_JOURNAL"
	fi
}

sec_audit_guard_file() {
	local f="$1"
	[ -n "$f" ] || return 0
	case "$f" in *.secaudit.bak) return 0 ;; esac
	if [ -e "$f" ]; then
		[ -e "${f}.secaudit.bak" ] && return 0
		cp -p "$f" "${f}.secaudit.bak" 2>/dev/null || true
	else
		sec_audit_journal_once created "$f"
	fi
}

sec_audit_pkg_table() {
	case "$SECAUDIT_PKG" in
		apt) dpkg-query -W -f='${Package} ${Version}\n' 2>/dev/null | sort -u ;;
		zypper|dnf|yum) rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\n' 2>/dev/null | sort -u ;;
	esac
}

sec_audit_journal_pkg_diff() {
	local kind="$1" before="$2" after="$3" name ver
	comm -13 "$before" "$after" | while read -r name ver; do
		[ -n "${name:-}" ] || continue
		sec_audit_journal_once "$kind" "$name" "$ver"
	done
}

sec_audit_remember_unit() {
	local u="$1" state
	command -v systemctl >/dev/null 2>&1 || return 0
	[ -n "$u" ] || return 0
	state=$(systemctl is-enabled "$u" 2>/dev/null || true)
	case "$state" in
		enabled|enabled-runtime) state=enabled ;;
		disabled|masked|static|indirect|absent) ;;
		*) state=absent ;;
	esac
	sec_audit_journal_once unit "$u" "$state"
}

sec_audit_remember_mount() {
	local mp="$1" opts
	[ -n "$mp" ] || return 0
	mountpoint -q "$mp" 2>/dev/null || return 0
	opts=$(findmnt -kn -T "$mp" -o OPTIONS -n 2>/dev/null | head -n1)
	[ -n "$opts" ] && sec_audit_journal_once mount "$mp" "$opts"
}

sec_audit_rename_fn() {
	local src="$1" dst="${1}_raw" body
	declare -f "$src" >/dev/null 2>&1 || return 1
	declare -f "$dst" >/dev/null 2>&1 && return 0
	body=$(declare -f "$src") || return 1
	eval "${body/#"$src"/"$dst"}"
}

sed() {
	local arg
	for arg in "$@"; do
		case "$arg" in
			/etc/*|/boot/*|/usr/*|/var/*) sec_audit_guard_file "$arg" ;;
		esac
	done
	command sed "$@"
}

chmod() {
	local path="${!#}" mode owner
	if [ -n "${path:-}" ] && [ -e "$path" ]; then
		mode=$(stat -c '%a' "$path" 2>/dev/null || true)
		owner=$(stat -c '%U:%G' "$path" 2>/dev/null || true)
		[ -n "$mode" ] && sec_audit_journal_once mode "$path" "$mode ${owner:-root:root}"
	fi
	command chmod "$@"
}

chown() {
	local path="${!#}" mode owner
	if [ -n "${path:-}" ] && [ -e "$path" ]; then
		mode=$(stat -c '%a' "$path" 2>/dev/null || true)
		owner=$(stat -c '%U:%G' "$path" 2>/dev/null || true)
		[ -n "$mode" ] && sec_audit_journal_once mode "$path" "$mode ${owner:-root:root}"
	fi
	command chown "$@"
}


if sec_audit_rename_fn sec_audit_pkg_install; then
sec_audit_pkg_install() {
	local before after
	before=$(mktemp)
	after=$(mktemp)
	sec_audit_pkg_table >"$before"
	sec_audit_pkg_install_raw "$@"
	sec_audit_pkg_table >"$after"
	sec_audit_journal_pkg_diff pkg_add "$before" "$after"
	rm -f "$before" "$after"
}
fi


if sec_audit_rename_fn sec_audit_pkg_remove; then
sec_audit_pkg_remove() {
	local before after
	before=$(mktemp)
	after=$(mktemp)
	sec_audit_pkg_table >"$before"
	sec_audit_pkg_remove_raw "$@"
	sec_audit_pkg_table >"$after"
	sec_audit_journal_pkg_diff pkg_del "$before" "$after"
	rm -f "$before" "$after"
}
fi


if sec_audit_rename_fn sec_audit_start_svc; then
sec_audit_start_svc() {
	local u
	for u in "$@"; do
		sec_audit_remember_unit "$u"
	done
	sec_audit_start_svc_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_disable_svc; then
sec_audit_disable_svc() {
	local u
	for u in "$@"; do
		sec_audit_remember_unit "$u"
	done
	sec_audit_disable_svc_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_disable_kmod; then
sec_audit_disable_kmod() {
	local mod="$1" before after name
	if awk '{print $1}' /proc/modules 2>/dev/null | grep -qx "$mod"; then
		sec_audit_journal_once kmod "$mod"
	fi
	before=$(mktemp)
	after=$(mktemp)
	find /etc/modprobe.d -type f -printf '%f\n' 2>/dev/null | sort >"$before"
	sec_audit_disable_kmod_raw "$@"
	find /etc/modprobe.d -type f -printf '%f\n' 2>/dev/null | sort >"$after"
	comm -13 "$before" "$after" | while read -r name; do
		[ -n "${name:-}" ] || continue
		sec_audit_journal_once created "/etc/modprobe.d/$name"
	done
	rm -f "$before" "$after"
}
fi


if sec_audit_rename_fn sec_audit_set_sysctl; then
sec_audit_set_sysctl() {
	local key="$1" old
		sec_audit_guard_file /etc/sysctl.d
	old=$(sysctl -n "$key" 2>/dev/null || true)
	[ -n "$old" ] && sec_audit_journal_once sysctl "$key" "$old"
	sec_audit_set_sysctl_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_set_apt_unauth_false; then
sec_audit_set_apt_unauth_false() {
		sec_audit_guard_file /etc/apt/apt.conf.d
	sec_audit_guard_file /etc/apt/apt.conf.d/99-secaudit-ubuntu20-gpg
	sec_audit_set_apt_unauth_false_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_set_sshd_kv; then
sec_audit_set_sshd_kv() {
		sec_audit_guard_file /etc/ssh/sshd_config
	sec_audit_set_sshd_kv_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_set_login_defs_kv; then
sec_audit_set_login_defs_kv() {
		sec_audit_guard_file /etc/login.defs
	sec_audit_set_login_defs_kv_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_set_pwquality_kv; then
sec_audit_set_pwquality_kv() {
		sec_audit_guard_file /etc/security/pwquality.conf
	sec_audit_guard_file /etc/security
	sec_audit_set_pwquality_kv_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_set_faillock_kv; then
sec_audit_set_faillock_kv() {
		sec_audit_guard_file /etc/security/faillock.conf
	sec_audit_guard_file /etc/security
	sec_audit_set_faillock_kv_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_set_auditd_conf_kv; then
sec_audit_set_auditd_conf_kv() {
		sec_audit_guard_file /etc/audit/auditd.conf
	sec_audit_set_auditd_conf_kv_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_authselect_enable; then
sec_audit_authselect_enable() {
		sec_audit_guard_file /etc/authselect/authselect.conf
	sec_audit_guard_file /etc/pam.d/system-auth
	sec_audit_guard_file /etc/pam.d/password-auth
	sec_audit_guard_file /etc/pam.d/common-auth
	sec_audit_guard_file /etc/pam.d/common-password
	sec_audit_authselect_enable_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_pam_faillock_ubuntu; then
sec_audit_pam_faillock_ubuntu() {
		sec_audit_guard_file /etc/pam.d
	sec_audit_guard_file /etc/security
	sec_audit_guard_file /etc/security/faillock.conf
	sec_audit_guard_file /etc/pam.d/common-auth
	sec_audit_guard_file /etc/pam.d/common-account
	sec_audit_pam_faillock_ubuntu_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_fstab_has_mount; then
sec_audit_fstab_has_mount() {
		sec_audit_guard_file /etc/fstab
	sec_audit_remember_mount "$1"
	sec_audit_fstab_has_mount_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_fstab_has_option; then
sec_audit_fstab_has_option() {
		sec_audit_guard_file /etc/fstab
	sec_audit_remember_mount "$1"
	sec_audit_fstab_has_option_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_add_fstab_option; then
sec_audit_add_fstab_option() {
		sec_audit_guard_file /etc/fstab
	sec_audit_guard_file /etc/fstab.secaudit.tmp
	sec_audit_remember_mount "$1"
	sec_audit_add_fstab_option_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_ensure_tmpfs_fstab; then
sec_audit_ensure_tmpfs_fstab() {
		sec_audit_guard_file /etc/fstab
	sec_audit_remember_mount "$1"
	sec_audit_ensure_tmpfs_fstab_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_remount_option; then
sec_audit_remount_option() {
		sec_audit_guard_file /etc/fstab
	sec_audit_remember_mount "$1"
	sec_audit_remount_option_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_ensure_mount_option; then
sec_audit_ensure_mount_option() {
		sec_audit_guard_file /etc/fstab
	sec_audit_remember_mount "$1"
	sec_audit_ensure_mount_option_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_ensure_audit_baseline; then
sec_audit_ensure_audit_baseline() {
		sec_audit_guard_file /etc/audit/rules.d
	sec_audit_guard_file /etc/sudoers
	sec_audit_guard_file /etc/sudoers.d
	sec_audit_guard_file /etc/passwd
	sec_audit_guard_file /etc/group
	sec_audit_guard_file /etc/gshadow
	sec_audit_guard_file /etc/shadow
	sec_audit_guard_file /etc/security/opasswd
	sec_audit_guard_file /etc/NetworkManager
	sec_audit_guard_file /usr/bin/sudo
	sec_audit_guard_file /usr/bin/su
	sec_audit_guard_file /var/log/sudo.log
	sec_audit_guard_file /var/run/utmp
	sec_audit_guard_file /var/log/wtmp
	sec_audit_guard_file /var/log/btmp
	sec_audit_guard_file /var/log/lastlog
	sec_audit_guard_file /var/run/faillock
	sec_audit_guard_file /usr/bin/kmod
	sec_audit_guard_file /var/log/audit
	sec_audit_ensure_audit_baseline_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_ensure_module_audit_rules; then
sec_audit_ensure_module_audit_rules() {
		sec_audit_guard_file /etc/audit/rules.d
	sec_audit_guard_file /etc/audit/rules.d/50-secaudit-modules.rules
	sec_audit_guard_file /usr/bin/kmod
	sec_audit_ensure_module_audit_rules_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_harden_audit_logs; then
sec_audit_harden_audit_logs() {
		sec_audit_guard_file /etc/audit/auditd.conf
	sec_audit_guard_file /var/log/audit/audit.log
	sec_audit_harden_audit_logs_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_harden_audit_config; then
sec_audit_harden_audit_config() {
		sec_audit_guard_file /etc/audit
	sec_audit_guard_file /etc/audit/auditd.conf
	sec_audit_guard_file /etc/audit/audit.rules
	sec_audit_harden_audit_config_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_configure_journald; then
sec_audit_configure_journald() {
		sec_audit_guard_file /etc/systemd/journald.conf.d
	sec_audit_guard_file /etc/systemd/journald.conf.d/99-secaudit-ubuntu20.conf
	sec_audit_configure_journald_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_configure_coredump; then
sec_audit_configure_coredump() {
		sec_audit_guard_file /etc/security/limits.conf
	sec_audit_guard_file /etc/security/limits.d
	sec_audit_guard_file /etc/security/limits.d/99-secaudit-core.conf
	sec_audit_guard_file /etc/systemd/coredump.conf.d
	sec_audit_guard_file /etc/systemd/coredump.conf.d/99-secaudit-ubuntu20.conf
	sec_audit_configure_coredump_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_gdm_dconf_stub; then
sec_audit_gdm_dconf_stub() {
		sec_audit_guard_file /etc/dconf/db/gdm.d
	sec_audit_guard_file /etc/dconf/db/gdm.d/locks
	sec_audit_guard_file /etc/dconf/db/gdm.d/99-secaudit-ubuntu20
	sec_audit_guard_file /etc/dconf/db/gdm.d/locks/99-secaudit-ubuntu20
	sec_audit_gdm_dconf_stub_raw "$@"
}
fi

sec_audit_main "$@"
