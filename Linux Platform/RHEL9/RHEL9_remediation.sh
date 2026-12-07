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
# Full remediation for RHEL9 — generated from audit rule bodies (sec_audit_* style).

export LC_ALL=C

if [ -z "${BASH_VERSION:-}" ]; then
	if command -v bash >/dev/null 2>&1; then
		exec bash "$0" "$@"
	fi
	printf '%s\n' "ERROR: bash is required." >&2
	exit 1
fi

set +e

CRE_ALLOW_CONTAINER_KMOD="${CRE_ALLOW_CONTAINER_KMOD:-0}"
REMEDIATE_SECURITY_UPGRADE="${REMEDIATE_SECURITY_UPGRADE:-0}"
SYSCTL_FILE="/etc/sysctl.d/99-secaudit-rhel9.conf"
MODPROBE_PREFIX="/etc/modprobe.d/sec-audit-disable"
AUDIT_RULES_FILE="/etc/audit/rules.d/99-secaudit-rhel9.rules"

sec_audit_have_bin() { command -v "$1" >/dev/null 2>&1; }
sec_audit_log() { printf '[remediation] %s\n' "$*"; }
sec_audit_remediate_done() { secaudit_rule_enabled "$1" || return 0; printf '[remediation] REMEDIATE RULE%s= applied: %s\n' "$1" "$2"; }
sec_audit_remediate_skip() { secaudit_rule_enabled "$1" || return 0; printf '[remediation] REMEDIATE RULE%s= SKIP: manual step required - %s\n' "$1" "$2"; }

sec_audit_pkg_install() {
	local need=() p
	if sec_audit_have_bin dnf; then
		for p in "$@"; do rpm -q "$p" &>/dev/null || need+=("$p"); done
		((${#need[@]})) || return 0
		timeout 120 dnf install -y "${need[@]}" >/dev/null 2>&1 || true
	elif sec_audit_have_bin yum; then
		for p in "$@"; do rpm -q "$p" &>/dev/null || need+=("$p"); done
		((${#need[@]})) || return 0
		timeout 120 yum install -y "${need[@]}" >/dev/null 2>&1 || true
	fi
}

sec_audit_pkg_remove() {
	local p
	if sec_audit_have_bin dnf; then
		for p in "$@"; do
			rpm -q "$p" &>/dev/null || continue
			timeout 90 dnf remove -y "$p" >/dev/null 2>&1 || true
		done
	elif sec_audit_have_bin yum; then
		for p in "$@"; do
			rpm -q "$p" &>/dev/null || continue
			timeout 90 yum remove -y "$p" >/dev/null 2>&1 || true
		done
	fi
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

sec_audit_disable_kmod() {
	local mod="$1" f="${MODPROBE_PREFIX}-${mod//\//_}.conf"
	mkdir -p /etc/modprobe.d
	{
		echo "install ${mod} /bin/false"
		echo "blacklist ${mod}"
		echo "install ${mod//_/-} /bin/false"
		echo "blacklist ${mod//_/-}"
		echo "install ${mod//-/_} /bin/false"
		echo "blacklist ${mod//-/_}"
	} >"$f"
	if [ -f /proc/modules ] && awk '{print $1}' /proc/modules 2>/dev/null | grep -Eqx "${mod}|${mod//_/-}|${mod//-/_}"; then
		modprobe -r "$mod" >/dev/null 2>&1 || rmmod "$mod" >/dev/null 2>&1 || true
	fi
}

sec_audit_ensure_mount_option() {
	local mp="$1" opt="$2"
	if grep -qE "^[^#[:space:]]+[[:space:]]+${mp}[[:space:]]+" /etc/fstab 2>/dev/null; then
		if ! grep -E "^[^#[:space:]]+[[:space:]]+${mp}[[:space:]]+" /etc/fstab | grep -qE "(^|,)${opt}(,|$)"; then
			sed -i "s|^\([^#].*[[:space:]]${mp}[[:space:]].*\)$|\1,${opt}|" /etc/fstab 2>/dev/null || true
		fi
		mountpoint -q "$mp" 2>/dev/null && mount -o remount,${opt} "$mp" >/dev/null 2>&1 || true
	else
		case "$mp" in
		/tmp|/dev/shm|/var/tmp)
			echo "tmpfs ${mp} tmpfs defaults,${opt} 0 0" >>/etc/fstab
			mkdir -p "$mp"
			mount "$mp" >/dev/null 2>&1 || mount -o remount,${opt} "$mp" >/dev/null 2>&1 || true
			;;
		esac
	fi
}

sec_audit_set_sysctl() {
	local key="$1" val="$2"
	mkdir -p /etc/sysctl.d
	if [[ -f $SYSCTL_FILE ]] && grep -qE "^[[:space:]]*${key}[[:space:]]*=" "$SYSCTL_FILE"; then
		sed -i "s|^[[:space:]]*${key}[[:space:]]*=.*|${key} = ${val}|" "$SYSCTL_FILE"
	else
		echo "${key} = ${val}" >>"$SYSCTL_FILE"
	fi
	sysctl -w "${key}=${val}" >/dev/null 2>&1 || true
}

sec_audit_set_sshd_kv() {
	local key="$1" val="$2" f=/etc/ssh/sshd_config
	[[ -f $f ]] || { mkdir -p /etc/ssh; touch "$f"; }
	if grep -qE "^[[:space:]]*#?[[:space:]]*${key}[[:space:]]" "$f"; then
		sed -i "s/^[[:space:]]*#\?[[:space:]]*${key}.*/${key} ${val}/" "$f"
	else
		echo "${key} ${val}" >>"$f"
	fi
}

sec_audit_set_login_defs_kv() {
	local key="$1" val="$2" f=/etc/login.defs
	[[ -f $f ]] || return 0
	if grep -qE "^${key}[[:space:]]" "$f"; then
		sed -i "s/^${key}[[:space:]].*/${key}   ${val}/" "$f"
	else
		echo "${key}   ${val}" >>"$f"
	fi
}

sec_audit_set_pwquality_kv() {
	local key="$1" val="$2" f=/etc/security/pwquality.conf
	mkdir -p /etc/security
	touch "$f"
	if grep -qE "^[[:space:]]*${key}[[:space:]]*=" "$f"; then
		sed -i "s/^[[:space:]]*${key}[[:space:]]*=.*/${key} = ${val}/" "$f"
	else
		echo "${key} = ${val}" >>"$f"
	fi
}

sec_audit_set_faillock_kv() {
	local key="$1" val="$2" f=/etc/security/faillock.conf
	mkdir -p /etc/security
	touch "$f"
	if grep -qE "^[[:space:]]*${key}[[:space:]]*=" "$f"; then
		sed -i "s/^[[:space:]]*${key}[[:space:]]*=.*/${key} = ${val}/" "$f"
	else
		echo "${key} = ${val}" >>"$f"
	fi
}

sec_audit_set_yum_gpgcheck() {
	local f
	for f in /etc/yum.conf /etc/dnf/dnf.conf; do
		[[ -f $f ]] || continue
		if grep -qE '^[[:space:]]*gpgcheck[[:space:]]*=' "$f"; then
			sed -i 's/^[[:space:]]*gpgcheck[[:space:]]*=.*/gpgcheck=1/' "$f"
		elif grep -qE '^\[main\]' "$f"; then
			sed -i '/^\[main\]/a gpgcheck=1' "$f"
		fi
	done
}

sec_audit_harden_path() {
	local path="$1" mode="$2" owner="${3:-root:root}"
	[[ -e $path ]] || return 0
	chmod "$mode" "$path" 2>/dev/null || true
	chown "$owner" "$path" 2>/dev/null || true
}

sec_audit_append_audit_watch() {
	local spec="$1"
	mkdir -p /etc/audit/rules.d
	touch "$AUDIT_RULES_FILE"
	grep -Fqx "$spec" "$AUDIT_RULES_FILE" 2>/dev/null || echo "$spec" >>"$AUDIT_RULES_FILE"
}


sec_audit_remediate_kernel_modules() {
# RULE1-2
# RULE1:
if secaudit_rule_enabled 1; then
sec_audit_disable_kmod squashfs
sec_audit_remediate_done 1 "blacklisted kernel module squashfs"
fi

# RULE2:
if secaudit_rule_enabled 2; then
sec_audit_disable_kmod udf
sec_audit_remediate_done 2 "blacklisted kernel module udf"
fi

}

sec_audit_remediate_filesystem_partitions() {
# RULE3-18
# RULE3:
sec_audit_remediate_skip 3 "separate partition / layout change requires host planning"

# RULE4:
if secaudit_rule_enabled 4; then
sec_audit_ensure_mount_option /tmp nodev
sec_audit_remediate_done 4 "set nodev on /tmp"
fi

# RULE5:
if secaudit_rule_enabled 5; then
sec_audit_ensure_mount_option /tmp nosuid
sec_audit_remediate_done 5 "set nosuid on /tmp"
fi

# RULE6:
if secaudit_rule_enabled 6; then
sec_audit_ensure_mount_option /tmp noexec
sec_audit_remediate_done 6 "set noexec on /tmp"
fi

# RULE7:
sec_audit_remediate_skip 7 "separate partition / layout change requires host planning"

# RULE8:
sec_audit_remediate_skip 8 "separate partition / layout change requires host planning"

# RULE9:
if secaudit_rule_enabled 9; then
sec_audit_ensure_mount_option /var/tmp nodev
sec_audit_remediate_done 9 "set nodev on /var/tmp"
fi

# RULE10:
if secaudit_rule_enabled 10; then
sec_audit_ensure_mount_option /var/tmp nosuid
sec_audit_remediate_done 10 "set nosuid on /var/tmp"
fi

# RULE11:
if secaudit_rule_enabled 11; then
sec_audit_ensure_mount_option /var/tmp noexec
sec_audit_remediate_done 11 "set noexec on /var/tmp"
fi

# RULE12:
sec_audit_remediate_skip 12 "separate partition / layout change requires host planning"

# RULE13:
sec_audit_remediate_skip 13 "separate partition / layout change requires host planning"

# RULE14:
sec_audit_remediate_skip 14 "separate partition / layout change requires host planning"

# RULE15:
if secaudit_rule_enabled 15; then
sec_audit_ensure_mount_option /home nodev
sec_audit_remediate_done 15 "set nodev on /home"
fi

# RULE16:
sec_audit_remediate_skip 16 "separate partition / layout change requires host planning"

# RULE17:
if secaudit_rule_enabled 17; then
sec_audit_ensure_mount_option /dev/shm nosuid
sec_audit_remediate_done 17 "set nosuid on /dev/shm"
fi

# RULE18:
if secaudit_rule_enabled 18; then
sec_audit_ensure_mount_option /dev/shm noexec
sec_audit_remediate_done 18 "set noexec on /dev/shm"
fi

}

sec_audit_remediate_sshd() {
# RULE19-19
# RULE19:
if secaudit_rule_enabled 19; then
sec_audit_pkg_remove autofs
sec_audit_remediate_done 19 "removed packages: autofs"
fi

}

sec_audit_remediate_banners() {
# RULE20-20
# RULE20:
if secaudit_rule_enabled 20; then
sec_audit_set_yum_gpgcheck
sec_audit_remediate_done 20 "enabled yum/dnf gpgcheck"
fi

}

sec_audit_remediate_accounts() {
# RULE21-21
# RULE21:
if secaudit_rule_enabled 21; then
sec_audit_pkg_install aide
sec_audit_remediate_done 21 "ensured packages: aide"
fi

}

sec_audit_remediate_bootloader() {
# RULE22-24
# RULE22:
sec_audit_remediate_skip 22 'access to bootloader config is configured'

# RULE23:
sec_audit_remediate_skip 23 'bootloader password is set (grub.cfg under /boot/grub2 or EFI)'

# RULE24:
sec_audit_remediate_skip 24 'bootloader password is set'

}

sec_audit_remediate_process_hardening() {
# RULE25-26
# RULE25:
if secaudit_rule_enabled 25; then
sec_audit_set_sysctl fs.protected_hardlinks 1
sec_audit_remediate_done 25 "sysctl hardening applied"
fi

# RULE26:
if secaudit_rule_enabled 26; then
sec_audit_set_sysctl fs.protected_symlinks 1
sec_audit_remediate_done 26 "sysctl hardening applied"
fi

}

sec_audit_remediate_selinux() {
# RULE27-33
# RULE27:
sec_audit_remediate_skip 27 'SELinux is disabled via kernel command line or bootloader configuration'

# RULE28:
if secaudit_rule_enabled 28; then
if [[ -f /etc/selinux/config ]]; then sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config; fi
setenforce 1 >/dev/null 2>&1 || true
sec_audit_remediate_done 28 "SELinux enforcing in config (reboot may be required)"
fi

# RULE29:
if secaudit_rule_enabled 29; then
if [[ -f /etc/selinux/config ]]; then sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config; fi
setenforce 1 >/dev/null 2>&1 || true
sec_audit_remediate_done 29 "SELinux enforcing in config (reboot may be required)"
fi

# RULE30:
if secaudit_rule_enabled 30; then
sec_audit_pkg_remove setroubleshoot
sec_audit_remediate_done 30 "removed packages: setroubleshoot"
fi

# RULE31:
if secaudit_rule_enabled 31; then
sec_audit_pkg_remove mcstrans
sec_audit_remediate_done 31 "removed packages: mcstrans"
fi

# RULE32:
if secaudit_rule_enabled 32; then
sec_audit_pkg_install libselinux
sec_audit_remediate_done 32 "ensured packages: libselinux"
fi

# RULE33:
if secaudit_rule_enabled 33; then
mkdir -p /etc
printf "%s\n" "Authorized uses only. All activity may be monitored and reported." >/etc/issue
printf "%s\n" "Authorized uses only. All activity may be monitored and reported." >/etc/issue.net
sec_audit_remediate_done 33 "set login banners"
fi

}

sec_audit_remediate_banners_2() {
# RULE34-35
# RULE34:
if secaudit_rule_enabled 34; then
mkdir -p /etc
printf "%s\n" "Authorized uses only. All activity may be monitored and reported." >/etc/issue
printf "%s\n" "Authorized uses only. All activity may be monitored and reported." >/etc/issue.net
sec_audit_remediate_done 34 "set login banners"
fi

# RULE35:
if secaudit_rule_enabled 35; then
mkdir -p /etc
printf "%s\n" "Authorized uses only. All activity may be monitored and reported." >/etc/issue
printf "%s\n" "Authorized uses only. All activity may be monitored and reported." >/etc/issue.net
sec_audit_remediate_done 35 "set login banners"
fi

}

sec_audit_remediate_gdm() {
# RULE36-40
# RULE36:
if secaudit_rule_enabled 36; then
mkdir -p /etc
printf "%s\n" "Authorized uses only. All activity may be monitored and reported." >/etc/issue
printf "%s\n" "Authorized uses only. All activity may be monitored and reported." >/etc/issue.net
sec_audit_remediate_done 36 "set login banners"
fi

# RULE37:
if secaudit_rule_enabled 37; then
mkdir -p /etc
printf "%s\n" "Authorized uses only. All activity may be monitored and reported." >/etc/issue
printf "%s\n" "Authorized uses only. All activity may be monitored and reported." >/etc/issue.net
sec_audit_remediate_done 37 "set login banners"
fi

# RULE38:
if secaudit_rule_enabled 38; then
mkdir -p /etc
printf "%s\n" "Authorized uses only. All activity may be monitored and reported." >/etc/issue
printf "%s\n" "Authorized uses only. All activity may be monitored and reported." >/etc/issue.net
sec_audit_remediate_done 38 "set login banners"
fi

# RULE39:
sec_audit_remediate_skip 39 'no pending security updates reported by dnf check-update --security'

# RULE40:
if secaudit_rule_enabled 40; then
sec_audit_pkg_remove xinetd
sec_audit_remediate_done 40 "removed packages: xinetd"
fi

}

sec_audit_remediate_unused_services() {
# RULE41-43
# RULE41:
if secaudit_rule_enabled 41; then
sec_audit_disable_svc autofs.service
sec_audit_remediate_done 41 "disabled units: autofs.service"
fi

# RULE42:
if secaudit_rule_enabled 42; then
sec_audit_disable_svc avahi-daemon.socket
sec_audit_disable_svc avahi-daemon.service
sec_audit_remediate_done 42 "disabled units: avahi-daemon.socket avahi-daemon.service"
fi

# RULE43:
if secaudit_rule_enabled 43; then
sec_audit_pkg_remove avahi
sec_audit_remediate_done 43 "removed packages: avahi"
fi

}

sec_audit_remediate_client_tools() {
# RULE44-56
# RULE44:
if secaudit_rule_enabled 44; then
sec_audit_disable_svc cups.socket
sec_audit_disable_svc cups.service
sec_audit_remediate_done 44 "disabled units: cups.socket cups.service"
fi

# RULE45:
if secaudit_rule_enabled 45; then
sec_audit_pkg_remove dhcp
sec_audit_remediate_done 45 "removed packages: dhcp"
fi

# RULE46:
if secaudit_rule_enabled 46; then
sec_audit_disable_svc nfs-server.service
sec_audit_remediate_done 46 "disabled units: nfs-server.service"
fi

# RULE47:
if secaudit_rule_enabled 47; then
sec_audit_disable_svc dnsmasq.service
sec_audit_remediate_done 47 "disabled units: dnsmasq.service"
fi

# RULE48:
if secaudit_rule_enabled 48; then
sec_audit_pkg_remove httpd
sec_audit_remediate_done 48 "removed packages: httpd"
fi

# RULE49:
if secaudit_rule_enabled 49; then
sec_audit_pkg_remove dovecot
sec_audit_remediate_done 49 "removed packages: dovecot"
fi

# RULE50:
if secaudit_rule_enabled 50; then
sec_audit_disable_svc smb.service
sec_audit_remediate_done 50 "disabled units: smb.service"
fi

# RULE51:
if secaudit_rule_enabled 51; then
sec_audit_pkg_remove squid
sec_audit_remediate_done 51 "removed packages: squid"
fi

# RULE52:
if secaudit_rule_enabled 52; then
sec_audit_disable_svc snmpd.service
sec_audit_remediate_done 52 "disabled units: snmpd.service"
fi

# RULE53:
if secaudit_rule_enabled 53; then
sec_audit_disable_svc telnet.socket
sec_audit_remediate_done 53 "disabled units: telnet.socket"
fi

# RULE54:
if secaudit_rule_enabled 54; then
sec_audit_disable_svc telnet.socket
sec_audit_remediate_done 54 "disabled units: telnet.socket"
fi

# RULE55:
if secaudit_rule_enabled 55; then
sec_audit_pkg_remove telnet
sec_audit_remediate_done 55 "removed packages: telnet"
fi

# RULE56:
if secaudit_rule_enabled 56; then
sec_audit_disable_svc rsyncd.socket
sec_audit_disable_svc rsyncd.service
sec_audit_remediate_done 56 "disabled units: rsyncd.socket rsyncd.service"
fi

}

sec_audit_remediate_chrony() {
# RULE57-58
# RULE57:
if secaudit_rule_enabled 57; then
sec_audit_pkg_remove telnet
sec_audit_remediate_done 57 "removed packages: telnet"
fi

# RULE58:
if secaudit_rule_enabled 58; then
sec_audit_pkg_install chrony
sec_audit_start_svc chronyd.service
sec_audit_remediate_done 58 "ensured chrony installed/started"
fi

}

sec_audit_remediate_network_stack() {
# RULE59-70
# RULE59:
if secaudit_rule_enabled 59; then
sec_audit_disable_kmod atm
sec_audit_remediate_done 59 "blacklisted kernel module atm"
fi

# RULE60:
if secaudit_rule_enabled 60; then
sec_audit_disable_kmod atm
sec_audit_remediate_done 60 "blacklisted kernel module(s): atm"
fi

# RULE61:
if secaudit_rule_enabled 61; then
sec_audit_disable_kmod can
sec_audit_remediate_done 61 "blacklisted kernel module can"
fi

# RULE62:
if secaudit_rule_enabled 62; then
sec_audit_set_sysctl net.ipv4.conf.all.accept_source_route 0
sec_audit_set_sysctl net.ipv4.conf.default.accept_source_route 0
sec_audit_set_sysctl "net.ipv4.conf.all.accept_source_route" "0";
sec_audit_remediate_done 62 "sysctl hardening applied"
fi

# RULE63:
if secaudit_rule_enabled 63; then
sec_audit_set_sysctl net.ipv4.conf.all.accept_redirects 0
sec_audit_set_sysctl net.ipv4.conf.default.accept_redirects 0
sec_audit_set_sysctl "net.ipv4.conf.all.accept_redirects" "0";
sec_audit_remediate_done 63 "sysctl hardening applied"
fi

# RULE64:
if secaudit_rule_enabled 64; then
sec_audit_set_sysctl net.ipv4.conf.all.secure_redirects 0
sec_audit_set_sysctl net.ipv4.conf.default.secure_redirects 0
sec_audit_set_sysctl "net.ipv4.conf.all.secure_redirects" "0";
sec_audit_remediate_done 64 "sysctl hardening applied"
fi

# RULE65:
if secaudit_rule_enabled 65; then
sec_audit_set_sysctl net.ipv4.conf.all.log_martians 1
sec_audit_set_sysctl net.ipv4.conf.default.log_martians 1
sec_audit_set_sysctl "net.ipv4.conf.all.log_martians" "1";
sec_audit_remediate_done 65 "sysctl hardening applied"
fi

# RULE66:
if secaudit_rule_enabled 66; then
sec_audit_set_sysctl net.ipv4.icmp_echo_ignore_broadcasts 1
sec_audit_set_sysctl "net.ipv4.icmp_echo_ignore_broadcasts" "1";
sec_audit_remediate_done 66 "sysctl hardening applied"
fi

# RULE67:
if secaudit_rule_enabled 67; then
sec_audit_set_sysctl net.ipv4.icmp_ignore_bogus_error_responses 1
sec_audit_set_sysctl "net.ipv4.icmp_ignore_bogus_error_responses" "1";
sec_audit_remediate_done 67 "sysctl hardening applied"
fi

# RULE68:
if secaudit_rule_enabled 68; then
sec_audit_set_sysctl net.ipv4.conf.all.rp_filter 1
sec_audit_set_sysctl net.ipv4.conf.default.rp_filter 1
sec_audit_set_sysctl "net.ipv4.conf.all.rp_filter" "1";
sec_audit_remediate_done 68 "sysctl hardening applied"
fi

# RULE69:
if secaudit_rule_enabled 69; then
sec_audit_set_sysctl net.ipv4.tcp_syncookies 1
sec_audit_set_sysctl "net.ipv4.tcp_syncookies" "1";
sec_audit_remediate_done 69 "sysctl hardening applied"
fi

# RULE70:
if secaudit_rule_enabled 70; then
sec_audit_set_sysctl net.ipv6.conf.all.accept_ra 0
sec_audit_set_sysctl net.ipv6.conf.default.accept_ra 0
sec_audit_set_sysctl "net.ipv6.conf.all.accept_ra" "0";
sec_audit_remediate_done 70 "sysctl hardening applied"
fi

}

sec_audit_remediate_auditd() {
# RULE71-76
# RULE71:
sec_audit_remediate_skip 71 'audit logs are not automatically deleted'

# RULE72:
sec_audit_remediate_skip 72 'audit log storage size is configured'

# RULE73:
sec_audit_remediate_skip 73 'system is disabled when audit logs are full'

# RULE74:
sec_audit_remediate_skip 74 'system is disabled when audit logs are full'

# RULE75:
sec_audit_remediate_skip 75 'system is disabled when audit logs are full'

# RULE76:
if secaudit_rule_enabled 76; then
sec_audit_start_svc auditd.service
sec_audit_remediate_done 76 "ensured required services enabled/started"
fi

}

sec_audit_remediate_unused_services_2() {
# RULE77-77
# RULE77:
if secaudit_rule_enabled 77; then
sec_audit_start_svc rsyslog.service
sec_audit_remediate_done 77 "ensured required services enabled/started"
fi

}

sec_audit_remediate_logging() {
# RULE78-80
# RULE78:
sec_audit_remediate_skip 78 'rsyslog log file creation mode is configured'

# RULE79:
sec_audit_remediate_skip 79 'rsyslog forwards logs to a remote host (@@ target in rsyslog configuration)'

# RULE80:
if secaudit_rule_enabled 80; then
sec_audit_harden_path /etc/ssh/sshd_config 600 root:root
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key; do sec_audit_harden_path "$_k" 600 root:root; done; shopt -u nullglob
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key.pub; do sec_audit_harden_path "$_k" 644 root:root; done; shopt -u nullglob
sec_audit_remediate_done 80 "hardened ssh host key / sshd_config permissions"
fi

}

sec_audit_remediate_pam_auth() {
# RULE81-82
# RULE81:
if secaudit_rule_enabled 81; then
sec_audit_harden_path /etc/ssh/sshd_config 600 root:root
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key; do sec_audit_harden_path "$_k" 600 root:root; done; shopt -u nullglob
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key.pub; do sec_audit_harden_path "$_k" 644 root:root; done; shopt -u nullglob
sec_audit_remediate_done 81 "hardened ssh host key / sshd_config permissions"
fi

# RULE82:
if secaudit_rule_enabled 82; then
sec_audit_harden_path /etc/ssh/sshd_config 600 root:root
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key; do sec_audit_harden_path "$_k" 600 root:root; done; shopt -u nullglob
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key.pub; do sec_audit_harden_path "$_k" 644 root:root; done; shopt -u nullglob
sec_audit_remediate_done 82 "hardened ssh host key / sshd_config permissions"
fi

}

sec_audit_remediate_sshd_2() {
# RULE83-99
# RULE83:
if secaudit_rule_enabled 83; then
sec_audit_harden_path /etc/ssh/sshd_config 600 root:root
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key; do sec_audit_harden_path "$_k" 600 root:root; done; shopt -u nullglob
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key.pub; do sec_audit_harden_path "$_k" 644 root:root; done; shopt -u nullglob
sec_audit_remediate_done 83 "hardened ssh host key / sshd_config permissions"
fi

# RULE84:
if secaudit_rule_enabled 84; then
sec_audit_set_sshd_kv Banner /etc/issue.net
sec_audit_remediate_done 84 "sshd_config hardened keys"
fi

# RULE85:
if secaudit_rule_enabled 85; then
sec_audit_harden_path /etc/ssh/sshd_config 600 root:root
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key; do sec_audit_harden_path "$_k" 600 root:root; done; shopt -u nullglob
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key.pub; do sec_audit_harden_path "$_k" 644 root:root; done; shopt -u nullglob
sec_audit_remediate_done 85 "hardened ssh host key / sshd_config permissions"
fi

# RULE86:
if secaudit_rule_enabled 86; then
sec_audit_set_sshd_kv ClientAliveInterval 15
sec_audit_set_sshd_kv ClientAliveCountMax 3
sec_audit_remediate_done 86 "sshd_config hardened keys"
fi

# RULE87:
if secaudit_rule_enabled 87; then
sec_audit_harden_path /etc/ssh/sshd_config 600 root:root
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key; do sec_audit_harden_path "$_k" 600 root:root; done; shopt -u nullglob
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key.pub; do sec_audit_harden_path "$_k" 644 root:root; done; shopt -u nullglob
sec_audit_remediate_done 87 "hardened ssh host key / sshd_config permissions"
fi

# RULE88:
if secaudit_rule_enabled 88; then
sec_audit_harden_path /etc/ssh/sshd_config 600 root:root
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key; do sec_audit_harden_path "$_k" 600 root:root; done; shopt -u nullglob
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key.pub; do sec_audit_harden_path "$_k" 644 root:root; done; shopt -u nullglob
sec_audit_remediate_done 88 "hardened ssh host key / sshd_config permissions"
fi

# RULE89:
if secaudit_rule_enabled 89; then
sec_audit_set_sshd_kv Banner /etc/issue.net
sec_audit_remediate_done 89 "sshd_config hardened keys"
fi

# RULE90:
if secaudit_rule_enabled 90; then
sec_audit_harden_path /etc/ssh/sshd_config 600 root:root
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key; do sec_audit_harden_path "$_k" 600 root:root; done; shopt -u nullglob
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key.pub; do sec_audit_harden_path "$_k" 644 root:root; done; shopt -u nullglob
sec_audit_remediate_done 90 "hardened ssh host key / sshd_config permissions"
fi

# RULE91:
if secaudit_rule_enabled 91; then
sec_audit_set_sshd_kv MaxAuthTries 4
sec_audit_remediate_done 91 "sshd_config hardened keys"
fi

# RULE92:
if secaudit_rule_enabled 92; then
sec_audit_set_sshd_kv IgnoreRhosts yes
sec_audit_remediate_done 92 "sshd_config hardened keys"
fi

# RULE93:
if secaudit_rule_enabled 93; then
sec_audit_harden_path /etc/ssh/sshd_config 600 root:root
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key; do sec_audit_harden_path "$_k" 600 root:root; done; shopt -u nullglob
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key.pub; do sec_audit_harden_path "$_k" 644 root:root; done; shopt -u nullglob
sec_audit_remediate_done 93 "hardened ssh host key / sshd_config permissions"
fi

# RULE94:
if secaudit_rule_enabled 94; then
sec_audit_set_sshd_kv ClientAliveInterval 15
sec_audit_set_sshd_kv ClientAliveCountMax 3
sec_audit_remediate_done 94 "sshd_config hardened keys"
fi

# RULE95:
if secaudit_rule_enabled 95; then
sec_audit_harden_path /etc/ssh/sshd_config 600 root:root
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key; do sec_audit_harden_path "$_k" 600 root:root; done; shopt -u nullglob
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key.pub; do sec_audit_harden_path "$_k" 644 root:root; done; shopt -u nullglob
sec_audit_remediate_done 95 "hardened ssh host key / sshd_config permissions"
fi

# RULE96:
if secaudit_rule_enabled 96; then
sec_audit_set_sshd_kv HostbasedAuthentication no
sec_audit_remediate_done 96 "sshd_config hardened keys"
fi

# RULE97:
if secaudit_rule_enabled 97; then
sec_audit_set_sshd_kv PermitRootLogin no
sec_audit_remediate_done 97 "sshd_config hardened keys"
fi

# RULE98:
if secaudit_rule_enabled 98; then
sec_audit_set_sshd_kv PermitRootLogin no
sec_audit_remediate_done 98 "sshd_config hardened keys"
fi

# RULE99:
if secaudit_rule_enabled 99; then
sec_audit_set_sshd_kv PermitEmptyPasswords no
sec_audit_remediate_done 99 "sshd_config hardened keys"
fi

}

sec_audit_remediate_banners_3() {
# RULE100-100
# RULE100:
if secaudit_rule_enabled 100; then
sec_audit_harden_path /etc/ssh/sshd_config 600 root:root
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key; do sec_audit_harden_path "$_k" 600 root:root; done; shopt -u nullglob
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key.pub; do sec_audit_harden_path "$_k" 644 root:root; done; shopt -u nullglob
sec_audit_remediate_done 100 "hardened ssh host key / sshd_config permissions"
fi

}

sec_audit_remediate_identity_files() {
# RULE101-103
# RULE101:
if secaudit_rule_enabled 101; then
sec_audit_set_pwquality_kv minlen 14
sec_audit_set_pwquality_kv minclass 4
sec_audit_remediate_done 101 "pwquality minlen/minclass baseline"
fi

# RULE102:
if secaudit_rule_enabled 102; then
sec_audit_set_pwquality_kv minlen 14
sec_audit_set_pwquality_kv minclass 4
sec_audit_remediate_done 102 "pwquality minlen/minclass baseline"
fi

# RULE103:
if secaudit_rule_enabled 103; then
sec_audit_set_faillock_kv deny 5
sec_audit_set_faillock_kv unlock_time 900
sec_audit_remediate_done 103 "faillock deny/unlock_time baseline"
fi

}

sec_audit_remediate_accounts_2() {
# RULE104-111
# RULE104:
sec_audit_remediate_skip 104 'password reuse is limited (pwhistory remember >= 24)'

# RULE105:
if secaudit_rule_enabled 105; then
sec_audit_set_login_defs_kv ENCRYPT_METHOD SHA512
sec_audit_remediate_done 105 "set ENCRYPT_METHOD=SHA512 in login.defs"
fi

# RULE106:
if secaudit_rule_enabled 106; then
sec_audit_set_login_defs_kv PASS_MAX_DAYS 365
sec_audit_remediate_done 106 "set PASS_MAX_DAYS=365 in login.defs"
fi

# RULE107:
if secaudit_rule_enabled 107; then
sec_audit_set_login_defs_kv PASS_WARN_AGE 7
sec_audit_remediate_done 107 "set PASS_WARN_AGE=7 in login.defs"
fi

# RULE108:
if secaudit_rule_enabled 108; then
sec_audit_set_login_defs_kv PASS_WARN_AGE 7
sec_audit_remediate_done 108 "set PASS_WARN_AGE=7 in login.defs"
fi

# RULE109:
if secaudit_rule_enabled 109; then
sec_audit_set_login_defs_kv INACTIVE 30
sec_audit_remediate_done 109 "set INACTIVE=30 in login.defs"
fi

# RULE110:
if secaudit_rule_enabled 110; then
sec_audit_set_login_defs_kv INACTIVE 30
sec_audit_remediate_done 110 "set INACTIVE=30 in login.defs"
fi

# RULE111:
if secaudit_rule_enabled 111; then
sec_audit_harden_path /etc/shadow 000 root:root
sec_audit_remediate_done 111 "hardened identity/config file permissions"
fi

}

sec_audit_remediate_sshd_3() {
# RULE112-114
# RULE112:
if secaudit_rule_enabled 112; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_remediate_done 112 "hardened identity/config file permissions"
fi

# RULE113:
sec_audit_remediate_skip 113 'default user umask is 027 or more restrictive'

# RULE114:
sec_audit_remediate_skip 114 'default user shell timeout (TMOUT <= 900) is configured'

}

sec_audit_remediate_aide() {
# RULE115-115
# RULE115:
if secaudit_rule_enabled 115; then
sec_audit_pkg_install aide
sec_audit_remediate_done 115 "ensured packages: aide"
fi

}

sec_audit_remediate_identity_files_2() {
# RULE116-133
# RULE116:
if secaudit_rule_enabled 116; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_remediate_done 116 "hardened identity/config file permissions"
fi

# RULE117:
if secaudit_rule_enabled 117; then
sec_audit_harden_path /etc/shadow 000 root:root
sec_audit_remediate_done 117 "hardened identity/config file permissions"
fi

# RULE118:
if secaudit_rule_enabled 118; then
sec_audit_harden_path /etc/shadow 000 root:root
sec_audit_remediate_done 118 "hardened identity/config file permissions"
fi

# RULE119:
if secaudit_rule_enabled 119; then
sec_audit_harden_path /etc/group 644 root:root
sec_audit_remediate_done 119 "hardened identity/config file permissions"
fi

# RULE120:
if secaudit_rule_enabled 120; then
sec_audit_harden_path /etc/group 644 root:root
sec_audit_remediate_done 120 "hardened identity/config file permissions"
fi

# RULE121:
if secaudit_rule_enabled 121; then
sec_audit_harden_path /etc/gshadow 000 root:root
sec_audit_remediate_done 121 "hardened identity/config file permissions"
fi

# RULE122:
if secaudit_rule_enabled 122; then
sec_audit_harden_path /etc/gshadow 000 root:root
sec_audit_remediate_done 122 "hardened identity/config file permissions"
fi

# RULE123:
sec_audit_remediate_skip 123 'filesystem integrity is regularly checked (cron/cron.d entry references aide)'

# RULE124:
if secaudit_rule_enabled 124; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_remediate_done 124 "hardened identity/config file permissions"
fi

# RULE125:
if secaudit_rule_enabled 125; then
sec_audit_harden_path /etc/shadow 000 root:root
sec_audit_harden_path /etc/shadow- 000 root:root
sec_audit_remediate_done 125 "hardened identity/config file permissions"
fi

# RULE126:
if secaudit_rule_enabled 126; then
sec_audit_harden_path /etc/shadow 000 root:root
sec_audit_harden_path /etc/shadow- 000 root:root
sec_audit_remediate_done 126 "hardened identity/config file permissions"
fi

# RULE127:
if secaudit_rule_enabled 127; then
sec_audit_harden_path /etc/group 644 root:root
sec_audit_harden_path /etc/group- 644 root:root
sec_audit_remediate_done 127 "hardened identity/config file permissions"
fi

# RULE128:
if secaudit_rule_enabled 128; then
sec_audit_harden_path /etc/group 644 root:root
sec_audit_harden_path /etc/group- 644 root:root
sec_audit_remediate_done 128 "hardened identity/config file permissions"
fi

# RULE129:
if secaudit_rule_enabled 129; then
sec_audit_harden_path /etc/gshadow 000 root:root
sec_audit_harden_path /etc/gshadow- 000 root:root
sec_audit_remediate_done 129 "hardened identity/config file permissions"
fi

# RULE130:
if secaudit_rule_enabled 130; then
sec_audit_harden_path /etc/gshadow 000 root:root
sec_audit_harden_path /etc/gshadow- 000 root:root
sec_audit_remediate_done 130 "hardened identity/config file permissions"
fi

# RULE131:
sec_audit_remediate_skip 131 'incomplete_scan: world-writable file search timed out under critical paths'

# RULE132:
sec_audit_remediate_skip 132 'no unowned files or directories exist (sample scan)'

# RULE133:
sec_audit_remediate_skip 133 'no ungrouped files or directories exist (sample scan)'

}

sec_audit_remediate_auditd_2() {
# RULE134-135
# RULE134:
sec_audit_remediate_skip 134 'no SUID executables found (sample scan)'

# RULE135:
sec_audit_remediate_skip 135 'no SGID executables found (sample scan)'

}

sec_audit_remediate_identity_files_3() {
# RULE136-138
# RULE136:
if secaudit_rule_enabled 136; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_remediate_done 136 "hardened identity/config file permissions"
fi

# RULE137:
if secaudit_rule_enabled 137; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_remediate_done 137 "hardened identity/config file permissions"
fi

# RULE138:
if secaudit_rule_enabled 138; then
sec_audit_pkg_remove ossec
sec_audit_remediate_done 138 "removed packages: ossec"
fi

}

sec_audit_remediate_unused_services_3() {
# RULE139-142
# RULE139:
if secaudit_rule_enabled 139; then
sec_audit_start_svc rsyslog.service
sec_audit_remediate_done 139 "ensured required services enabled/started"
fi

# RULE140:
if secaudit_rule_enabled 140; then
sec_audit_pkg_remove syslog-ng
sec_audit_remediate_done 140 "removed packages: syslog-ng"
fi

# RULE141:
if secaudit_rule_enabled 141; then
sec_audit_set_yum_gpgcheck
sec_audit_remediate_done 141 "enabled yum/dnf gpgcheck"
fi

# RULE142:
if secaudit_rule_enabled 142; then
sec_audit_pkg_remove xorg-x11-server
sec_audit_remediate_done 142 "removed packages: xorg-x11-server"
fi

}

sec_audit_remediate_network_stack_2() {
# RULE143-143
# RULE143:
sec_audit_remediate_skip 143 'Wireless interfaces are present under /sys/class/net'

}

sec_audit_remediate_auditd_3() {
# RULE144-149
# RULE144:
if secaudit_rule_enabled 144; then
sec_audit_pkg_install audit
sec_audit_remediate_done 144 "ensured packages: audit"
fi

# RULE145:
sec_audit_remediate_skip 145 'audit_backlog_limit is configured'

# RULE146:
if secaudit_rule_enabled 146; then
sec_audit_pkg_install audit
sec_audit_start_svc auditd.service
sec_audit_remediate_done 146 "ensured auditd installed/started"
fi

# RULE147:
if secaudit_rule_enabled 147; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_harden_path /etc/group 644 root:root
sec_audit_harden_path /etc/shadow 000 root:root
sec_audit_harden_path /etc/gshadow 000 root:root
sec_audit_remediate_done 147 "hardened identity/config file permissions"
fi

# RULE148:
if secaudit_rule_enabled 148; then
sec_audit_append_audit_watch '-w /etc/NetworkManager/"; -p wa -k secaudit'
sec_audit_append_audit_watch '-w /etc/NetworkManager -p wa -k secaudit'
sec_audit_pkg_install audit
sec_audit_start_svc auditd.service
sec_audit_remediate_done 148 "audit watch rules appended"
fi

# RULE149:
if secaudit_rule_enabled 149; then
sec_audit_append_audit_watch '-w /etc/sudoers"; -p wa -k secaudit'
sec_audit_append_audit_watch '-w /etc/sudoers.d"; -p wa -k secaudit'
sec_audit_append_audit_watch '-w /etc/sudoers.d -p wa -k secaudit'
sec_audit_append_audit_watch '-w /etc/sudoers -p wa -k secaudit'
sec_audit_pkg_install audit
sec_audit_start_svc auditd.service
sec_audit_remediate_done 149 "audit watch rules appended"
fi

}

sec_audit_remediate_kernel_modules_2() {
# RULE150-150
# RULE150:
if secaudit_rule_enabled 150; then
sec_audit_pkg_install audit
sec_audit_start_svc auditd.service
sec_audit_remediate_done 150 "ensured auditd installed/started"
fi

}

sec_audit_remediate_logging_2() {
# RULE151-151
# RULE151:
if secaudit_rule_enabled 151; then
sec_audit_pkg_install rsyslog
sec_audit_remediate_done 151 "ensured packages: rsyslog"
fi

}

sec_audit_remediate_sudo_su() {
# RULE152-155
# RULE152:
if secaudit_rule_enabled 152; then
sec_audit_pkg_install sudo
sec_audit_remediate_done 152 "ensured packages: sudo"
fi

# RULE153:
if secaudit_rule_enabled 153; then
sec_audit_pkg_install sudo
mkdir -p /etc/sudoers.d
grep -q use_pty /etc/sudoers /etc/sudoers.d/* 2>/dev/null || echo 'Defaults use_pty' >/etc/sudoers.d/99-secaudit-pty
grep -q logfile /etc/sudoers /etc/sudoers.d/* 2>/dev/null || echo 'Defaults logfile="/var/log/sudo.log"' >/etc/sudoers.d/99-secaudit-logfile
chmod 440 /etc/sudoers.d/99-secaudit-pty /etc/sudoers.d/99-secaudit-logfile 2>/dev/null || true
sec_audit_remediate_done 153 "sudo use_pty/logfile baseline"
fi

# RULE154:
if secaudit_rule_enabled 154; then
sec_audit_pkg_install sudo
mkdir -p /etc/sudoers.d
grep -q use_pty /etc/sudoers /etc/sudoers.d/* 2>/dev/null || echo 'Defaults use_pty' >/etc/sudoers.d/99-secaudit-pty
grep -q logfile /etc/sudoers /etc/sudoers.d/* 2>/dev/null || echo 'Defaults logfile="/var/log/sudo.log"' >/etc/sudoers.d/99-secaudit-logfile
chmod 440 /etc/sudoers.d/99-secaudit-pty /etc/sudoers.d/99-secaudit-logfile 2>/dev/null || true
sec_audit_remediate_done 154 "sudo use_pty/logfile baseline"
fi

# RULE155:
if secaudit_rule_enabled 155; then
sec_audit_harden_path /etc/ssh/sshd_config 600 root:root
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key; do sec_audit_harden_path "$_k" 600 root:root; done; shopt -u nullglob
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key.pub; do sec_audit_harden_path "$_k" 644 root:root; done; shopt -u nullglob
sec_audit_remediate_done 155 "hardened ssh host key / sshd_config permissions"
fi

}

sec_audit_remediate_sshd_4() {
# RULE156-159
# RULE156:
if secaudit_rule_enabled 156; then
sec_audit_harden_path /etc/ssh/sshd_config 600 root:root
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key; do sec_audit_harden_path "$_k" 600 root:root; done; shopt -u nullglob
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key.pub; do sec_audit_harden_path "$_k" 644 root:root; done; shopt -u nullglob
sec_audit_remediate_done 156 "hardened ssh host key / sshd_config permissions"
fi

# RULE157:
if secaudit_rule_enabled 157; then
sec_audit_harden_path /etc/ssh/sshd_config 600 root:root
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key; do sec_audit_harden_path "$_k" 600 root:root; done; shopt -u nullglob
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key.pub; do sec_audit_harden_path "$_k" 644 root:root; done; shopt -u nullglob
sec_audit_remediate_done 157 "hardened ssh host key / sshd_config permissions"
fi

# RULE158:
if secaudit_rule_enabled 158; then
sec_audit_harden_path /etc/ssh/sshd_config 600 root:root
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key; do sec_audit_harden_path "$_k" 600 root:root; done; shopt -u nullglob
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key.pub; do sec_audit_harden_path "$_k" 644 root:root; done; shopt -u nullglob
sec_audit_remediate_done 158 "hardened ssh host key / sshd_config permissions"
fi

# RULE159:
if secaudit_rule_enabled 159; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_remediate_done 159 "hardened identity/config file permissions"
fi

}

sec_audit_remediate_filesystem_integrity() {
# RULE160-160
# RULE160:
if secaudit_rule_enabled 160; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_remediate_done 160 "hardened identity/config file permissions"
fi

}

sec_audit_remediate_identity_files_4() {
# RULE161-161
# RULE161:
if secaudit_rule_enabled 161; then
sec_audit_harden_path /etc/group 644 root:root
sec_audit_remediate_done 161 "hardened identity/config file permissions"
fi

}

sec_audit_remediate_accounts_3() {
# RULE162-162
# RULE162:
if secaudit_rule_enabled 162; then
sec_audit_harden_path /etc/group 644 root:root
sec_audit_remediate_done 162 "hardened identity/config file permissions"
fi

}

sec_audit_remediate_unused_services_4() {
# RULE163-163
# RULE163:
sec_audit_remediate_skip 163 'audit=1 is configured in /etc/default/grub'

}

sec_audit_remediate_auditd_4() {
# RULE164-166
# RULE164:
if secaudit_rule_enabled 164; then
sec_audit_pkg_install audit
sec_audit_start_svc auditd.service
sec_audit_remediate_done 164 "ensured auditd installed/started"
fi

# RULE165:
if secaudit_rule_enabled 165; then
sec_audit_set_faillock_kv deny 5
sec_audit_set_faillock_kv unlock_time 900
sec_audit_remediate_done 165 "faillock deny/unlock_time baseline"
fi

# RULE166:
if secaudit_rule_enabled 166; then
sec_audit_append_audit_watch '-w /etc/login.defs -p wa -k secaudit'
sec_audit_pkg_install audit
sec_audit_start_svc auditd.service
sec_audit_remediate_done 166 "audit watch rules appended"
fi

}

sec_audit_remediate_filesystem_partitions_2() {
# RULE167-176
# RULE167:
if secaudit_rule_enabled 167; then
sec_audit_ensure_mount_option /var nodev
sec_audit_remediate_done 167 "set nodev on /var"
fi

# RULE168:
if secaudit_rule_enabled 168; then
sec_audit_ensure_mount_option /var nosuid
sec_audit_remediate_done 168 "set nosuid on /var"
fi

# RULE169:
if secaudit_rule_enabled 169; then
sec_audit_ensure_mount_option /var/log nodev
sec_audit_remediate_done 169 "set nodev on /var/log"
fi

# RULE170:
if secaudit_rule_enabled 170; then
sec_audit_ensure_mount_option /var/log noexec
sec_audit_remediate_done 170 "set noexec on /var/log"
fi

# RULE171:
if secaudit_rule_enabled 171; then
sec_audit_ensure_mount_option /var/log nosuid
sec_audit_remediate_done 171 "set nosuid on /var/log"
fi

# RULE172:
if secaudit_rule_enabled 172; then
sec_audit_ensure_mount_option /var/log/audit noexec
sec_audit_remediate_done 172 "set noexec on /var/log/audit"
fi

# RULE173:
if secaudit_rule_enabled 173; then
sec_audit_ensure_mount_option /var/log/audit nodev
sec_audit_remediate_done 173 "set nodev on /var/log/audit"
fi

# RULE174:
if secaudit_rule_enabled 174; then
sec_audit_ensure_mount_option /var/log/audit nosuid
sec_audit_remediate_done 174 "set nosuid on /var/log/audit"
fi

# RULE175:
if secaudit_rule_enabled 175; then
sec_audit_ensure_mount_option /home nosuid
sec_audit_remediate_done 175 "set nosuid on /home"
fi

# RULE176:
if secaudit_rule_enabled 176; then
sec_audit_set_yum_gpgcheck
sec_audit_remediate_done 176 "enabled yum/dnf gpgcheck"
fi

}

sec_audit_remediate_accounts_4() {
# RULE177-177
# RULE177:
sec_audit_remediate_skip 177 'filesystem integrity is regularly checked (cron/cron.d entry references aide)'

}

sec_audit_remediate_process_hardening_2() {
# RULE178-178
# RULE178:
sec_audit_remediate_skip 178 'limits * hard core 0 present and systemd DefaultLimitCORE does not allow unlimited core dumps'

}

sec_audit_remediate_selinux_2() {
# RULE179-179
# RULE179:
if secaudit_rule_enabled 179; then
if [[ -f /etc/selinux/config ]]; then sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config; fi
setenforce 1 >/dev/null 2>&1 || true
sec_audit_remediate_done 179 "SELinux enforcing in config (reboot may be required)"
fi

}

sec_audit_remediate_unused_services_5() {
# RULE180-180
# RULE180:
if secaudit_rule_enabled 180; then
if [[ -f /etc/selinux/config ]]; then sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config; fi
setenforce 1 >/dev/null 2>&1 || true
sec_audit_remediate_done 180 "SELinux enforcing in config (reboot may be required)"
fi

}

sec_audit_remediate_gdm_2() {
# RULE181-183
# RULE181:
sec_audit_remediate_skip 181 'GDM login banner is configured'

# RULE182:
sec_audit_remediate_skip 182 'GDM disable-user-list is configured'

# RULE183:
sec_audit_remediate_skip 183 'XDMCP is not enabled (Enable=false in /etc/gdm/custom.conf)'

}

sec_audit_remediate_crypto_policy() {
# RULE184-187
# RULE184:
sec_audit_remediate_skip 184 'System-wide crypto policy is LEGACY in /etc/crypto-policies/config'

# RULE185:
if secaudit_rule_enabled 185; then
sec_audit_disable_svc named.service
sec_audit_remediate_done 185 "disabled units: named.service"
fi

# RULE186:
if secaudit_rule_enabled 186; then
sec_audit_disable_svc dovecot.socket
sec_audit_disable_svc dovecot.service
sec_audit_disable_svc cyrus-imapd.service
sec_audit_remediate_done 186 "disabled units: dovecot.socket dovecot.service cyrus-imapd.service"
fi

# RULE187:
if secaudit_rule_enabled 187; then
sec_audit_disable_svc vsftpd.service
sec_audit_remediate_done 187 "disabled units: vsftpd.service"
fi

}

sec_audit_remediate_unused_services_6() {
# RULE188-188
# RULE188:
if secaudit_rule_enabled 188; then
sec_audit_disable_svc rpcbind.socket
sec_audit_disable_svc rpcbind.service
sec_audit_remediate_done 188 "disabled units: rpcbind.socket rpcbind.service"
fi

}

sec_audit_remediate_chrony_2() {
# RULE189-190
# RULE189:
if secaudit_rule_enabled 189; then
sec_audit_pkg_install chrony
sec_audit_start_svc chronyd.service
sec_audit_remediate_done 189 "ensured chrony installed/started"
fi

# RULE190:
if secaudit_rule_enabled 190; then
sec_audit_pkg_install audit
sec_audit_start_svc auditd.service
sec_audit_remediate_done 190 "ensured auditd installed/started"
fi

}

sec_audit_remediate_sudo_su_2() {
# RULE191-191
# RULE191:
if secaudit_rule_enabled 191; then
sec_audit_append_audit_watch '-w /var/log/sudo.log -p wa -k secaudit'
sec_audit_append_audit_watch '-w /var/log/sudo.log"; -p wa -k secaudit'
sec_audit_pkg_install audit
sec_audit_start_svc auditd.service
sec_audit_remediate_done 191 "audit watch rules appended"
fi

}

sec_audit_remediate_auditd_5() {
# RULE192-198
# RULE192:
if secaudit_rule_enabled 192; then
sec_audit_append_audit_watch '-w /etc/login.defs -p wa -k secaudit'
sec_audit_pkg_install audit
sec_audit_start_svc auditd.service
sec_audit_remediate_done 192 "audit watch rules appended"
fi

# RULE193:
if secaudit_rule_enabled 193; then
sec_audit_pkg_install audit
sec_audit_start_svc auditd.service
sec_audit_remediate_done 193 "ensured auditd installed/started"
fi

# RULE194:
if secaudit_rule_enabled 194; then
sec_audit_pkg_install audit
sec_audit_start_svc auditd.service
sec_audit_remediate_done 194 "ensured auditd installed/started"
fi

# RULE195:
if secaudit_rule_enabled 195; then
sec_audit_pkg_install audit
sec_audit_start_svc auditd.service
sec_audit_remediate_done 195 "ensured auditd installed/started"
fi

# RULE196:
if secaudit_rule_enabled 196; then
sec_audit_pkg_install audit
sec_audit_start_svc auditd.service
sec_audit_remediate_done 196 "ensured auditd installed/started"
fi

# RULE197:
if secaudit_rule_enabled 197; then
sec_audit_pkg_install audit
sec_audit_start_svc auditd.service
sec_audit_remediate_done 197 "ensured auditd installed/started"
fi

# RULE198:
if secaudit_rule_enabled 198; then
sec_audit_pkg_install audit
sec_audit_start_svc auditd.service
sec_audit_remediate_done 198 "ensured auditd installed/started"
fi

}

sec_audit_remediate_sshd_5() {
# RULE199-199
# RULE199:
if secaudit_rule_enabled 199; then
sec_audit_harden_path /etc/ssh/sshd_config 600 root:root
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key; do sec_audit_harden_path "$_k" 600 root:root; done; shopt -u nullglob
shopt -s nullglob; for _k in /etc/ssh/ssh_host_*_key.pub; do sec_audit_harden_path "$_k" 644 root:root; done; shopt -u nullglob
sec_audit_remediate_done 199 "hardened ssh host key / sshd_config permissions"
fi

}

sec_audit_remediate_crypto_policy_2() {
# RULE200-200
# RULE200:
if secaudit_rule_enabled 200; then
sec_audit_set_sshd_kv LogLevel INFO
sec_audit_remediate_done 200 "sshd_config hardened keys"
fi

}

sec_audit_remediate_identity_files_5() {
# RULE201-202
# RULE201:
if secaudit_rule_enabled 201; then
sec_audit_pkg_install sudo
mkdir -p /etc/sudoers.d
grep -q use_pty /etc/sudoers /etc/sudoers.d/* 2>/dev/null || echo 'Defaults use_pty' >/etc/sudoers.d/99-secaudit-pty
grep -q logfile /etc/sudoers /etc/sudoers.d/* 2>/dev/null || echo 'Defaults logfile="/var/log/sudo.log"' >/etc/sudoers.d/99-secaudit-logfile
chmod 440 /etc/sudoers.d/99-secaudit-pty /etc/sudoers.d/99-secaudit-logfile 2>/dev/null || true
sec_audit_remediate_done 201 "sudo use_pty/logfile baseline"
fi

# RULE202:
if secaudit_rule_enabled 202; then
sec_audit_pkg_install sudo
mkdir -p /etc/sudoers.d
grep -q use_pty /etc/sudoers /etc/sudoers.d/* 2>/dev/null || echo 'Defaults use_pty' >/etc/sudoers.d/99-secaudit-pty
grep -q logfile /etc/sudoers /etc/sudoers.d/* 2>/dev/null || echo 'Defaults logfile="/var/log/sudo.log"' >/etc/sudoers.d/99-secaudit-logfile
chmod 440 /etc/sudoers.d/99-secaudit-pty /etc/sudoers.d/99-secaudit-logfile 2>/dev/null || true
sec_audit_remediate_done 202 "sudo use_pty/logfile baseline"
fi

}

sec_audit_remediate_sudo_su_3() {
# RULE203-206
# RULE203:
sec_audit_remediate_skip 203 'sudo authentication timeout is configured (${TIMEOUT} minutes)'

# RULE204:
sec_audit_remediate_skip 204 'access to the su command is restricted (pam_wheel)'

# RULE205:
if secaudit_rule_enabled 205; then
sec_audit_set_faillock_kv deny 5
sec_audit_set_faillock_kv unlock_time 900
sec_audit_remediate_done 205 "faillock deny/unlock_time baseline"
fi

# RULE206:
sec_audit_remediate_skip 206 'sticky bit is set on all world-writable directories (sample scan)'

}

sec_audit_remediate_identity_files_6() {
# RULE207-207
# RULE207:
if secaudit_rule_enabled 207; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_remediate_done 207 "hardened identity/config file permissions"
fi

}

sec_audit_remediate_filesystem_partitions_3() {
# RULE208-208
# RULE208:
sec_audit_remediate_skip 208 "separate partition / layout change requires host planning"

}

sec_audit_remediate_package_security() {
# RULE209-210
# RULE209:
sec_audit_remediate_skip 209 '/etc/yum.repos.d is missing'

# RULE210:
if secaudit_rule_enabled 210; then
sec_audit_append_audit_watch '-w /etc/aide.conf -p wa -k secaudit'
sec_audit_append_audit_watch '-w /etc/aide.conf.d/*.conf -p wa -k secaudit'
sec_audit_pkg_install audit
sec_audit_start_svc auditd.service
sec_audit_remediate_done 210 "audit watch rules appended"
fi

}

sec_audit_remediate_gdm_3() {
# RULE211-217
# RULE211:
sec_audit_remediate_skip 211 'GDM screen lock is configured'

# RULE212:
sec_audit_remediate_skip 212 'GDM automount is configured'

# RULE213:
sec_audit_remediate_skip 213 'GDM autorun-never is configured'

# RULE214:
if secaudit_rule_enabled 214; then
sec_audit_disable_kmod removable
sec_audit_remediate_done 214 "blacklisted kernel module(s): removable"
fi

# RULE215:
sec_audit_remediate_skip 215 'GDM automount=false is locked (not overridden)'

# RULE216:
sec_audit_remediate_skip 216 'GDM autorun-never is enabled'

# RULE217:
sec_audit_remediate_skip 217 'GDM autorun-never=true is locked (not overridden)'

}

sec_audit_remediate_unused_services_7() {
# RULE218-219
# RULE218:
if secaudit_rule_enabled 218; then
sec_audit_disable_svc avahi-daemon.socket
sec_audit_disable_svc avahi-daemon.service
sec_audit_remediate_done 218 "disabled units: avahi-daemon.socket avahi-daemon.service"
fi

# RULE219:
if secaudit_rule_enabled 219; then
sec_audit_pkg_remove dnsmasq
sec_audit_remediate_done 219 "removed packages: dnsmasq"
fi

}

sec_audit_remediate_client_tools_2() {
# RULE220-220
# RULE220:
if secaudit_rule_enabled 220; then
sec_audit_pkg_remove ftp
sec_audit_remediate_done 220 "removed packages: ftp"
fi

}

sec_audit_remediate_network_stack_3() {
# RULE221-221
# RULE221:
sec_audit_remediate_skip 221 'IPv6 status is identified (disable_ipv6=${_v6:-unknown})'

}

sec_audit_remediate_unused_services_8() {
# RULE222-222
# RULE222:
if secaudit_rule_enabled 222; then
sec_audit_disable_svc bluetooth.service
sec_audit_remediate_done 222 "disabled units: bluetooth.service"
fi

}

sec_audit_remediate_firewalld() {
# RULE223-224
# RULE223:
if secaudit_rule_enabled 223; then
sec_audit_start_svc firewalld.service
sec_audit_remediate_done 223 "ensured required services enabled/started"
fi

# RULE224:
if secaudit_rule_enabled 224; then
sec_audit_pkg_install audit
sec_audit_start_svc auditd.service
sec_audit_remediate_done 224 "ensured auditd installed/started"
fi

}

sec_audit_remediate_logging_3() {
# RULE225-226
# RULE225:
sec_audit_remediate_skip 225 'rsyslog is configured to receive remote logs (imtcp/imudp/imrelp module)'

# RULE226:
if secaudit_rule_enabled 226; then
sec_audit_set_login_defs_kv PASS_MIN_DAYS 1
sec_audit_remediate_done 226 "set PASS_MIN_DAYS=1 in login.defs"
fi

}

sec_audit_remediate_sshd_6() {
# RULE227-227
# RULE227:
if secaudit_rule_enabled 227; then
sec_audit_harden_path /etc/shadow 000 root:root
sec_audit_remediate_done 227 "hardened identity/config file permissions"
fi

}

sec_audit_remediate_identity_files_7() {
# RULE228-231
# RULE228:
if secaudit_rule_enabled 228; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_remediate_done 228 "hardened identity/config file permissions"
fi

# RULE229:
if secaudit_rule_enabled 229; then
sec_audit_harden_path /etc/shadow 000 root:root
sec_audit_remediate_done 229 "hardened identity/config file permissions"
fi

# RULE230:
sec_audit_remediate_skip 230 'Root PATH contains empty directory (::)'

# RULE231:
if secaudit_rule_enabled 231; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_remediate_done 231 "hardened identity/config file permissions"
fi

}

sec_audit_remediate_filesystem_integrity_2() {
# RULE232-232
# RULE232:
if secaudit_rule_enabled 232; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_remediate_done 232 "hardened identity/config file permissions"
fi

}

sec_audit_remediate_logging_4() {
# RULE233-233
# RULE233:
sec_audit_remediate_skip 233 'One or more audit log files have overly permissive modes'

}

sec_audit_remediate_auditd_6() {
# RULE234-241
# RULE234:
sec_audit_remediate_skip 234 'the audit log file directory mode is configured'

# RULE235:
sec_audit_remediate_skip 235 'Audit .conf/.rules files have insecure permissions'

# RULE236:
sec_audit_remediate_skip 236 'Audit configuration files are not owned as required'

# RULE237:
sec_audit_remediate_skip 237 'Audit configuration files group ownership does not meet policy'

# RULE238:
if secaudit_rule_enabled 238; then
sec_audit_pkg_install audit
sec_audit_start_svc auditd.service
sec_audit_remediate_done 238 "ensured auditd installed/started"
fi

# RULE239:
if secaudit_rule_enabled 239; then
sec_audit_pkg_install audit
sec_audit_start_svc auditd.service
sec_audit_remediate_done 239 "ensured auditd installed/started"
fi

# RULE240:
if secaudit_rule_enabled 240; then
sec_audit_pkg_install audit
sec_audit_start_svc auditd.service
sec_audit_remediate_done 240 "ensured auditd installed/started"
fi

# RULE241:
if secaudit_rule_enabled 241; then
sec_audit_pkg_install audit
sec_audit_start_svc auditd.service
sec_audit_remediate_done 241 "ensured auditd installed/started"
fi


	if [ "${REMEDIATE_SECURITY_UPGRADE}" = "1" ]; then
		if sec_audit_have_bin dnf; then
			timeout 300 dnf upgrade --security -y >/dev/null 2>&1 || true
		elif sec_audit_have_bin yum; then
			timeout 300 yum update --security -y >/dev/null 2>&1 || true
		fi
	else
		sec_audit_log "skipping security upgrade (set REMEDIATE_SECURITY_UPGRADE=1 to enable)"
	fi
	sec_audit_log "remediation complete (RHEL9_remediation.sh)"
}

sec_audit_main() {
    sec_audit_log "starting remediation (RHEL9)"
    sec_audit_remediate_kernel_modules
    sec_audit_remediate_filesystem_partitions
    sec_audit_remediate_sshd
    sec_audit_remediate_banners
    sec_audit_remediate_accounts
    sec_audit_remediate_bootloader
    sec_audit_remediate_process_hardening
    sec_audit_remediate_selinux
    sec_audit_remediate_banners_2
    sec_audit_remediate_gdm
    sec_audit_remediate_unused_services
    sec_audit_remediate_client_tools
    sec_audit_remediate_chrony
    sec_audit_remediate_network_stack
    sec_audit_remediate_auditd
    sec_audit_remediate_unused_services_2
    sec_audit_remediate_logging
    sec_audit_remediate_pam_auth
    sec_audit_remediate_sshd_2
    sec_audit_remediate_banners_3
    sec_audit_remediate_identity_files
    sec_audit_remediate_accounts_2
    sec_audit_remediate_sshd_3
    sec_audit_remediate_aide
    sec_audit_remediate_identity_files_2
    sec_audit_remediate_auditd_2
    sec_audit_remediate_identity_files_3
    sec_audit_remediate_unused_services_3
    sec_audit_remediate_network_stack_2
    sec_audit_remediate_auditd_3
    sec_audit_remediate_kernel_modules_2
    sec_audit_remediate_logging_2
    sec_audit_remediate_sudo_su
    sec_audit_remediate_sshd_4
    sec_audit_remediate_filesystem_integrity
    sec_audit_remediate_identity_files_4
    sec_audit_remediate_accounts_3
    sec_audit_remediate_unused_services_4
    sec_audit_remediate_auditd_4
    sec_audit_remediate_filesystem_partitions_2
    sec_audit_remediate_accounts_4
    sec_audit_remediate_process_hardening_2
    sec_audit_remediate_selinux_2
    sec_audit_remediate_unused_services_5
    sec_audit_remediate_gdm_2
    sec_audit_remediate_crypto_policy
    sec_audit_remediate_unused_services_6
    sec_audit_remediate_chrony_2
    sec_audit_remediate_sudo_su_2
    sec_audit_remediate_auditd_5
    sec_audit_remediate_sshd_5
    sec_audit_remediate_crypto_policy_2
    sec_audit_remediate_identity_files_5
    sec_audit_remediate_sudo_su_3
    sec_audit_remediate_identity_files_6
    sec_audit_remediate_filesystem_partitions_3
    sec_audit_remediate_package_security
    sec_audit_remediate_gdm_3
    sec_audit_remediate_unused_services_7
    sec_audit_remediate_client_tools_2
    sec_audit_remediate_network_stack_3
    sec_audit_remediate_unused_services_8
    sec_audit_remediate_firewalld
    sec_audit_remediate_logging_3
    sec_audit_remediate_sshd_6
    sec_audit_remediate_identity_files_7
    sec_audit_remediate_filesystem_integrity_2
    sec_audit_remediate_logging_4
    sec_audit_remediate_auditd_6
}

# secaudit-restore-journal: paired with RHEL9_remediation.sh
SECAUDIT_JOURNAL="${SECAUDIT_JOURNAL:-/var/backups/secaudit-rhel9.journal}"
SECAUDIT_PKG="${SECAUDIT_PKG:-dnf}"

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


if sec_audit_rename_fn sec_audit_ensure_mount_option; then
sec_audit_ensure_mount_option() {
		sec_audit_guard_file /etc/fstab
	sec_audit_guard_file /var/tmp
	sec_audit_remember_mount "$1"
	sec_audit_ensure_mount_option_raw "$@"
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


if sec_audit_rename_fn sec_audit_set_sshd_kv; then
sec_audit_set_sshd_kv() {
		sec_audit_guard_file /etc/ssh/sshd_config
	sec_audit_guard_file /etc/ssh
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


if sec_audit_rename_fn sec_audit_set_yum_gpgcheck; then
sec_audit_set_yum_gpgcheck() {
		sec_audit_guard_file /etc/yum.conf
	sec_audit_guard_file /etc/dnf/dnf.conf
	sec_audit_set_yum_gpgcheck_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_append_audit_watch; then
sec_audit_append_audit_watch() {
		sec_audit_guard_file /etc/audit/rules.d
	sec_audit_append_audit_watch_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_remediate_selinux; then
sec_audit_remediate_selinux() {
		sec_audit_guard_file /etc/selinux/config
	sec_audit_guard_file /etc/issue
	sec_audit_guard_file /etc/issue.net
	sec_audit_remediate_selinux_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_remediate_sudo_su; then
sec_audit_remediate_sudo_su() {
		sec_audit_guard_file /etc/sudoers.d
	sec_audit_guard_file /etc/sudoers
	sec_audit_guard_file /etc/sudoers.d/99-secaudit-pty
	sec_audit_guard_file /var/log/sudo.log
	sec_audit_guard_file /etc/sudoers.d/99-secaudit-logfile
	sec_audit_guard_file /etc/ssh/sshd_config
	sec_audit_guard_file /etc/ssh/ssh_host
	sec_audit_remediate_sudo_su_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_remediate_selinux_2; then
sec_audit_remediate_selinux_2() {
		sec_audit_guard_file /etc/selinux/config
	sec_audit_remediate_selinux_2_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_remediate_unused_services_5; then
sec_audit_remediate_unused_services_5() {
		sec_audit_guard_file /etc/selinux/config
	sec_audit_remediate_unused_services_5_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_remediate_identity_files_5; then
sec_audit_remediate_identity_files_5() {
		sec_audit_guard_file /etc/sudoers.d
	sec_audit_guard_file /etc/sudoers
	sec_audit_guard_file /etc/sudoers.d/99-secaudit-pty
	sec_audit_guard_file /var/log/sudo.log
	sec_audit_guard_file /etc/sudoers.d/99-secaudit-logfile
	sec_audit_remediate_identity_files_5_raw "$@"
}
fi


if sec_audit_rename_fn sec_audit_main; then
sec_audit_main() {
		if command -v getenforce >/dev/null 2>&1; then
		sec_audit_journal_once selinux getenforce "$(getenforce 2>/dev/null || true)"
	fi
	sec_audit_guard_file /etc/selinux/config
	sec_audit_main_raw "$@"
}
fi

sec_audit_main "$@"

