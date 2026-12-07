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

OS15_ALLOW_CONTAINER_KMOD="${OS15_ALLOW_CONTAINER_KMOD:-${CRE_ALLOW_CONTAINER_KMOD:-0}}"
OS15_REMEDIATE_SECURITY_UPGRADE="${OS15_REMEDIATE_SECURITY_UPGRADE:-0}"
OS15_SYSCTL_FILE="/etc/sysctl.d/99-secaudit-opensuse15.conf"
OS15_MODPROBE_PREFIX="/etc/modprobe.d/sec-audit-disable"

sec_audit_have_bin() { command -v "$1" >/dev/null 2>&1; }
sec_audit_log() { printf '[remediation] %s\n' "$*"; }
sec_audit_remediate_done() { secaudit_rule_enabled "$1" || return 0; printf '[remediation] REMEDIATE RULE%s= applied: %s\n' "$1" "$2"; }
sec_audit_remediate_skip() { secaudit_rule_enabled "$1" || return 0; printf '[remediation] REMEDIATE RULE%s= SKIP: manual step required - %s\n' "$1" "$2"; }

sec_audit_pkg_install() {
	local need=() p
	sec_audit_have_bin zypper || return 0
	for p in "$@"; do
		rpm -q "$p" &>/dev/null && continue
		need+=("$p")
	done
	((${#need[@]})) || return 0
	timeout 90 zypper --non-interactive install --no-recommends "${need[@]}" >/dev/null 2>&1 || true
}

sec_audit_pkg_remove() {
	local p
	sec_audit_have_bin zypper || return 0
	for p in "$@"; do
		rpm -q "$p" &>/dev/null || continue
		timeout 60 zypper --non-interactive remove -y "$p" >/dev/null 2>&1 || true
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

sec_audit_disable_kmod() {
	local mod="$1" f="${OS15_MODPROBE_PREFIX}-${mod//\//_}.conf"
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
		# container-friendly: tmpfs overlay entry when mount absent
		case "$mp" in
		/tmp|/dev/shm|/var/tmp)
			echo "tmpfs ${mp} tmpfs defaults,${opt} 0 0" >>/etc/fstab
			mountpoint -q "$mp" 2>/dev/null || mkdir -p "$mp"
			mount "$mp" >/dev/null 2>&1 || mount -o remount,${opt} "$mp" >/dev/null 2>&1 || true
			;;
		esac
	fi
}

sec_audit_set_sysctl() {
	local key="$1" val="$2"
	mkdir -p /etc/sysctl.d
	if [[ -f $OS15_SYSCTL_FILE ]] && grep -qE "^[[:space:]]*${key}[[:space:]]*=" "$OS15_SYSCTL_FILE"; then
		sed -i "s|^[[:space:]]*${key}[[:space:]]*=.*|${key} = ${val}|" "$OS15_SYSCTL_FILE"
	else
		echo "${key} = ${val}" >>"$OS15_SYSCTL_FILE"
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

sec_audit_harden_path() {
	local path="$1" mode="$2" owner="${3:-root:root}"
	[[ -e $path ]] || return 0
	chmod "$mode" "$path" 2>/dev/null || true
	chown "$owner" "$path" 2>/dev/null || true
}


sec_audit_remediate_kernel_modules() {
# RULE1-3
# RULE1:
if secaudit_rule_enabled 1; then
sec_audit_disable_kmod squashfs
sec_audit_remediate_done 1 "blacklisted kernel module squashfs"
fi

# RULE2:
if secaudit_rule_enabled 2; then
sec_audit_disable_kmod freevxfs
sec_audit_remediate_done 2 "blacklisted kernel module(s): freevxfs"
fi

# RULE3:
if secaudit_rule_enabled 3; then
sec_audit_disable_kmod hfs
sec_audit_remediate_done 3 "blacklisted kernel module hfs"
fi

}

sec_audit_remediate_sshd() {
# RULE4-7
# RULE4:
sec_audit_remediate_skip 4 "separate partition / layout change requires host planning"

# RULE5:
if secaudit_rule_enabled 5; then
sec_audit_ensure_mount_option /tmp nodev
sec_audit_remediate_done 5 "set nodev on /tmp"
fi

# RULE6:
if secaudit_rule_enabled 6; then
sec_audit_ensure_mount_option /tmp nosuid
sec_audit_remediate_done 6 "set nosuid on /tmp"
fi

# RULE7:
if secaudit_rule_enabled 7; then
sec_audit_ensure_mount_option /tmp noexec
sec_audit_remediate_done 7 "set noexec on /tmp"
fi

}

sec_audit_remediate_kernel_modules_2() {
# RULE8-8
# RULE8:
sec_audit_remediate_skip 8 "separate partition / layout change requires host planning"

}

sec_audit_remediate_filesystem_partitions() {
# RULE9-17
# RULE9:
sec_audit_remediate_skip 9 "separate partition / layout change requires host planning"

# RULE10:
if secaudit_rule_enabled 10; then
sec_audit_ensure_mount_option /var/tmp nodev
sec_audit_remediate_done 10 "set nodev on /var/tmp"
fi

# RULE11:
if secaudit_rule_enabled 11; then
sec_audit_ensure_mount_option /var/tmp nosuid
sec_audit_remediate_done 11 "set nosuid on /var/tmp"
fi

# RULE12:
if secaudit_rule_enabled 12; then
sec_audit_ensure_mount_option /var/tmp noexec
sec_audit_remediate_done 12 "set noexec on /var/tmp"
fi

# RULE13:
sec_audit_remediate_skip 13 "separate partition / layout change requires host planning"

# RULE14:
sec_audit_remediate_skip 14 "separate partition / layout change requires host planning"

# RULE15:
sec_audit_remediate_skip 15 "separate partition / layout change requires host planning"

# RULE16:
if secaudit_rule_enabled 16; then
sec_audit_ensure_mount_option /home nodev
sec_audit_remediate_done 16 "set nodev on /home"
fi

# RULE17:
sec_audit_remediate_skip 17 "separate partition / layout change requires host planning"

}

sec_audit_remediate_sshd_2() {
# RULE18-19
# RULE18:
if secaudit_rule_enabled 18; then
sec_audit_ensure_mount_option /dev/shm nosuid
sec_audit_remediate_done 18 "set nosuid on /dev/shm"
fi

# RULE19:
if secaudit_rule_enabled 19; then
sec_audit_ensure_mount_option /dev/shm noexec
sec_audit_remediate_done 19 "set noexec on /dev/shm"
fi

}

sec_audit_remediate_filesystem_integrity() {
# RULE20-20
# RULE20:
sec_audit_remediate_skip 20 'sticky bit is set on all world-writable directories'

}

sec_audit_remediate_kernel_modules_3() {
# RULE21-21
# RULE21:
if secaudit_rule_enabled 21; then
sec_audit_disable_svc autofs.service
sec_audit_remediate_done 21 "disabled units: autofs.service autofs.service"
fi

}

sec_audit_remediate_banners() {
# RULE22-22
# RULE22:
sec_audit_remediate_skip 22 'host-specific remediation for RULE22'

}

sec_audit_remediate_bootloader() {
# RULE23-24
# RULE23:
sec_audit_remediate_skip 23 'bootloader password is set (grub.cfg under /boot/grub2 or EFI)'

# RULE24:
sec_audit_remediate_skip 24 'access to bootloader config is configured'

}

sec_audit_remediate_process_hardening() {
# RULE25-27
# RULE25:
if secaudit_rule_enabled 25; then
sec_audit_set_sysctl fs.protected_hardlinks 1
sec_audit_remediate_done 25 "set fs.protected_hardlinks=1"
fi

# RULE26:
sec_audit_remediate_skip 26 'core file size limits are not configured (limits * hard core 0 not found)'

# RULE27:
if secaudit_rule_enabled 27; then
sec_audit_set_sysctl fs.protected_symlinks 1
sec_audit_remediate_done 27 "set fs.protected_symlinks=1"
fi

}

sec_audit_remediate_banners_2() {
# RULE28-33
# RULE28:
sec_audit_remediate_skip 28 'System-wide crypto policy is LEGACY in /etc/crypto-policies/config'

# RULE29:
sec_audit_remediate_skip 29 'System-wide crypto policy is LEGACY in /etc/crypto-policies/config'

# RULE30:
sec_audit_remediate_skip 30 'XD/NX support is enabled'

# RULE31:
if secaudit_rule_enabled 31; then
sec_audit_set_sysctl kernel.randomize_va_space 2
sec_audit_remediate_done 31 "set kernel.randomize_va_space=2"
fi

# RULE32:
sec_audit_remediate_skip 32 'Weak MAC algorithms still present in /etc/crypto-policies/state/CURRENT.pol'

# RULE33:
sec_audit_remediate_skip 33 'system wide crypto policy disables cbc for ssh'

}

sec_audit_remediate_selinux() {
# RULE34-35
# RULE34:
sec_audit_remediate_skip 34 'AppArmor is enabled in the bootloader configuration'

# RULE35:
sec_audit_remediate_skip 35 'all AppArmor profiles are enforcing'

}

sec_audit_remediate_banners_3() {
# RULE36-42
# RULE36:
if secaudit_rule_enabled 36; then
mkdir -p /etc
printf "%s\n" "Authorized uses only. All activity may be monitored." >/etc/issue
printf "%s\n" "Authorized uses only. All activity may be monitored." >/etc/issue.net
sec_audit_remediate_done 36 "set login banners"
fi

# RULE37:
if secaudit_rule_enabled 37; then
mkdir -p /etc
printf "%s\n" "Authorized uses only. All activity may be monitored." >/etc/issue
printf "%s\n" "Authorized uses only. All activity may be monitored." >/etc/issue.net
sec_audit_remediate_done 37 "set login banners"
fi

# RULE38:
if secaudit_rule_enabled 38; then
mkdir -p /etc
printf "%s\n" "Authorized uses only. All activity may be monitored." >/etc/issue
printf "%s\n" "Authorized uses only. All activity may be monitored." >/etc/issue.net
sec_audit_remediate_done 38 "set login banners"
fi

# RULE39:
if secaudit_rule_enabled 39; then
mkdir -p /etc
printf "%s\n" "Authorized uses only. All activity may be monitored." >/etc/issue
printf "%s\n" "Authorized uses only. All activity may be monitored." >/etc/issue.net
sec_audit_remediate_done 39 "set login banners"
fi

# RULE40:
if secaudit_rule_enabled 40; then
mkdir -p /etc
printf "%s\n" "Authorized uses only. All activity may be monitored." >/etc/issue
printf "%s\n" "Authorized uses only. All activity may be monitored." >/etc/issue.net
sec_audit_remediate_done 40 "set login banners"
fi

# RULE41:
if secaudit_rule_enabled 41; then
mkdir -p /etc
printf "%s\n" "Authorized uses only. All activity may be monitored." >/etc/issue
printf "%s\n" "Authorized uses only. All activity may be monitored." >/etc/issue.net
sec_audit_remediate_done 41 "set login banners"
fi

# RULE42:
sec_audit_remediate_skip 42 'host-specific remediation for RULE42'

}

sec_audit_remediate_unused_services() {
# RULE43-43
# RULE43:
if secaudit_rule_enabled 43; then
sec_audit_pkg_remove ntp
sec_audit_pkg_remove chrony
sec_audit_remediate_done 43 "removed packages: ntp chrony"
fi

}

sec_audit_remediate_chrony() {
# RULE44-48
# RULE44:
if secaudit_rule_enabled 44; then
sec_audit_pkg_remove xorg-x11-server-Xorg
sec_audit_pkg_remove xorg-x11
sec_audit_remediate_done 44 "removed packages: xorg-x11-server-Xorg xorg-x11"
fi

# RULE45:
if secaudit_rule_enabled 45; then
sec_audit_disable_svc avahi-daemon.socket
sec_audit_disable_svc avahi-daemon.service
sec_audit_remediate_done 45 "disabled units: avahi-daemon.socket avahi-daemon.service"
fi

# RULE46:
if secaudit_rule_enabled 46; then
sec_audit_disable_svc cups.socket
sec_audit_disable_svc cups.service
sec_audit_remediate_done 46 "disabled units: cups.socket cups.service"
fi

# RULE47:
if secaudit_rule_enabled 47; then
sec_audit_pkg_remove dhcp-server
sec_audit_pkg_remove dhcpd
sec_audit_remediate_done 47 "removed packages: dhcp-server dhcpd"
fi

# RULE48:
if secaudit_rule_enabled 48; then
sec_audit_disable_svc nfs-server.service
sec_audit_remediate_done 48 "disabled units: nfs-server.service"
fi

}

sec_audit_remediate_unused_services_2() {
# RULE49-50
# RULE49:
sec_audit_remediate_skip 49 'X window server services (xorg-x11) are installed'

# RULE50:
if secaudit_rule_enabled 50; then
sec_audit_disable_svc avahi-daemon.service
sec_audit_remediate_done 50 "disabled units: avahi-daemon.service"
fi

}

sec_audit_remediate_client_tools() {
# RULE51-66
# RULE51:
if secaudit_rule_enabled 51; then
sec_audit_pkg_remove cups
sec_audit_remediate_done 51 "removed packages: cups"
fi

# RULE52:
if secaudit_rule_enabled 52; then
sec_audit_pkg_remove dhcp
sec_audit_remediate_done 52 "removed packages: dhcp"
fi

# RULE53:
if secaudit_rule_enabled 53; then
sec_audit_disable_svc slapd.service
sec_audit_remediate_done 53 "disabled units: slapd.service"
fi

# RULE54:
if secaudit_rule_enabled 54; then
sec_audit_pkg_remove nfs-utils
sec_audit_remediate_done 54 "removed packages: nfs-utils"
fi

# RULE55:
if secaudit_rule_enabled 55; then
sec_audit_pkg_remove nfs-utils
sec_audit_remediate_done 55 "removed packages: nfs-utils"
fi

# RULE56:
if secaudit_rule_enabled 56; then
sec_audit_disable_svc named.service
sec_audit_remediate_done 56 "disabled units: named.service"
fi

# RULE57:
if secaudit_rule_enabled 57; then
sec_audit_pkg_remove vsftpd
sec_audit_pkg_remove pure-ftpd
sec_audit_remediate_done 57 "removed packages: vsftpd pure-ftpd"
fi

# RULE58:
if secaudit_rule_enabled 58; then
sec_audit_disable_svc httpd
sec_audit_remediate_done 58 "disabled units: httpd"
fi

# RULE59:
if secaudit_rule_enabled 59; then
sec_audit_pkg_remove dovecot
sec_audit_pkg_remove cyrus-imapd
sec_audit_remediate_done 59 "removed packages: dovecot cyrus-imapd"
fi

# RULE60:
if secaudit_rule_enabled 60; then
sec_audit_disable_svc smb.service
sec_audit_remediate_done 60 "disabled units: smb.service"
fi

# RULE61:
if secaudit_rule_enabled 61; then
sec_audit_disable_svc squid.service
sec_audit_remediate_done 61 "disabled units: squid.service"
fi

# RULE62:
if secaudit_rule_enabled 62; then
sec_audit_disable_svc snmpd.service
sec_audit_remediate_done 62 "disabled units: snmpd.service"
fi

# RULE63:
sec_audit_remediate_skip 63 'mail transfer agent is listening on a non-loopback interface (port 25)'

# RULE64:
if secaudit_rule_enabled 64; then
sec_audit_disable_svc ypserv.service
sec_audit_remediate_done 64 "disabled units: ypserv.service"
fi

# RULE65:
if secaudit_rule_enabled 65; then
sec_audit_disable_svc rsync.service
sec_audit_remediate_done 65 "disabled units: rsync.service"
fi

# RULE66:
if secaudit_rule_enabled 66; then
sec_audit_pkg_remove telnetd
sec_audit_pkg_remove xinetd
sec_audit_remediate_done 66 "removed packages: telnetd xinetd"
fi

}

sec_audit_remediate_chrony_2() {
# RULE67-68
# RULE67:
if secaudit_rule_enabled 67; then
sec_audit_disable_svc chronyd.service
sec_audit_remediate_done 67 "disabled units: chronyd.service chronyd.service chronyd.service"
fi

# RULE68:
if secaudit_rule_enabled 68; then
sec_audit_pkg_remove talk
sec_audit_remediate_done 68 "removed packages: talk"
fi

}

sec_audit_remediate_client_tools_2() {
# RULE69-70
# RULE69:
if secaudit_rule_enabled 69; then
sec_audit_pkg_remove telnet
sec_audit_remediate_done 69 "removed packages: telnet"
fi

# RULE70:
if secaudit_rule_enabled 70; then
sec_audit_pkg_remove openldap2-client
sec_audit_remediate_done 70 "removed packages: openldap2-client"
fi

}

sec_audit_remediate_network_stack() {
# RULE71-84
# RULE71:
if secaudit_rule_enabled 71; then
sec_audit_disable_kmod atm
sec_audit_remediate_done 71 "blacklisted kernel module atm"
fi

# RULE72:
if secaudit_rule_enabled 72; then
sec_audit_disable_kmod can
sec_audit_remediate_done 72 "blacklisted kernel module can"
fi

# RULE73:
if secaudit_rule_enabled 73; then
sec_audit_set_sysctl net.ipv4.conf.all.accept_source_route 0
sec_audit_remediate_done 73 "set net.ipv4.conf.all.accept_source_route=0"
fi

# RULE74:
if secaudit_rule_enabled 74; then
sec_audit_set_sysctl net.ipv4.conf.all.accept_redirects 0
sec_audit_remediate_done 74 "set net.ipv4.conf.all.accept_redirects=0"
fi

# RULE75:
if secaudit_rule_enabled 75; then
sec_audit_set_sysctl net.ipv4.conf.all.secure_redirects 0
sec_audit_remediate_done 75 "set net.ipv4.conf.all.secure_redirects=0"
fi

# RULE76:
if secaudit_rule_enabled 76; then
sec_audit_set_sysctl net.ipv4.conf.all.log_martians 1
sec_audit_remediate_done 76 "set net.ipv4.conf.all.log_martians=1"
fi

# RULE77:
if secaudit_rule_enabled 77; then
sec_audit_set_sysctl net.ipv4.icmp_echo_ignore_broadcasts 1
sec_audit_remediate_done 77 "set net.ipv4.icmp_echo_ignore_broadcasts=1"
fi

# RULE78:
if secaudit_rule_enabled 78; then
sec_audit_set_sysctl net.ipv4.icmp_ignore_bogus_error_responses 1
sec_audit_remediate_done 78 "set net.ipv4.icmp_ignore_bogus_error_responses=1"
fi

# RULE79:
if secaudit_rule_enabled 79; then
sec_audit_set_sysctl net.ipv4.conf.all.rp_filter 1
sec_audit_remediate_done 79 "set net.ipv4.conf.all.rp_filter=1"
fi

# RULE80:
if secaudit_rule_enabled 80; then
sec_audit_set_sysctl net.ipv4.tcp_syncookies 1
sec_audit_remediate_done 80 "set net.ipv4.tcp_syncookies=1"
fi

# RULE81:
if secaudit_rule_enabled 81; then
sec_audit_set_sysctl net.ipv6.conf.all.accept_ra 0
sec_audit_remediate_done 81 "set net.ipv6.conf.all.accept_ra=0"
fi

# RULE82:
if secaudit_rule_enabled 82; then
sec_audit_disable_kmod dccp
sec_audit_remediate_done 82 "blacklisted kernel module(s): dccp"
fi

# RULE83:
if secaudit_rule_enabled 83; then
sec_audit_disable_kmod sctp
sec_audit_remediate_done 83 "blacklisted kernel module sctp"
fi

# RULE84:
if secaudit_rule_enabled 84; then
sec_audit_pkg_install iptables
sec_audit_remediate_done 84 "ensured packages: iptables"
fi

}

sec_audit_remediate_auditd() {
# RULE85-87
# RULE85:
sec_audit_remediate_skip 85 'audit log storage size is configured'

# RULE86:
sec_audit_remediate_skip 86 'system is disabled when audit logs are full'

# RULE87:
sec_audit_remediate_skip 87 'audit logs are not automatically deleted'

}

sec_audit_remediate_unused_services_3() {
# RULE88-89
# RULE88:
if secaudit_rule_enabled 88; then
sec_audit_disable_svc auditd.service
sec_audit_remediate_done 88 "disabled units: auditd.service auditd.service"
fi

# RULE89:
if secaudit_rule_enabled 89; then
sec_audit_disable_svc rsyslog.service
sec_audit_remediate_done 89 "disabled units: rsyslog.service rsyslog.service"
fi

}

sec_audit_remediate_logging() {
# RULE90-93
# RULE90:
sec_audit_remediate_skip 90 'rsyslog default file permissions configured'

# RULE91:
sec_audit_remediate_skip 91 'rsyslog is configured to send logs to a remote host'

# RULE92:
sec_audit_remediate_skip 92 'host-specific remediation for RULE92'

# RULE93:
sec_audit_remediate_skip 93 'rsyslog is configured to receive logs from remote clients (imtcp loaded)'

}

sec_audit_remediate_unused_services_4() {
# RULE94-102
# RULE94:
if secaudit_rule_enabled 94; then
sec_audit_disable_svc systemd-journald.service
sec_audit_remediate_done 94 "disabled units: systemd-journald.service"
fi

# RULE95:
sec_audit_remediate_skip 95 'journald Storage is configured'

# RULE96:
sec_audit_remediate_skip 96 'journald ForwardToSyslog is disabled'

# RULE97:
sec_audit_remediate_skip 97 'journald Compress is configured'

# RULE98:
sec_audit_remediate_skip 98 'journald log file rotation is configured'

# RULE99:
sec_audit_remediate_skip 99 'permissions on all logfiles are configured'

# RULE100:
sec_audit_remediate_skip 100 'logrotate is configured'

# RULE101:
sec_audit_remediate_skip 101 "sshd setting requires host-specific review"

# RULE102:
sec_audit_remediate_skip 102 "sshd setting requires host-specific review"

}

sec_audit_remediate_sshd_3() {
# RULE103-122
# RULE103:
sec_audit_remediate_skip 103 "sshd setting requires host-specific review"

# RULE104:
if secaudit_rule_enabled 104; then
sec_audit_set_sshd_kv Banner /etc/issue.net
sec_audit_remediate_done 104 "sshd_config hardened keys"
fi

# RULE105:
sec_audit_remediate_skip 105 "sshd setting requires host-specific review"

# RULE106:
if secaudit_rule_enabled 106; then
sec_audit_set_sshd_kv ClientAliveInterval 15
sec_audit_set_sshd_kv ClientAliveCountMax 3
sec_audit_remediate_done 106 "sshd_config hardened keys"
fi

# RULE107:
sec_audit_remediate_skip 107 "sshd setting requires host-specific review"

# RULE108:
if secaudit_rule_enabled 108; then
sec_audit_pkg_install sudo
sec_audit_remediate_done 108 "ensured packages: sudo"
fi

# RULE109:
sec_audit_remediate_skip 109 "sshd setting requires host-specific review"

# RULE110:
sec_audit_remediate_skip 110 "sshd setting requires host-specific review"

# RULE111:
sec_audit_remediate_skip 111 'sudo timestamp_timeout is configured'

# RULE112:
if secaudit_rule_enabled 112; then
sec_audit_harden_path /etc/group 644 root:root
sec_audit_remediate_done 112 "hardened identity file permissions"
fi

# RULE113:
if secaudit_rule_enabled 113; then
sec_audit_set_sshd_kv IgnoreRhosts yes
sec_audit_remediate_done 113 "sshd_config hardened keys"
fi

# RULE114:
if secaudit_rule_enabled 114; then
sec_audit_set_sshd_kv HostbasedAuthentication no
sec_audit_remediate_done 114 "sshd_config hardened keys"
fi

# RULE115:
if secaudit_rule_enabled 115; then
sec_audit_set_sshd_kv PermitRootLogin no
sec_audit_remediate_done 115 "sshd_config hardened keys"
fi

# RULE116:
if secaudit_rule_enabled 116; then
sec_audit_set_sshd_kv PermitEmptyPasswords no
sec_audit_remediate_done 116 "sshd_config hardened keys"
fi

# RULE117:
if secaudit_rule_enabled 117; then
sec_audit_set_sshd_kv PermitUserEnvironment no
sec_audit_remediate_done 117 "sshd_config hardened keys"
fi

# RULE118:
sec_audit_remediate_skip 118 "sshd setting requires host-specific review"

# RULE119:
if secaudit_rule_enabled 119; then
sec_audit_set_sshd_kv ClientAliveInterval 15
sec_audit_remediate_done 119 "sshd_config hardened keys"
fi

# RULE120:
if secaudit_rule_enabled 120; then
sec_audit_set_sshd_kv ClientAliveCountMax 3
sec_audit_remediate_done 120 "sshd_config hardened keys"
fi

# RULE121:
if secaudit_rule_enabled 121; then
sec_audit_set_sshd_kv LoginGraceTime 60
sec_audit_remediate_done 121 "sshd_config hardened keys"
fi

# RULE122:
sec_audit_remediate_skip 122 'NOPASSWD or password-less sudo rules violate escalation policy'

}

sec_audit_remediate_banners_4() {
# RULE123-123
# RULE123:
if secaudit_rule_enabled 123; then
sec_audit_set_sshd_kv Banner /etc/issue.net
sec_audit_remediate_done 123 "sshd_config hardened keys"
fi

}

sec_audit_remediate_sudo_su() {
# RULE124-128
# RULE124:
sec_audit_remediate_skip 124 'password creation requirements (minlen) are configured'

# RULE125:
sec_audit_remediate_skip 125 'password complexity is configured'

# RULE126:
sec_audit_remediate_skip 126 'lockout for failed password attempts is configured'

# RULE127:
sec_audit_remediate_skip 127 'lockout unlock_time is configured'

# RULE128:
sec_audit_remediate_skip 128 'password reuse is limited'

}

sec_audit_remediate_accounts() {
# RULE129-144
# RULE129:
if secaudit_rule_enabled 129; then
sec_audit_set_login_defs_kv PASS_MAX_DAYS 365
sec_audit_remediate_done 129 "set PASS_MAX_DAYS=365 in login.defs"
fi

# RULE130:
if secaudit_rule_enabled 130; then
sec_audit_set_login_defs_kv PASS_MIN_DAYS 1
sec_audit_remediate_done 130 "set PASS_MIN_DAYS=1 in login.defs"
fi

# RULE131:
if secaudit_rule_enabled 131; then
sec_audit_set_login_defs_kv PASS_WARN_AGE 7
sec_audit_remediate_done 131 "set PASS_WARN_AGE=7 in login.defs"
fi

# RULE132:
if secaudit_rule_enabled 132; then
sec_audit_set_login_defs_kv ENCRYPT_METHOD SHA512
sec_audit_remediate_done 132 "set ENCRYPT_METHOD=SHA512 in login.defs"
fi

# RULE133:
if secaudit_rule_enabled 133; then
sec_audit_harden_path /etc/shadow 000 root:root
sec_audit_remediate_done 133 "hardened identity file permissions"
fi

# RULE134:
if secaudit_rule_enabled 134; then
sec_audit_harden_path /etc/shadow 000 root:root
sec_audit_remediate_done 134 "hardened identity file permissions"
fi

# RULE135:
if secaudit_rule_enabled 135; then
sec_audit_harden_path /etc/shadow 000 root:root
sec_audit_remediate_done 135 "hardened identity file permissions"
fi

# RULE136:
if secaudit_rule_enabled 136; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_remediate_done 136 "hardened identity file permissions"
fi

# RULE137:
if secaudit_rule_enabled 137; then
sec_audit_set_login_defs_kv UMASK 027
sec_audit_remediate_done 137 "set UMASK=027 in login.defs"
fi

# RULE138:
sec_audit_remediate_skip 138 'default user shell timeout is configured'

# RULE139:
if secaudit_rule_enabled 139; then
sec_audit_disable_svc aidecheck.timer
sec_audit_remediate_done 139 "disabled units: aidecheck.timer aidecheck.timer aidecheck.timer aidecheck.timer"
fi

# RULE140:
if secaudit_rule_enabled 140; then
sec_audit_disable_svc aidecheck.timer
sec_audit_remediate_done 140 "disabled units: aidecheck.timer aidecheck.timer aidecheck.timer aidecheck.timer"
fi

# RULE141:
if secaudit_rule_enabled 141; then
sec_audit_disable_svc aidecheck.timer
sec_audit_remediate_done 141 "disabled units: aidecheck.timer aidecheck.timer aidecheck.timer aidecheck.timer"
fi

# RULE142:
if secaudit_rule_enabled 142; then
sec_audit_harden_path /etc/shadow 000 root:root
sec_audit_remediate_done 142 "hardened identity file permissions"
fi

# RULE143:
if secaudit_rule_enabled 143; then
sec_audit_harden_path /etc/shadow 000 root:root
sec_audit_remediate_done 143 "hardened identity file permissions"
fi

# RULE144:
if secaudit_rule_enabled 144; then
sec_audit_harden_path /etc/shadow 000 root:root
sec_audit_remediate_done 144 "hardened identity file permissions"
fi

}

sec_audit_remediate_identity_files() {
# RULE145-165
# RULE145:
if secaudit_rule_enabled 145; then
sec_audit_harden_path /etc/group 644 root:root
sec_audit_remediate_done 145 "hardened identity file permissions"
fi

# RULE146:
if secaudit_rule_enabled 146; then
sec_audit_harden_path /etc/group 644 root:root
sec_audit_remediate_done 146 "hardened identity file permissions"
fi

# RULE147:
if secaudit_rule_enabled 147; then
sec_audit_harden_path /etc/group 644 root:root
sec_audit_remediate_done 147 "hardened identity file permissions"
fi

# RULE148:
if secaudit_rule_enabled 148; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_harden_path /etc/passwd- 644 root:root
sec_audit_remediate_done 148 "hardened identity file permissions"
fi

# RULE149:
if secaudit_rule_enabled 149; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_harden_path /etc/passwd- 644 root:root
sec_audit_remediate_done 149 "hardened identity file permissions"
fi

# RULE150:
if secaudit_rule_enabled 150; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_harden_path /etc/passwd- 644 root:root
sec_audit_remediate_done 150 "hardened identity file permissions"
fi

# RULE151:
if secaudit_rule_enabled 151; then
sec_audit_harden_path /etc/shadow 000 root:root
sec_audit_harden_path /etc/shadow- 000 root:root
sec_audit_remediate_done 151 "hardened identity file permissions"
fi

# RULE152:
if secaudit_rule_enabled 152; then
sec_audit_harden_path /etc/shadow 000 root:root
sec_audit_harden_path /etc/shadow- 000 root:root
sec_audit_remediate_done 152 "hardened identity file permissions"
fi

# RULE153:
if secaudit_rule_enabled 153; then
sec_audit_harden_path /etc/shadow 000 root:root
sec_audit_harden_path /etc/shadow- 000 root:root
sec_audit_remediate_done 153 "hardened identity file permissions"
fi

# RULE154:
if secaudit_rule_enabled 154; then
sec_audit_harden_path /etc/group 644 root:root
sec_audit_harden_path /etc/group- 644 root:root
sec_audit_remediate_done 154 "hardened identity file permissions"
fi

# RULE155:
if secaudit_rule_enabled 155; then
sec_audit_harden_path /etc/group 644 root:root
sec_audit_harden_path /etc/group- 644 root:root
sec_audit_remediate_done 155 "hardened identity file permissions"
fi

# RULE156:
if secaudit_rule_enabled 156; then
sec_audit_harden_path /etc/group 644 root:root
sec_audit_harden_path /etc/group- 644 root:root
sec_audit_remediate_done 156 "hardened identity file permissions"
fi

# RULE157:
sec_audit_remediate_skip 157 'incomplete_scan: world-writable file search timed out under critical paths'

# RULE158:
sec_audit_remediate_skip 158 'no unowned files or directories exist'

# RULE159:
sec_audit_remediate_skip 159 'no ungrouped files or directories exist'

# RULE160:
sec_audit_remediate_skip 160 'SUID executables count = $SUID_COUNT (manual audit required)'

# RULE161:
sec_audit_remediate_skip 161 'SGID executables count = $SGID_COUNT (manual audit required)'

# RULE162:
if secaudit_rule_enabled 162; then
sec_audit_harden_path /etc/shadow 000 root:root
sec_audit_remediate_done 162 "hardened identity file permissions"
fi

# RULE163:
if secaudit_rule_enabled 163; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_remediate_done 163 "hardened identity file permissions"
fi

# RULE164:
sec_audit_remediate_skip 164 'root PATH integrity verified'

# RULE165:
if secaudit_rule_enabled 165; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_remediate_done 165 "hardened identity file permissions"
fi

}

sec_audit_remediate_sshd_4() {
# RULE166-166
# RULE166:
sec_audit_remediate_skip 166 '/dev/shm is configured as a separate mount'

}

sec_audit_remediate_accounts_2() {
# RULE167-169
# RULE167:
if secaudit_rule_enabled 167; then
sec_audit_pkg_install sudo
sec_audit_remediate_done 167 "ensured packages: sudo"
fi

# RULE168:
sec_audit_remediate_skip 168 'sudo commands use pty'

# RULE169:
sec_audit_remediate_skip 169 'sudo log file exists'

}

sec_audit_remediate_selinux_2() {
# RULE170-170
# RULE170:
if secaudit_rule_enabled 170; then
sec_audit_pkg_install apparmor-utils
sec_audit_pkg_install apparmor-parser
sec_audit_remediate_done 170 "ensured packages: apparmor-utils apparmor-parser"
fi

}

sec_audit_remediate_crypto_policy() {
# RULE171-171
# RULE171:
if secaudit_rule_enabled 171; then
sec_audit_pkg_remove gdm
sec_audit_remediate_done 171 "removed packages: gdm"
fi

}

sec_audit_remediate_unused_services_5() {
# RULE172-172
# RULE172:
if secaudit_rule_enabled 172; then
sec_audit_pkg_remove rsync
sec_audit_remediate_done 172 "removed packages: rsync"
fi

}

sec_audit_remediate_auditd_2() {
# RULE173-174
# RULE173:
if secaudit_rule_enabled 173; then
sec_audit_pkg_install audit
sec_audit_remediate_done 173 "ensured packages: audit"
fi

# RULE174:
sec_audit_remediate_skip 174 'auditing for processes that start prior to auditd is enabled'

}

sec_audit_remediate_bootloader_2() {
# RULE175-177
# RULE175:
sec_audit_remediate_skip 175 'audit_backlog_limit is sufficient'

# RULE176:
if secaudit_rule_enabled 176; then
sec_audit_disable_svc firewalld.service
sec_audit_remediate_done 176 "disabled units: firewalld.service firewalld.service firewalld.service firewalld.service"
fi

# RULE177:
if secaudit_rule_enabled 177; then
sec_audit_disable_svc firewalld
sec_audit_remediate_done 177 "disabled units: firewalld"
fi

}

sec_audit_remediate_auditd_3() {
# RULE178-183
# RULE178:
if secaudit_rule_enabled 178; then
sec_audit_disable_svc firewalld
sec_audit_remediate_done 178 "disabled units: firewalld"
fi

# RULE179:
sec_audit_remediate_skip 179 'session initiation information is collected'

# RULE180:
sec_audit_remediate_skip 180 'DAC permission modification events are collected'

# RULE181:
sec_audit_remediate_skip 181 'use of privileged commands is collected'

# RULE182:
sec_audit_remediate_skip 182 'file deletion events by users are collected'

# RULE183:
sec_audit_remediate_skip 183 'changes to system administration scope (sudoers) is collected'

}

sec_audit_remediate_sudo_su_2() {
# RULE184-184
# RULE184:
sec_audit_remediate_skip 184 'system administrator actions (sudolog) are collected'

}

sec_audit_remediate_logging_2() {
# RULE185-187
# RULE185:
if secaudit_rule_enabled 185; then
sec_audit_pkg_install rsyslog
sec_audit_remediate_done 185 "ensured packages: rsyslog"
fi

# RULE186:
sec_audit_remediate_skip 186 'permissions on all logfiles are configured'

# RULE187:
sec_audit_remediate_skip 187 "sshd setting requires host-specific review"

}

sec_audit_remediate_pam_auth() {
# RULE188-188
# RULE188:
sec_audit_remediate_skip 188 "sshd setting requires host-specific review"

}

sec_audit_remediate_sudo_su_3() {
# RULE189-189
# RULE189:
sec_audit_remediate_skip 189 'sudo commands use pty'

}

sec_audit_remediate_sshd_5() {
# RULE190-194
# RULE190:
sec_audit_remediate_skip 190 'sudo log file exists'

# RULE191:
sec_audit_remediate_skip 191 "sshd setting requires host-specific review"

# RULE192:
sec_audit_remediate_skip 192 "sshd setting requires host-specific review"

# RULE193:
sec_audit_remediate_skip 193 "sshd setting requires host-specific review"

# RULE194:
if secaudit_rule_enabled 194; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_remediate_done 194 "hardened identity file permissions"
fi

}

sec_audit_remediate_sudo_su_4() {
# RULE195-195
# RULE195:
sec_audit_remediate_skip 195 'access to the su command is restricted via pam_wheel'

}

sec_audit_remediate_identity_files_2() {
# RULE196-201
# RULE196:
if secaudit_rule_enabled 196; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_remediate_done 196 "hardened identity file permissions"
fi

# RULE197:
sec_audit_remediate_skip 197 'root PATH integrity verified'

# RULE198:
if secaudit_rule_enabled 198; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_remediate_done 198 "hardened identity file permissions"
fi

# RULE199:
if secaudit_rule_enabled 199; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_remediate_done 199 "hardened identity file permissions"
fi

# RULE200:
if secaudit_rule_enabled 200; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_remediate_done 200 "hardened identity file permissions"
fi

# RULE201:
if secaudit_rule_enabled 201; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_harden_path /etc/group 644 root:root
sec_audit_remediate_done 201 "hardened identity file permissions"
fi

}

sec_audit_remediate_filesystem_integrity_2() {
# RULE202-206
# RULE202:
if secaudit_rule_enabled 202; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_remediate_done 202 "hardened identity file permissions"
fi

# RULE203:
if secaudit_rule_enabled 203; then
sec_audit_harden_path /etc/group 644 root:root
sec_audit_remediate_done 203 "hardened identity file permissions"
fi

# RULE204:
if secaudit_rule_enabled 204; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_remediate_done 204 "hardened identity file permissions"
fi

# RULE205:
if secaudit_rule_enabled 205; then
sec_audit_harden_path /etc/group 644 root:root
sec_audit_remediate_done 205 "hardened identity file permissions"
fi

# RULE206:
if secaudit_rule_enabled 206; then
sec_audit_harden_path /etc/group 644 root:root
sec_audit_remediate_done 206 "hardened identity file permissions"
fi

}

sec_audit_remediate_kernel_modules_4() {
# RULE207-213
# RULE207:
if secaudit_rule_enabled 207; then
sec_audit_disable_kmod cramfs
sec_audit_remediate_done 207 "blacklisted kernel module cramfs"
fi

# RULE208:
if secaudit_rule_enabled 208; then
sec_audit_disable_kmod freevxfs
sec_audit_remediate_done 208 "blacklisted kernel module(s): freevxfs"
fi

# RULE209:
if secaudit_rule_enabled 209; then
sec_audit_disable_kmod hfs
sec_audit_remediate_done 209 "blacklisted kernel module(s): hfs"
fi

# RULE210:
if secaudit_rule_enabled 210; then
sec_audit_disable_kmod hfsplus
sec_audit_remediate_done 210 "blacklisted kernel module hfsplus"
fi

# RULE211:
if secaudit_rule_enabled 211; then
sec_audit_disable_kmod jffs2
sec_audit_remediate_done 211 "blacklisted kernel module jffs2"
fi

# RULE212:
if secaudit_rule_enabled 212; then
sec_audit_disable_kmod overlay
sec_audit_remediate_done 212 "blacklisted kernel module overlay"
fi

# RULE213:
if secaudit_rule_enabled 213; then
sec_audit_disable_kmod firewire-core
sec_audit_disable_kmod firewire_core
sec_audit_remediate_done 213 "blacklisted kernel module(s): firewire-core firewire_core"
fi

}

sec_audit_remediate_filesystem_partitions_2() {
# RULE214-223
# RULE214:
if secaudit_rule_enabled 214; then
sec_audit_ensure_mount_option /home nosuid
sec_audit_remediate_done 214 "set nosuid on /home"
fi

# RULE215:
if secaudit_rule_enabled 215; then
sec_audit_ensure_mount_option /var nodev
sec_audit_remediate_done 215 "set nodev on /var"
fi

# RULE216:
if secaudit_rule_enabled 216; then
sec_audit_ensure_mount_option /var nosuid
sec_audit_remediate_done 216 "set nosuid on /var"
fi

# RULE217:
if secaudit_rule_enabled 217; then
sec_audit_ensure_mount_option /var/log nodev
sec_audit_remediate_done 217 "set nodev on /var/log"
fi

# RULE218:
if secaudit_rule_enabled 218; then
sec_audit_ensure_mount_option /var/log nosuid
sec_audit_remediate_done 218 "set nosuid on /var/log"
fi

# RULE219:
if secaudit_rule_enabled 219; then
sec_audit_ensure_mount_option /var/log noexec
sec_audit_remediate_done 219 "set noexec on /var/log"
fi

# RULE220:
if secaudit_rule_enabled 220; then
sec_audit_ensure_mount_option /var/log/audit nodev
sec_audit_remediate_done 220 "set nodev on /var/log/audit"
fi

# RULE221:
if secaudit_rule_enabled 221; then
sec_audit_ensure_mount_option /var/log/audit nosuid
sec_audit_remediate_done 221 "set nosuid on /var/log/audit"
fi

# RULE222:
if secaudit_rule_enabled 222; then
sec_audit_ensure_mount_option /var/log/audit noexec
sec_audit_remediate_done 222 "set noexec on /var/log/audit"
fi

# RULE223:
sec_audit_remediate_skip 223 'merged [main] repo_gpgcheck is disabled (effective value: ${_rule39_main})'

}

sec_audit_remediate_apparmor() {
# RULE224-224
# RULE224:
sec_audit_remediate_skip 224 'SELinux policy is configured'

}

sec_audit_remediate_bootloader_3() {
# RULE225-225
# RULE225:
sec_audit_remediate_skip 225 'access to bootloader config is configured'

}

sec_audit_remediate_banners_5() {
# RULE226-231
# RULE226:
sec_audit_remediate_skip 226 'System-wide crypto policy is LEGACY in /etc/crypto-policies/config'

# RULE227:
sec_audit_remediate_skip 227 'System-wide crypto policy state is LEGACY in CURRENT.pol'

# RULE228:
sec_audit_remediate_skip 228 'Weak MAC algorithms still present in /etc/crypto-policies/state/CURRENT.pol'

# RULE229:
sec_audit_remediate_skip 229 'system wide crypto policy disables cbc for ssh'

# RULE230:
sec_audit_remediate_skip 230 'weak MAC algorithms still present in /etc/crypto-policies/state/CURRENT.pol'

# RULE231:
sec_audit_remediate_skip 231 'system wide crypto policy disables cbc for ssh'

}

sec_audit_remediate_crypto_policy_2() {
# RULE232-232
# RULE232:
sec_audit_remediate_skip 232 'chacha20-poly1305 is still listed for SSH in active crypto policy (CURRENT.pol)'

}

sec_audit_remediate_gdm() {
# RULE233-240
# RULE233:
sec_audit_remediate_skip 233 'GDM screen lock is configured'

# RULE234:
sec_audit_remediate_skip 234 'GDM automount is configured'

# RULE235:
sec_audit_remediate_skip 235 'GDM autorun-never is configured'

# RULE236:
sec_audit_remediate_skip 236 'Xwayland is configured'

# RULE237:
sec_audit_remediate_skip 237 'GDM is not installed (not applicable)'

# RULE238:
sec_audit_remediate_skip 238 'GDM is not installed (not applicable)'

# RULE239:
sec_audit_remediate_skip 239 'GDM is not installed (not applicable)'

# RULE240:
sec_audit_remediate_skip 240 'GDM is not installed (not applicable)'

}

sec_audit_remediate_unused_services_6() {
# RULE241-245
# RULE241:
if secaudit_rule_enabled 241; then
sec_audit_disable_svc named.service
sec_audit_remediate_done 241 "disabled units: named.service"
fi

# RULE242:
if secaudit_rule_enabled 242; then
sec_audit_disable_svc nfs-server.service
sec_audit_remediate_done 242 "disabled units: nfs-server.service"
fi

# RULE243:
if secaudit_rule_enabled 243; then
sec_audit_disable_svc squid.service
sec_audit_remediate_done 243 "disabled units: squid.service"
fi

# RULE244:
sec_audit_remediate_skip 244 'X window server services (xorg-x11) are installed'

# RULE245:
if secaudit_rule_enabled 245; then
sec_audit_pkg_remove tftp
sec_audit_remediate_done 245 "removed packages: tftp"
fi

}

sec_audit_remediate_chrony_3() {
# RULE246-247
# RULE246:
if secaudit_rule_enabled 246; then
sec_audit_disable_svc chronyd.service
sec_audit_disable_svc systemd-timesyncd.service
sec_audit_disable_svc ntpd.service
sec_audit_remediate_done 246 "disabled units: chronyd.service systemd-timesyncd.service ntpd.service"
fi

# RULE247:
if secaudit_rule_enabled 247; then
sec_audit_disable_svc systemd-timesyncd.service
sec_audit_remediate_done 247 "disabled units: systemd-timesyncd.service"
fi

}

sec_audit_remediate_cron_at() {
# RULE248-249
# RULE248:
sec_audit_remediate_skip 248 'access to /etc/cron.d is configured'

# RULE249:
sec_audit_remediate_skip 249 'access to at is configured'

}

sec_audit_remediate_unused_services_7() {
# RULE250-250
# RULE250:
if secaudit_rule_enabled 250; then
sec_audit_disable_svc bluetooth.service
sec_audit_remediate_done 250 "disabled units: bluetooth.service"
fi

}

sec_audit_remediate_network_stack_2() {
# RULE251-255
# RULE251:
if secaudit_rule_enabled 251; then
sec_audit_disable_kmod can
sec_audit_remediate_done 251 "blacklisted kernel module(s): can"
fi

# RULE252:
if secaudit_rule_enabled 252; then
sec_audit_disable_kmod dccp
sec_audit_remediate_done 252 "blacklisted kernel module dccp"
fi

# RULE253:
if secaudit_rule_enabled 253; then
sec_audit_set_sysctl net.ipv4.icmp_ignore_bogus_error_responses 1
sec_audit_remediate_done 253 "set net.ipv4.icmp_ignore_bogus_error_responses=1"
fi

# RULE254:
if secaudit_rule_enabled 254; then
sec_audit_set_sysctl net.ipv4.icmp_echo_ignore_broadcasts 1
sec_audit_remediate_done 254 "set net.ipv4.icmp_echo_ignore_broadcasts=1"
fi

# RULE255:
if secaudit_rule_enabled 255; then
sec_audit_set_sysctl net.ipv4.tcp_syncookies 1
sec_audit_remediate_done 255 "set net.ipv4.tcp_syncookies=1"
fi

}

sec_audit_remediate_unused_services_8() {
# RULE256-256
# RULE256:
if secaudit_rule_enabled 256; then
sec_audit_pkg_install firewalld
sec_audit_remediate_done 256 "ensured packages: firewalld"
fi

}

sec_audit_remediate_logging_3() {
# RULE257-257
# RULE257:
sec_audit_remediate_skip 257 'firewalld services and ports require manual review per site policy'

}

sec_audit_remediate_sshd_6() {
# RULE258-267
# RULE258:
sec_audit_remediate_skip 258 "sshd setting requires host-specific review"

# RULE259:
if secaudit_rule_enabled 259; then
sec_audit_set_sshd_kv Banner /etc/issue.net
sec_audit_remediate_done 259 "sshd_config hardened keys"
fi

# RULE260:
sec_audit_remediate_skip 260 "sshd setting requires host-specific review"

# RULE261:
if secaudit_rule_enabled 261; then
sec_audit_set_sshd_kv HostbasedAuthentication no
sec_audit_remediate_done 261 "sshd_config hardened keys"
fi

# RULE262:
if secaudit_rule_enabled 262; then
sec_audit_set_sshd_kv IgnoreRhosts yes
sec_audit_remediate_done 262 "sshd_config hardened keys"
fi

# RULE263:
sec_audit_remediate_skip 263 'NOPASSWD or password-less sudo rules violate escalation policy'

# RULE264:
sec_audit_remediate_skip 264 'sudo !authenticate (re-authentication bypass) is configured globally'

# RULE265:
sec_audit_remediate_skip 265 'sudo timestamp_timeout is configured'

# RULE266:
sec_audit_remediate_skip 266 'active authselect profile does not include required pam modules'

# RULE267:
sec_audit_remediate_skip 267 'password unlock time is configured'

}

sec_audit_remediate_accounts_3() {
# RULE268-269
# RULE268:
sec_audit_remediate_skip 268 'password failed attempts lockout includes root account'

# RULE269:
sec_audit_remediate_skip 269 'password dictionary check is enabled'

}

sec_audit_remediate_pam_auth_2() {
# RULE270-281
# RULE270:
sec_audit_remediate_skip 270 'password length is configured'

# RULE271:
sec_audit_remediate_skip 271 'password complexity is configured'

# RULE272:
sec_audit_remediate_skip 272 'password same consecutive characters is configured'

# RULE273:
sec_audit_remediate_skip 273 'password dictionary check is enabled'

# RULE274:
sec_audit_remediate_skip 274 'password quality is enforced for the root user'

# RULE275:
sec_audit_remediate_skip 275 'password history remember is configured'

# RULE276:
sec_audit_remediate_skip 276 'password history is enforced for the root user'

# RULE277:
sec_audit_remediate_skip 277 'pam_pwhistory includes use_authtok'

# RULE278:
sec_audit_remediate_skip 278 'pam_unix does not include nullok'

# RULE279:
sec_audit_remediate_skip 279 'pam_unix does not include remember'

# RULE280:
sec_audit_remediate_skip 280 'pam_unix includes a strong password hashing algorithm'

# RULE281:
sec_audit_remediate_skip 281 'pam_unix includes use_authtok'

}

sec_audit_remediate_accounts_4() {
# RULE282-288
# RULE282:
if secaudit_rule_enabled 282; then
sec_audit_set_login_defs_kv PASS_MIN_DAYS 1
sec_audit_remediate_done 282 "set PASS_MIN_DAYS=1 in login.defs"
fi

# RULE283:
if secaudit_rule_enabled 283; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_remediate_done 283 "hardened identity file permissions"
fi

# RULE284:
if secaudit_rule_enabled 284; then
sec_audit_harden_path /etc/group 644 root:root
sec_audit_remediate_done 284 "hardened identity file permissions"
fi

# RULE285:
sec_audit_remediate_skip 285 'root account access is controlled'

# RULE286:
sec_audit_remediate_skip 286 'root user umask is configured'

# RULE287:
if secaudit_rule_enabled 287; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_remediate_done 287 "hardened identity file permissions"
fi

# RULE288:
if secaudit_rule_enabled 288; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_harden_path /etc/shadow 000 root:root
sec_audit_remediate_done 288 "hardened identity file permissions"
fi

}

sec_audit_remediate_identity_files_3() {
# RULE289-290
# RULE289:
sec_audit_remediate_skip 289 'nologin appears in /etc/shells'

# RULE290:
sec_audit_remediate_skip 290 'cryptographic mechanisms are used to protect the integrity of audit tools (AIDE)'

}

sec_audit_remediate_unused_services_9() {
# RULE291-291
# RULE291:
sec_audit_remediate_skip 291 'journald log file access is configured (directory mode: $DIR_PERM)'

}

sec_audit_remediate_auditd_4() {
# RULE292-293
# RULE292:
sec_audit_remediate_skip 292 'journald log file rotation is configured'

# RULE293:
if secaudit_rule_enabled 293; then
sec_audit_disable_svc --quiet
sec_audit_remediate_done 293 "disabled units: --quiet"
fi

}

sec_audit_remediate_logging_4() {
# RULE294-296
# RULE294:
if secaudit_rule_enabled 294; then
sec_audit_pkg_install systemd-journal-remote
sec_audit_remediate_done 294 "ensured packages: systemd-journal-remote"
fi

# RULE295:
sec_audit_remediate_skip 295 'host-specific remediation for RULE295'

# RULE296:
if secaudit_rule_enabled 296; then
sec_audit_disable_svc systemd-journal-upload.service
sec_audit_remediate_done 296 "disabled units: systemd-journal-upload.service systemd-journal-upload.service"
fi

}

sec_audit_remediate_unused_services_10() {
# RULE297-297
# RULE297:
if secaudit_rule_enabled 297; then
sec_audit_disable_svc systemd-journal-remote.socket
sec_audit_disable_svc systemd-journal-remote.service
sec_audit_remediate_done 297 "disabled units: systemd-journal-remote.socket systemd-journal-remote.service systemd-journal-remote.socket systemd-journal-remote.service"
fi

}

sec_audit_remediate_auditd_5() {
# RULE298-298
# RULE298:
sec_audit_remediate_skip 298 'journald ForwardToSyslog is disabled'

}

sec_audit_remediate_logging_5() {
# RULE299-301
# RULE299:
sec_audit_remediate_skip 299 'rsyslog is configured to receive remote logs (imtcp module loaded)'

# RULE300:
sec_audit_remediate_skip 300 'rsyslog logrotate is configured'

# RULE301:
sec_audit_remediate_skip 301 '$logfile has insecure permissions ($PERM) or owner ($OWNER)'

}

sec_audit_remediate_auditd_6() {
# RULE302-307
# RULE302:
sec_audit_remediate_skip 302 'system warns when audit logs are low on space'

# RULE303:
sec_audit_remediate_skip 303 'chcon command auditing is configured'

# RULE304:
sec_audit_remediate_skip 304 'setfacl command auditing is configured'

# RULE305:
sec_audit_remediate_skip 305 'chacl command auditing is configured'

# RULE306:
sec_audit_remediate_skip 306 'usermod command auditing is configured'

# RULE307:
sec_audit_remediate_skip 307 'mount syscall auditing on disk and loaded'

}

sec_audit_remediate_logging_6() {
# RULE308-311
# RULE308:
sec_audit_remediate_skip 308 'the audit log file directory mode is configured'

# RULE309:
sec_audit_remediate_skip 309 'One or more audit log files have overly permissive modes'

# RULE310:
sec_audit_remediate_skip 310 'One or more audit log files are not owned by root'

# RULE311:
sec_audit_remediate_skip 311 'Audit log files group ownership does not match log_group policy'

}

sec_audit_remediate_auditd_7() {
# RULE312-317
# RULE312:
sec_audit_remediate_skip 312 'Audit .conf/.rules files have insecure permissions'

# RULE313:
sec_audit_remediate_skip 313 'Audit configuration files are not owned as required'

# RULE314:
sec_audit_remediate_skip 314 'Audit configuration files group ownership does not meet policy'

# RULE315:
sec_audit_remediate_skip 315 'audit tools mode is configured'

# RULE316:
sec_audit_remediate_skip 316 'audit tools owner is configured'

# RULE317:
sec_audit_remediate_skip 317 'audit tools group owner is configured'

}

sec_audit_remediate_identity_files_4() {
# RULE318-321
# RULE318:
if secaudit_rule_enabled 318; then
sec_audit_harden_path /etc/gshadow 000 root:root
sec_audit_remediate_done 318 "hardened identity file permissions"
fi

# RULE319:
if secaudit_rule_enabled 319; then
sec_audit_harden_path /etc/gshadow 000 root:root
sec_audit_harden_path /etc/gshadow- 000 root:root
sec_audit_remediate_done 319 "hardened identity file permissions"
fi

# RULE320:
sec_audit_remediate_skip 320 'access to /etc/shells is configured'

# RULE321:
sec_audit_remediate_skip 321 'access to /etc/security/opasswd is configured'

}

sec_audit_remediate_filesystem_integrity_3() {
# RULE322-322
# RULE322:
if secaudit_rule_enabled 322; then
sec_audit_harden_path /etc/passwd 644 root:root
sec_audit_remediate_done 322 "hardened identity file permissions"
fi


	if [ "${OS15_REMEDIATE_SECURITY_UPGRADE}" = "1" ]; then
		if sec_audit_have_bin zypper; then
			timeout 300 zypper --non-interactive patch --with-optional >/dev/null 2>&1 || true
		fi
	else
		sec_audit_log "skipping security upgrade (set OS15_REMEDIATE_SECURITY_UPGRADE=1 to enable)"
	fi
	sec_audit_log "remediation complete (OpenSUSE15_remediation.sh)"
}

sec_audit_main() {
    sec_audit_log "starting remediation (OpenSUSE15)"
    sec_audit_remediate_kernel_modules
    sec_audit_remediate_sshd
    sec_audit_remediate_kernel_modules_2
    sec_audit_remediate_filesystem_partitions
    sec_audit_remediate_sshd_2
    sec_audit_remediate_filesystem_integrity
    sec_audit_remediate_kernel_modules_3
    sec_audit_remediate_banners
    sec_audit_remediate_bootloader
    sec_audit_remediate_process_hardening
    sec_audit_remediate_banners_2
    sec_audit_remediate_selinux
    sec_audit_remediate_banners_3
    sec_audit_remediate_unused_services
    sec_audit_remediate_chrony
    sec_audit_remediate_unused_services_2
    sec_audit_remediate_client_tools
    sec_audit_remediate_chrony_2
    sec_audit_remediate_client_tools_2
    sec_audit_remediate_network_stack
    sec_audit_remediate_auditd
    sec_audit_remediate_unused_services_3
    sec_audit_remediate_logging
    sec_audit_remediate_unused_services_4
    sec_audit_remediate_sshd_3
    sec_audit_remediate_banners_4
    sec_audit_remediate_sudo_su
    sec_audit_remediate_accounts
    sec_audit_remediate_identity_files
    sec_audit_remediate_sshd_4
    sec_audit_remediate_accounts_2
    sec_audit_remediate_selinux_2
    sec_audit_remediate_crypto_policy
    sec_audit_remediate_unused_services_5
    sec_audit_remediate_auditd_2
    sec_audit_remediate_bootloader_2
    sec_audit_remediate_auditd_3
    sec_audit_remediate_sudo_su_2
    sec_audit_remediate_logging_2
    sec_audit_remediate_pam_auth
    sec_audit_remediate_sudo_su_3
    sec_audit_remediate_sshd_5
    sec_audit_remediate_sudo_su_4
    sec_audit_remediate_identity_files_2
    sec_audit_remediate_filesystem_integrity_2
    sec_audit_remediate_kernel_modules_4
    sec_audit_remediate_filesystem_partitions_2
    sec_audit_remediate_apparmor
    sec_audit_remediate_bootloader_3
    sec_audit_remediate_banners_5
    sec_audit_remediate_crypto_policy_2
    sec_audit_remediate_gdm
    sec_audit_remediate_unused_services_6
    sec_audit_remediate_chrony_3
    sec_audit_remediate_cron_at
    sec_audit_remediate_unused_services_7
    sec_audit_remediate_network_stack_2
    sec_audit_remediate_unused_services_8
    sec_audit_remediate_logging_3
    sec_audit_remediate_sshd_6
    sec_audit_remediate_accounts_3
    sec_audit_remediate_pam_auth_2
    sec_audit_remediate_accounts_4
    sec_audit_remediate_identity_files_3
    sec_audit_remediate_unused_services_9
    sec_audit_remediate_auditd_4
    sec_audit_remediate_logging_4
    sec_audit_remediate_unused_services_10
    sec_audit_remediate_auditd_5
    sec_audit_remediate_logging_5
    sec_audit_remediate_auditd_6
    sec_audit_remediate_logging_6
    sec_audit_remediate_auditd_7
    sec_audit_remediate_identity_files_4
    sec_audit_remediate_filesystem_integrity_3
}

# secaudit-restore-journal: paired with OpenSUSE15_remediation.sh
SECAUDIT_JOURNAL="${SECAUDIT_JOURNAL:-/var/backups/secaudit-opensuse15.journal}"
SECAUDIT_PKG="${SECAUDIT_PKG:-zypper}"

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

sec_audit_main "$@"

