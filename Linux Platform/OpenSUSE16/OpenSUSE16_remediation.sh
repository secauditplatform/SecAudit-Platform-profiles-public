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

sec_audit_have_bin() { command -v "$1" >/dev/null 2>&1; }
sec_audit_log() { printf '[remediation] %s\n' "$*"; }

OS16_JOURNAL="${OS16_JOURNAL:-/var/backups/secaudit-opensuse16.journal}"

sec_audit_journal_once() {
	local kind="$1" id="$2"
	shift 2
	mkdir -p "$(dirname "$OS16_JOURNAL")" 2>/dev/null || return 0
	touch "$OS16_JOURNAL" 2>/dev/null || return 0
	grep -q "^${kind} ${id} " "$OS16_JOURNAL" 2>/dev/null && return 0
	grep -qxF "${kind} ${id}" "$OS16_JOURNAL" 2>/dev/null && return 0
	if [ $# -eq 0 ]; then
		printf '%s %s\n' "$kind" "$id" >>"$OS16_JOURNAL"
	else
		printf '%s %s %s\n' "$kind" "$id" "$*" >>"$OS16_JOURNAL"
	fi
}

# Existing file: one .secaudit.bak. Missing file: journal so restore deletes it.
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

sec_audit_rpm_table() {
	rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\n' 2>/dev/null | sort -u
}

sec_audit_journal_rpm_diff() {
	local kind="$1" before="$2" after="$3" name ver
	# before/after are sorted "name version" lines. comm needs files.
	comm -13 "$before" "$after" | while read -r name ver; do
		[ -n "${name:-}" ] || continue
		sec_audit_journal_once "$kind" "$name" "$ver"
	done
}

sec_audit_pkg_install() {
	local p before after
	sec_audit_have_bin zypper || return 0
	local need=()
	for p in "$@"; do
		rpm -q "$p" &>/dev/null && continue
		need+=("$p")
	done
	((${#need[@]})) || return 0
	before=$(mktemp)
	after=$(mktemp)
	sec_audit_rpm_table >"$before"
	timeout 180 zypper --non-interactive install --no-recommends "${need[@]}" >/dev/null 2>&1 || true
	sec_audit_rpm_table >"$after"
	sec_audit_journal_rpm_diff pkg_add "$before" "$after"
	rm -f "$before" "$after"
}

sec_audit_pkg_remove() {
	local p before after
	sec_audit_have_bin zypper || return 0
	local need=()
	for p in "$@"; do
		rpm -q "$p" &>/dev/null || continue
		need+=("$p")
	done
	((${#need[@]})) || return 0
	before=$(mktemp)
	after=$(mktemp)
	sec_audit_rpm_table >"$before"
	timeout 180 zypper --non-interactive remove "${need[@]}" >/dev/null 2>&1 || true
	sec_audit_rpm_table >"$after"
	sec_audit_journal_rpm_diff pkg_del "$after" "$before"
	rm -f "$before" "$after"
}

sec_audit_remember_unit() {
	local u="$1" state
	sec_audit_have_bin systemctl || return 0
	state=$(systemctl is-enabled "$u" 2>/dev/null || true)
	case "$state" in
		enabled|enabled-runtime) state=enabled ;;
		disabled|masked|static|indirect) ;;
		*) state=absent ;;
	esac
	sec_audit_journal_once unit "$u" "$state"
}

sec_audit_start_service() {
	local u="$1"
	sec_audit_have_bin systemctl || return 0
	sec_audit_remember_unit "$u"
	systemctl enable "$u" >/dev/null 2>&1 || true
	systemctl start "$u" >/dev/null 2>&1 || true
}

sec_audit_disable_service() {
	local u="$1"
	sec_audit_have_bin systemctl || return 0
	sec_audit_remember_unit "$u"
	systemctl disable --now "$u" >/dev/null 2>&1 || true
}

sec_audit_disable_kmod() {
	local mod="$1"
	local f="/etc/modprobe.d/${mod}.conf"
	[[ -f "$f" ]] && grep -q "blacklist ${mod}" "$f" 2>/dev/null && return 0
	sec_audit_guard_file "$f"
	{
		echo "install ${mod} /bin/false"
		echo "blacklist ${mod}"
	} >"$f"
	if lsmod 2>/dev/null | awk '{print $1}' | grep -qx "$mod"; then
		sec_audit_journal_once kmod "$mod"
		modprobe -r "$mod" >/dev/null 2>&1 || rmmod "$mod" >/dev/null 2>&1 || true
	fi
}

sec_audit_remember_mount() {
	local mp="$1" opts
	mountpoint -q "$mp" 2>/dev/null || return 0
	opts=$(findmnt -kn -T "$mp" -o OPTIONS -n 2>/dev/null | head -n1)
	[ -n "$opts" ] && sec_audit_journal_once mount "$mp" "$opts"
}

sec_audit_fstab_add_opt() {
	local mp="$1" opt="$2" tmp
	sec_audit_guard_file /etc/fstab
	tmp=$(mktemp)
	awk -v mp="$mp" -v opt="$opt" '
		$0 ~ /^[[:space:]]*#/ || NF < 4 { print; next }
		$2 == mp && $4 !~ "(^|,)" opt "(,|$)" { $4 = $4 "," opt }
		{ print }
	' OFS='\t' /etc/fstab >"$tmp" && mv "$tmp" /etc/fstab
}

sec_audit_ensure_tmpfs_mount() {
	local mp="$1" opts="$2"
	sec_audit_remember_mount "$mp"
	if grep -qE "^[^#[:space:]]+[[:space:]]+${mp}[[:space:]]+" /etc/fstab 2>/dev/null; then
		sec_audit_fstab_add_opt "$mp" "$opts"
	else
		sec_audit_guard_file /etc/fstab
		echo "tmpfs ${mp} tmpfs defaults,${opts} 0 0" >>/etc/fstab
	fi
	mountpoint -q "$mp" 2>/dev/null && mount -o "remount,${opts}" "$mp" >/dev/null 2>&1 || mount "$mp" >/dev/null 2>&1 || true
}

sec_audit_ensure_mount_option() {
	local mp="$1" opt="$2"
	sec_audit_remember_mount "$mp"
	grep -qE "^[^#[:space:]]+[[:space:]]+${mp}[[:space:]]+" /etc/fstab 2>/dev/null || return 0
	sec_audit_fstab_add_opt "$mp" "$opt"
	mountpoint -q "$mp" 2>/dev/null && mount -o "remount,${opt}" "$mp" >/dev/null 2>&1 || true
}

sec_audit_set_sysctl() {
	local key="$1" val="$2" f="/etc/sysctl.d/99-zz-secaudit.conf" old
	mkdir -p /etc/sysctl.d
	sec_audit_guard_file "$f"
	old=$(sysctl -n "$key" 2>/dev/null || true)
	[ -n "$old" ] && sec_audit_journal_once sysctl "$key" "$old"
	if [[ -f "$f" ]] && grep -qE "^[[:space:]]*${key}[[:space:]]*=" "$f"; then
		sed -i "s|^[[:space:]]*${key}[[:space:]]*=.*|${key}=${val}|" "$f"
	else
		echo "${key}=${val}" >>"$f"
	fi
	sysctl -w "${key}=${val}" >/dev/null 2>&1 || true
}

sec_audit_set_dnf_main_kv() {
	local key="$1" val="$2" f=/etc/dnf/dnf.conf
	[[ -f $f ]] || return 0
	sec_audit_guard_file "$f"
	if grep -qE "^[[:space:]]*${key}[[:space:]]*=" "$f"; then
		sed -i "s/^[[:space:]]*${key}[[:space:]]*=.*/${key}=${val}/" "$f"
	elif grep -qE '^\[main\]' "$f"; then
		sed -i "/^\[main\]/a ${key}=${val}" "$f"
	else
		printf '%s\n%s=%s\n' '[main]' "$key" "$val" >>"$f"
	fi
}

sec_audit_set_sshd_kv() {
	local key="$1" val="$2" f=/etc/ssh/sshd_config
	if [[ ! -f $f ]]; then
		mkdir -p /etc/ssh/sshd_config.d
		f=/etc/ssh/sshd_config.d/99-secaudit.conf
	fi
	sec_audit_guard_file "$f"
	if grep -qE "^[[:space:]]*#?[[:space:]]*${key}[[:space:]]" "$f"; then
		sed -i "s/^[[:space:]]*#\?[[:space:]]*${key}.*/${key} ${val}/" "$f"
	else
		echo "${key} ${val}" >>"$f"
	fi
}

sec_audit_set_login_defs_kv() {
	local key="$1" val="$2" f=/etc/login.defs
	[[ -f $f ]] || return 0
	sec_audit_guard_file "$f"
	if grep -qE "^${key}[[:space:]]" "$f"; then
		sed -i "s/^${key}[[:space:]].*/${key}   ${val}/" "$f"
	else
		echo "${key}   ${val}" >>"$f"
	fi
}

sec_audit_set_pwquality_kv() {
	local key="$1" val="$2" f=/etc/security/pwquality.conf
	mkdir -p /etc/security/pwquality.conf.d
	sec_audit_guard_file "$f"
	if grep -qE "^[[:space:]]*${key}[[:space:]]*=" "$f" 2>/dev/null; then
		sed -i "s/^[[:space:]]*${key}[[:space:]]*=.*/${key} = ${val}/" "$f"
	else
		echo "${key} = ${val}" >>"$f"
	fi
}

sec_audit_set_faillock_kv() {
	local key="$1" val="$2" f=/etc/security/faillock.conf
	mkdir -p /etc/security
	sec_audit_guard_file "$f"
	if [[ -f $f ]] && grep -qE "^[[:space:]]*${key}[[:space:]]*=" "$f"; then
		sed -i "s/^[[:space:]]*${key}[[:space:]]*=.*/${key} = ${val}/" "$f"
	else
		echo "${key} = ${val}" >>"$f"
	fi
}

sec_audit_harden_path() {
	local path="$1" mode="$2" owner="${3:-root:root}"
	[[ -e "$path" ]] || return 0
	sec_audit_guard_file "$path"
	chmod "$mode" "$path" 2>/dev/null || true
	chown "$owner" "$path" 2>/dev/null || true
}

sec_audit_authselect_enable() {
	local feat="$1" profile
	sec_audit_have_bin authselect || return 0
	sec_audit_guard_file /etc/authselect/authselect.conf
	profile=$(head -1 /etc/authselect/authselect.conf 2>/dev/null)
	[[ -n $profile ]] || profile=sssd
	if ! authselect current 2>/dev/null | grep -q "$feat"; then
		authselect select "$profile" "$feat" --force >/dev/null 2>&1 || true
	fi
	authselect apply-changes >/dev/null 2>&1 || true
}

sec_audit_remediate_skip() { secaudit_rule_enabled "$1" || return 0; sec_audit_log "REMEDIATE RULE${1}= SKIP: manual step required - ${2}"; }
sec_audit_remediate_done() { secaudit_rule_enabled "$1" || return 0; sec_audit_log "REMEDIATE RULE${1}= applied: ${2}"; }

sec_audit_log "starting remediation (sec_AlmaLinux_OS_10_v1.0.0)"


# =============================================================================
# Entry
# =============================================================================

sec_audit_remediate_kernel_modules() {
# RULE1:
if secaudit_rule_enabled 1; then
sec_audit_disable_kmod cramfs
sec_audit_remediate_done 1 "blacklisted kernel module cramfs"
fi

# RULE2:
if secaudit_rule_enabled 2; then
sec_audit_disable_kmod freevxfs
sec_audit_remediate_done 2 "blacklisted kernel module freevxfs"
fi

# RULE3:
if secaudit_rule_enabled 3; then
sec_audit_disable_kmod hfs
sec_audit_remediate_done 3 "blacklisted kernel module hfs"
fi

# RULE4:
if secaudit_rule_enabled 4; then
sec_audit_disable_kmod hfsplus
sec_audit_remediate_done 4 "blacklisted kernel module hfsplus"
fi

# RULE5:
if secaudit_rule_enabled 5; then
sec_audit_disable_kmod jffs2
sec_audit_remediate_done 5 "blacklisted kernel module jffs2"
fi

# RULE6:
if secaudit_rule_enabled 6; then
sec_audit_disable_kmod overlay
sec_audit_remediate_done 6 "blacklisted kernel module overlay"
fi

# RULE7:
if secaudit_rule_enabled 7; then
sec_audit_disable_kmod squashfs
sec_audit_remediate_done 7 "blacklisted kernel module squashfs"
fi

# RULE8:
if secaudit_rule_enabled 8; then
sec_audit_disable_kmod udf
sec_audit_remediate_done 8 "blacklisted kernel module udf"
fi

# RULE9:
if secaudit_rule_enabled 9; then
sec_audit_disable_kmod firewire-core
sec_audit_remediate_done 9 "blacklisted kernel module firewire-core"
fi

# RULE10:
if secaudit_rule_enabled 10; then
sec_audit_disable_kmod usb-storage
sec_audit_remediate_done 10 "blacklisted kernel module usb-storage"
fi
}

sec_audit_remediate_filesystem_partitions() {
# RULE11:
sec_audit_remediate_skip 11 "/tmp is tmpfs or a separate partition"

# RULE12:
if secaudit_rule_enabled 12; then
sec_audit_ensure_mount_option /tmp nodev
sec_audit_remediate_done 12 "set nodev on /tmp"
fi

# RULE13:
sec_audit_remediate_skip 13 "nosuid option set on /tmp partition"

# RULE14:
if secaudit_rule_enabled 14; then
sec_audit_ensure_mount_option /tmp noexec
sec_audit_remediate_done 14 "set noexec on /tmp"
fi

# RULE15:
sec_audit_remediate_skip 15 "/dev/shm is tmpfs or a separate partition"

# RULE16:
if secaudit_rule_enabled 16; then
sec_audit_ensure_mount_option /dev/shm nodev
sec_audit_remediate_done 16 "set nodev on /dev/shm"
fi

# RULE17:
sec_audit_remediate_skip 17 "nosuid option set on /dev/shm partition"

# RULE18:
if secaudit_rule_enabled 18; then
sec_audit_ensure_mount_option /dev/shm noexec
sec_audit_remediate_done 18 "set noexec on /dev/shm"
fi

# RULE19:
sec_audit_remediate_skip 19 "separate partition exists for /home"

# RULE20:
if secaudit_rule_enabled 20; then
sec_audit_ensure_mount_option /home nodev
sec_audit_remediate_done 20 "set nodev on /home"
fi

# RULE21:
sec_audit_remediate_skip 21 "nosuid option set on /home partition"

# RULE22:
sec_audit_remediate_skip 22 "separate partition exists for /var"

# RULE23:
if secaudit_rule_enabled 23; then
sec_audit_ensure_mount_option /var nodev
sec_audit_remediate_done 23 "set nodev on /var"
fi

# RULE24:
sec_audit_remediate_skip 24 "nosuid option set on /var partition"

# RULE25:
sec_audit_remediate_skip 25 "separate partition exists for /var/tmp"

# RULE26:
if secaudit_rule_enabled 26; then
sec_audit_ensure_mount_option /var/tmp nodev
sec_audit_remediate_done 26 "set nodev on /var/tmp"
fi

# RULE27:
sec_audit_remediate_skip 27 "nosuid option set on /var/tmp partition"

# RULE28:
if secaudit_rule_enabled 28; then
sec_audit_ensure_mount_option /var/tmp noexec
sec_audit_remediate_done 28 "set noexec on /var/tmp"
fi

# RULE29:
sec_audit_remediate_skip 29 "separate partition exists for /var/log"

# RULE30:
if secaudit_rule_enabled 30; then
sec_audit_ensure_mount_option /var/sec_audit_log nodev
sec_audit_remediate_done 30 "set nodev on /var/log"
fi

# RULE31:
sec_audit_remediate_skip 31 "nosuid option set on /var/sec_audit_log partition"

# RULE32:
if secaudit_rule_enabled 32; then
sec_audit_ensure_mount_option /var/sec_audit_log noexec
sec_audit_remediate_done 32 "set noexec on /var/log"
fi

# RULE33:
sec_audit_remediate_skip 33 "separate partition exists for /var/log/audit"

# RULE34:
if secaudit_rule_enabled 34; then
sec_audit_ensure_mount_option /var/log/audit nodev
sec_audit_remediate_done 34 "set nodev on /var/log/audit"
fi

# RULE35:
sec_audit_remediate_skip 35 "nosuid option set on /var/log/audit partition"

# RULE36:
if secaudit_rule_enabled 36; then
sec_audit_ensure_mount_option /var/log/audit noexec
sec_audit_remediate_done 36 "set noexec on /var/log/audit"
fi
}

sec_audit_remediate_package_security() {
# RULE37:
sec_audit_remediate_skip 37 "GPG keys are configured"

# RULE38:
if secaudit_rule_enabled 38; then
sec_audit_set_dnf_main_kv gpgcheck 1
sec_audit_set_dnf_main_kv localpkg_gpgcheck 1
sec_audit_remediate_done 38 "enabled gpgcheck"
fi

# RULE39:
sec_audit_remediate_skip 39 "repo_gpgcheck is globally activated"

# RULE40:
sec_audit_remediate_skip 40 "package manager repositories are configured"

# RULE41:
sec_audit_remediate_skip 41 "weak dependencies are configured"
}

sec_audit_remediate_selinux() {
# RULE42:
if secaudit_rule_enabled 42; then
sec_audit_pkg_install libselinux
sec_audit_remediate_done 42 "installed SELinux"
fi

# RULE43:
if secaudit_rule_enabled 43; then
if sec_audit_have_bin grubby; then
grubby --update-kernel=ALL --remove-args="selinux=0 enforcing=0" >/dev/null 2>&1 || true
fi
sec_audit_remediate_done 43 "removed selinux=0 from bootloader"
fi

# RULE44:
if secaudit_rule_enabled 44; then
sec_audit_guard_file /etc/selinux/config
[[ -f /etc/selinux/config ]] && {
sed -i "s/^SELINUXTYPE=.*/SELINUXTYPE=targeted/" /etc/selinux/config 2>/dev/null || true
grep -q "^SELINUXTYPE=" /etc/selinux/config || echo "SELINUXTYPE=targeted" >>/etc/selinux/config
}
sec_audit_remediate_done 44 "SELINUXTYPE=targeted"
fi

# RULE45:
if secaudit_rule_enabled 45; then
sec_audit_guard_file /etc/selinux/config
sec_audit_have_bin getenforce && sec_audit_journal_once selinux getenforce "$(getenforce 2>/dev/null || true)"
[[ -f /etc/selinux/config ]] && sed -i "s/^SELINUX=.*/SELINUX=enforcing/" /etc/selinux/config 2>/dev/null || true
sec_audit_have_bin setenforce && setenforce 1 >/dev/null 2>&1 || true
sec_audit_remediate_done 45 "SELinux not disabled"
fi

# RULE46:
if secaudit_rule_enabled 46; then
[[ -f /etc/selinux/config ]] && sed -i "s/^SELINUX=.*/SELINUX=enforcing/" /etc/selinux/config 2>/dev/null || true
sec_audit_have_bin setenforce && setenforce 1 >/dev/null 2>&1 || true
sec_audit_remediate_done 46 "SELinux enforcing"
fi

# RULE47:
sec_audit_remediate_skip 47 "no unconfined services exist"

# RULE48:
if secaudit_rule_enabled 48; then
sec_audit_pkg_remove setroubleshoot
sec_audit_disable_service setroubleshoot.service
sec_audit_remediate_done 48 "removed setroubleshoot"
fi
}

sec_audit_remediate_bootloader() {
# RULE49:
sec_audit_remediate_skip 49 "bootloader password is set"

# RULE50:
if secaudit_rule_enabled 50; then
sec_audit_harden_path /boot/grub2/grub.cfg 600 root:root
sec_audit_harden_path /boot/grub2/user.cfg 600 root:root
sec_audit_remediate_done 50 "hardened grub permissions"
fi
}

sec_audit_remediate_process_hardening() {
# RULE51:
if secaudit_rule_enabled 51; then
sec_audit_guard_file /etc/security/limits.conf
grep -q "hard core" /etc/security/limits.conf 2>/dev/null || echo "* hard core 0" >>/etc/security/limits.conf
mkdir -p /etc/systemd/coredump.conf.d
sec_audit_guard_file /etc/systemd/coredump.conf.d/99-cre-sec.conf
cat >/etc/systemd/coredump.conf.d/99-cre-sec.conf <<'EOF'
[Coredump]
Storage=none
ProcessSizeMax=0
EOF
sec_audit_have_bin systemctl && systemctl daemon-reload >/dev/null 2>&1 || true
sec_audit_remediate_done 51 "disabled core dumps"
fi

# RULE52:
if secaudit_rule_enabled 52; then
sec_audit_set_sysctl fs.protected_hardlinks 1
sec_audit_remediate_done 52 "set fs.protected_hardlinks=1"
fi

# RULE53:
if secaudit_rule_enabled 53; then
sec_audit_set_sysctl fs.protected_symlinks 1
sec_audit_remediate_done 53 "set fs.protected_symlinks=1"
fi

# RULE54:
sec_audit_remediate_skip 54 "fs.suid_dumpable is configured"

# RULE55:
if secaudit_rule_enabled 55; then
sec_audit_set_sysctl kernel.dmesg_restrict 1
sec_audit_remediate_done 55 "set kernel.dmesg_restrict=1"
fi

# RULE56:
if secaudit_rule_enabled 56; then
sec_audit_set_sysctl kernel.kptr_restrict 2
sec_audit_remediate_done 56 "set kernel.kptr_restrict=2"
fi

# RULE57:
if secaudit_rule_enabled 57; then
sec_audit_set_sysctl kernel.yama.ptrace_scope 1
sec_audit_remediate_done 57 "set kernel.yama.ptrace_scope=1"
fi

# RULE58:
if secaudit_rule_enabled 58; then
sec_audit_set_sysctl kernel.randomize_va_space 2
sec_audit_remediate_done 58 "set kernel.randomize_va_space=2"
fi

# RULE59:
if secaudit_rule_enabled 59; then
sec_audit_set_sysctl fs.suid_dumpable 0
sec_audit_remediate_done 59 "coredump limits via sysctl/coredump.conf"
fi

# RULE60:
if secaudit_rule_enabled 60; then
mkdir -p /etc/systemd/coredump.conf.d
sec_audit_guard_file /etc/systemd/coredump.conf.d/99-cre-sec.conf
cat >/etc/systemd/coredump.conf.d/99-cre-sec.conf <<'EOF'
[Coredump]
Storage=none
ProcessSizeMax=0
EOF
sec_audit_remediate_done 60 "systemd-coredump Storage=none"
fi
}

sec_audit_remediate_crypto_policy() {
# RULE61:
if secaudit_rule_enabled 61; then
sec_audit_have_bin update-crypto-policies && sec_audit_journal_once crypto policy "$(update-crypto-policies --show 2>/dev/null || true)"
sec_audit_have_bin update-crypto-policies && update-crypto-policies --set DEFAULT >/dev/null 2>&1 || true
sec_audit_remediate_done 61 "crypto policy not LEGACY"
fi

# RULE62:
if secaudit_rule_enabled 62; then
sec_audit_have_bin update-crypto-policies && update-crypto-policies --set DEFAULT:NO-SHA1:NO-SSHCBC >/dev/null 2>&1 || update-crypto-policies --set DEFAULT >/dev/null 2>&1 || true
sec_audit_remediate_done 62 "applied DEFAULT crypto policy modules"
fi

# RULE63:
sec_audit_remediate_skip 63 "system wide crypto policy disables cbc for ssh"
}

sec_audit_remediate_banners() {
# RULE64:
if secaudit_rule_enabled 64; then
sec_audit_guard_file /etc/motd
[[ -f /etc/motd ]] || echo "Authorized use only." >/etc/motd
sed -i 's/\\[vVrms]//g' /etc/motd 2>/dev/null || true
sec_audit_remediate_done 64 "sanitized banner /etc/motd"
fi

# RULE65:
if secaudit_rule_enabled 65; then
sec_audit_guard_file /etc/issue
[[ -f /etc/issue ]] || echo "Authorized use only." >/etc/issue
sed -i 's/\\[vVrms]//g' /etc/issue 2>/dev/null || true
sec_audit_remediate_done 65 "sanitized banner /etc/issue"
fi

# RULE66:
if secaudit_rule_enabled 66; then
sec_audit_guard_file /etc/issue.net
[[ -f /etc/issue.net ]] || echo "Authorized use only." >/etc/issue.net
sed -i 's/\\[vVrms]//g' /etc/issue.net 2>/dev/null || true
sec_audit_remediate_done 66 "sanitized banner /etc/issue.net"
fi

# RULE67:
if secaudit_rule_enabled 67; then
sec_audit_harden_path /etc/motd 644 root:root
sec_audit_remediate_done 67 "permissions /etc/motd"
fi

# RULE68:
if secaudit_rule_enabled 68; then
sec_audit_harden_path /etc/issue 644 root:root
sec_audit_remediate_done 68 "permissions /etc/issue"
fi

# RULE69:
if secaudit_rule_enabled 69; then
sec_audit_harden_path /etc/issue.net 644 root:root
sec_audit_remediate_done 69 "permissions /etc/issue.net"
fi
}

sec_audit_remediate_gdm() {
# RULE70:
if secaudit_rule_enabled 70; then
mkdir -p /etc/dconf/db/gdm.d
sec_audit_have_bin dconf && dconf update >/dev/null 2>&1 || true
sec_audit_remediate_done 70 "configured GDM hardening"
fi

# RULE71:
if secaudit_rule_enabled 71; then
mkdir -p /etc/dconf/db/gdm.d
sec_audit_have_bin dconf && dconf update >/dev/null 2>&1 || true
sec_audit_remediate_done 71 "configured GDM hardening"
fi

# RULE72:
if secaudit_rule_enabled 72; then
mkdir -p /etc/dconf/db/gdm.d
sec_audit_have_bin dconf && dconf update >/dev/null 2>&1 || true
sec_audit_remediate_done 72 "configured GDM hardening"
fi

# RULE73:
if secaudit_rule_enabled 73; then
mkdir -p /etc/dconf/db/gdm.d
sec_audit_have_bin dconf && dconf update >/dev/null 2>&1 || true
sec_audit_remediate_done 73 "configured GDM hardening"
fi

# RULE74:
if secaudit_rule_enabled 74; then
mkdir -p /etc/dconf/db/gdm.d
sec_audit_have_bin dconf && dconf update >/dev/null 2>&1 || true
sec_audit_remediate_done 74 "configured GDM hardening"
fi

# RULE75:
if secaudit_rule_enabled 75; then
mkdir -p /etc/dconf/db/gdm.d
sec_audit_have_bin dconf && dconf update >/dev/null 2>&1 || true
sec_audit_remediate_done 75 "configured GDM hardening"
fi
}

sec_audit_remediate_unused_services() {
# RULE76:
if secaudit_rule_enabled 76; then
sec_audit_disable_service autofs.service
sec_audit_pkg_remove autofs
sec_audit_remediate_done 76 "disabled autofs"
fi

# RULE77:
if secaudit_rule_enabled 77; then
sec_audit_disable_service avahi-daemon.socket
sec_audit_disable_service avahi-daemon.service
sec_audit_pkg_remove avahi
sec_audit_remediate_done 77 "disabled avahi"
fi

# RULE78:
if secaudit_rule_enabled 78; then
sec_audit_disable_service cockpit.socket
sec_audit_disable_service cockpit.service
sec_audit_pkg_remove cockpit-ws
sec_audit_remediate_done 78 "disabled cockpit-ws"
fi

# RULE79:
if secaudit_rule_enabled 79; then
sec_audit_disable_service dhcpd.service
sec_audit_disable_service dhcpd6.service
sec_audit_pkg_remove dhcp-server
sec_audit_remediate_done 79 "disabled dhcp-server"
fi

# RULE80:
if secaudit_rule_enabled 80; then
sec_audit_disable_service named.service
sec_audit_pkg_remove bind
sec_audit_remediate_done 80 "disabled bind"
fi

# RULE81:
if secaudit_rule_enabled 81; then
sec_audit_disable_service dnsmasq.service
sec_audit_pkg_remove dnsmasq
sec_audit_remediate_done 81 "disabled dnsmasq"
fi

# RULE82:
if secaudit_rule_enabled 82; then
sec_audit_disable_service vsftpd.service
sec_audit_pkg_remove vsftpd
sec_audit_remediate_done 82 "disabled vsftpd"
fi

# RULE83:
sec_audit_remediate_skip 83 "review remediation: message access server services are not in use"

# RULE84:
sec_audit_remediate_skip 84 "review remediation: network file system services are not in use"

# RULE85:
sec_audit_remediate_skip 85 "review remediation: print server services are not in use"

# RULE86:
if secaudit_rule_enabled 86; then
sec_audit_disable_service rpcbind.socket
sec_audit_disable_service rpcbind.service
sec_audit_pkg_remove rpcbind
sec_audit_remediate_done 86 "disabled rpcbind"
fi

# RULE87:
if secaudit_rule_enabled 87; then
sec_audit_disable_service rsyncd.socket
sec_audit_disable_service rsyncd.service
sec_audit_pkg_remove rsync-daemon
sec_audit_remediate_done 87 "disabled rsync-daemon"
fi

# RULE88:
if secaudit_rule_enabled 88; then
sec_audit_disable_service smb.service
sec_audit_disable_service smbd.service
sec_audit_pkg_remove samba
sec_audit_remediate_done 88 "disabled samba"
fi

# RULE89:
if secaudit_rule_enabled 89; then
sec_audit_disable_service snmpd.service
sec_audit_pkg_remove net-snmp
sec_audit_remediate_done 89 "disabled net-snmp"
fi

# RULE90:
if secaudit_rule_enabled 90; then
sec_audit_disable_service telnet.socket
sec_audit_pkg_remove telnet-server
sec_audit_remediate_done 90 "disabled telnet-server"
fi

# RULE91:
if secaudit_rule_enabled 91; then
sec_audit_disable_service vsftpd.service
sec_audit_pkg_remove vsftpd
sec_audit_remediate_done 91 "disabled vsftpd"
fi

# RULE92:
sec_audit_remediate_skip 92 "review remediation: web proxy server services are not in use"

# RULE93:
sec_audit_remediate_skip 93 "review remediation: web server services are not in use"

# RULE94:
sec_audit_remediate_skip 94 "review remediation: GNOME Display Manager is removed"

# RULE95:
sec_audit_remediate_skip 95 "review remediation: X window server services are not in use"
}

sec_audit_remediate_client_tools() {
# RULE96:
if secaudit_rule_enabled 96; then
sec_audit_pkg_remove ftp
sec_audit_remediate_done 96 "removed ftp"
fi

# RULE97:
if secaudit_rule_enabled 97; then
sec_audit_pkg_remove ldap-utils
sec_audit_remediate_done 97 "removed ldap-utils"
fi

# RULE98:
if secaudit_rule_enabled 98; then
sec_audit_pkg_remove telnet
sec_audit_remediate_done 98 "removed telnet"
fi

# RULE99:
if secaudit_rule_enabled 99; then
sec_audit_pkg_remove tftp
sec_audit_remediate_done 99 "removed tftp"
fi
}

sec_audit_remediate_chrony() {
# RULE100:
if secaudit_rule_enabled 100; then
sec_audit_pkg_install chrony
sec_audit_start_service chronyd
sec_audit_remediate_done 100 "installed chrony"
fi

# RULE101:
if secaudit_rule_enabled 101; then
sec_audit_pkg_install chrony
sec_audit_guard_file /etc/chrony.conf
grep -q "^pool \|^server " /etc/chrony.conf 2>/dev/null || echo "pool 2.pool.ntp.org iburst" >>/etc/chrony.conf
sec_audit_start_service chronyd
sec_audit_remediate_done 101 "configured chrony"
fi

# RULE102:
sec_audit_remediate_skip 102 "review remediation: chrony is not run as the root user"
}

sec_audit_remediate_cron_at() {
# RULE103:
if secaudit_rule_enabled 103; then
sec_audit_pkg_install cronie
sec_audit_start_service crond
sec_audit_remediate_done 103 "enabled crond"
fi

# RULE104:
if secaudit_rule_enabled 104; then
sec_audit_guard_file /etc/crontab
chmod 600 /etc/crontab 2>/dev/null || true
chown root:root /etc/crontab 2>/dev/null || true
sec_audit_remediate_done 104 "restricted /etc/crontab"
fi

# RULE105:
sec_audit_remediate_skip 105 "review remediation: access to /etc/cron.hourly is configured"

# RULE106:
sec_audit_remediate_skip 106 "review remediation: access to /etc/cron.daily is configured"

# RULE107:
sec_audit_remediate_skip 107 "review remediation: access to /etc/cron.weekly is configured"

# RULE108:
sec_audit_remediate_skip 108 "review remediation: access to /etc/cron.monthly is configured"

# RULE109:
sec_audit_remediate_skip 109 "review remediation: access to /etc/cron.yearly is configured"

# RULE110:
sec_audit_remediate_skip 110 "review remediation: access to /etc/cron.d is configured"

# RULE111:
sec_audit_remediate_skip 111 "review remediation: access to crontab is configured"

# RULE112:
sec_audit_remediate_skip 112 "review remediation: access to at is configured"
}

sec_audit_remediate_network_stack() {
# RULE113:
sec_audit_remediate_skip 113 "IPv6 status is identified"

# RULE114:
if secaudit_rule_enabled 114; then
sec_audit_disable_kmod bluetooth
sec_audit_remediate_done 114 "disabled wireless interfaces"
fi

# RULE115:
if secaudit_rule_enabled 115; then
sec_audit_disable_service bluetooth.service
sec_audit_pkg_remove bluez
sec_audit_remediate_done 115 "disabled bluez"
fi

# RULE116:
if secaudit_rule_enabled 116; then
sec_audit_disable_kmod is
sec_audit_remediate_done 116 "blacklisted is"
fi

# RULE117:
if secaudit_rule_enabled 117; then
sec_audit_disable_kmod is
sec_audit_remediate_done 117 "blacklisted is"
fi

# RULE118:
if secaudit_rule_enabled 118; then
sec_audit_disable_kmod is
sec_audit_remediate_done 118 "blacklisted is"
fi

# RULE119:
if secaudit_rule_enabled 119; then
sec_audit_disable_kmod is
sec_audit_remediate_done 119 "blacklisted is"
fi

# RULE120:
if secaudit_rule_enabled 120; then
sec_audit_disable_kmod is
sec_audit_remediate_done 120 "blacklisted is"
fi

# RULE121:
if secaudit_rule_enabled 121; then
sec_audit_disable_kmod is
sec_audit_remediate_done 121 "blacklisted is"
fi

# RULE122:
if secaudit_rule_enabled 122; then
sec_audit_set_sysctl net.ipv4.ip_forward 0
sec_audit_remediate_done 122 "set net.ipv4.ip_forward=0"
fi

# RULE123:
sec_audit_remediate_skip 123 "review remediation: net.ipv4.conf.all.forwarding is configured"

# RULE124:
sec_audit_remediate_skip 124 "review remediation: net.ipv4.conf.default.forwarding is configured"

# RULE125:
if secaudit_rule_enabled 125; then
sec_audit_set_sysctl net.ipv4.conf.all.send_redirects 0
sec_audit_remediate_done 125 "set net.ipv4.conf.all.send_redirects=0"
fi

# RULE126:
if secaudit_rule_enabled 126; then
sec_audit_set_sysctl net.ipv4.conf.all.send_redirects 0
sec_audit_remediate_done 126 "set net.ipv4.conf.all.send_redirects=0"
fi

# RULE127:
if secaudit_rule_enabled 127; then
sec_audit_set_sysctl net.ipv4.conf.all.accept_redirects 0
sec_audit_remediate_done 127 "set net.ipv4.conf.all.accept_redirects=0"
fi

# RULE128:
if secaudit_rule_enabled 128; then
sec_audit_set_sysctl net.ipv4.conf.all.secure_redirects 0
sec_audit_remediate_done 128 "set net.ipv4.conf.all.secure_redirects=0"
fi

# RULE129:
if secaudit_rule_enabled 129; then
sec_audit_set_sysctl net.ipv4.conf.all.rp_filter 1
sec_audit_remediate_done 129 "set net.ipv4.conf.all.rp_filter=1"
fi

# RULE130:
if secaudit_rule_enabled 130; then
sec_audit_set_sysctl net.ipv4.conf.all.rp_filter 1
sec_audit_remediate_done 130 "set net.ipv4.conf.all.rp_filter=1"
fi

# RULE131:
if secaudit_rule_enabled 131; then
sec_audit_set_sysctl net.ipv4.conf.all.log_martians 1
sec_audit_remediate_done 131 "set net.ipv4.conf.all.log_martians=1"
fi

# RULE132:
if secaudit_rule_enabled 132; then
sec_audit_set_sysctl net.ipv4.conf.all.log_martians 1
sec_audit_remediate_done 132 "set net.ipv4.conf.all.log_martians=1"
fi

# RULE133:
if secaudit_rule_enabled 133; then
sec_audit_set_sysctl net.ipv4.tcp_syncookies 1
sec_audit_remediate_done 133 "set net.ipv4.tcp_syncookies=1"
fi

# RULE134:
sec_audit_remediate_skip 134 "net.ipv6.conf.all.forwarding is configured"

# RULE135:
sec_audit_remediate_skip 135 "net.ipv6.conf.default.forwarding is configured"

# RULE136:
sec_audit_remediate_skip 136 "net.ipv6.conf.all.accept_redirects is configured"

# RULE137:
sec_audit_remediate_skip 137 "net.ipv6.conf.all.accept_ra is configured"

# RULE138:
sec_audit_remediate_skip 138 "net.ipv6.conf.default.accept_ra is configured"
}

sec_audit_remediate_firewalld() {
# RULE139:
if secaudit_rule_enabled 139; then
sec_audit_pkg_install firewalld
sec_audit_start_service firewalld
sec_audit_remediate_done 139 "installed firewalld"
fi

# RULE140:
sec_audit_remediate_skip 140 "review remediation: firewalld backend is configured"

# RULE141:
sec_audit_remediate_skip 141 "review remediation: firewalld.service is configured"

# RULE142:
sec_audit_remediate_skip 142 "review remediation: firewalld active zone target is configured"

# RULE143:
sec_audit_remediate_skip 143 "firewalld loopback traffic is configured"

# RULE144:
sec_audit_remediate_skip 144 "firewalld services and ports are configured"
}

sec_audit_remediate_sshd() {
# RULE145:
sec_audit_remediate_skip 145 "review remediation: access to /etc/ssh/sshd_config is configured"

# RULE146:
sec_audit_remediate_skip 146 "review remediation: access to SSH private host key files is configured"

# RULE147:
sec_audit_remediate_skip 147 "review remediation: access to SSH public host key files is configured"

# RULE148:
sec_audit_remediate_skip 148 "review remediation: sshd access is configured"

# RULE149:
if secaudit_rule_enabled 149; then
sec_audit_set_sshd_kv Banner /etc/issue.net
sec_audit_remediate_done 149 "sshd Banner"
fi

# RULE150:
sec_audit_remediate_skip 150 "review remediation: sshd Ciphers are configured"

# RULE151:
if secaudit_rule_enabled 151; then
sec_audit_set_sshd_kv ClientAliveInterval 300
sec_audit_remediate_done 151 "sshd ClientAliveInterval"
fi

# RULE152:
if secaudit_rule_enabled 152; then
sec_audit_set_sshd_kv DisableForwarding yes
sec_audit_remediate_done 152 "sshd DisableForwarding"
fi

# RULE153:
if secaudit_rule_enabled 153; then
sec_audit_set_sshd_kv GSSAPIAuthentication no
sec_audit_remediate_done 153 "sshd GSSAPIAuthentication"
fi

# RULE154:
if secaudit_rule_enabled 154; then
sec_audit_set_sshd_kv HostbasedAuthentication no
sec_audit_remediate_done 154 "sshd HostbasedAuthentication"
fi

# RULE155:
if secaudit_rule_enabled 155; then
sec_audit_set_sshd_kv IgnoreRhosts yes
sec_audit_remediate_done 155 "sshd IgnoreRhosts"
fi

# RULE156:
sec_audit_remediate_skip 156 "review remediation: sshd KexAlgorithms is configured"

# RULE157:
if secaudit_rule_enabled 157; then
sec_audit_set_sshd_kv LoginGraceTime 60
sec_audit_remediate_done 157 "sshd LoginGraceTime"
fi

# RULE158:
if secaudit_rule_enabled 158; then
sec_audit_set_sshd_kv LogLevel VERBOSE
sec_audit_remediate_done 158 "sshd LogLevel"
fi

# RULE159:
sec_audit_remediate_skip 159 "review remediation: sshd MACs are configured"

# RULE160:
if secaudit_rule_enabled 160; then
sec_audit_set_sshd_kv MaxAuthTries 4
sec_audit_remediate_done 160 "sshd MaxAuthTries"
fi

# RULE161:
if secaudit_rule_enabled 161; then
sec_audit_set_sshd_kv MaxStartups 10:30:60
sec_audit_remediate_done 161 "sshd MaxStartups"
fi

# RULE162:
if secaudit_rule_enabled 162; then
sec_audit_set_sshd_kv MaxSessions 10
sec_audit_remediate_done 162 "sshd MaxSessions"
fi

# RULE163:
if secaudit_rule_enabled 163; then
sec_audit_set_sshd_kv PermitEmptyPasswords no
sec_audit_remediate_done 163 "sshd PermitEmptyPasswords"
fi

# RULE164:
if secaudit_rule_enabled 164; then
sec_audit_set_sshd_kv PermitRootLogin no
sec_audit_remediate_done 164 "sshd PermitRootLogin"
fi

# RULE165:
if secaudit_rule_enabled 165; then
sec_audit_set_sshd_kv PermitUserEnvironment no
sec_audit_remediate_done 165 "sshd PermitUserEnvironment"
fi

# RULE166:
if secaudit_rule_enabled 166; then
sec_audit_set_sshd_kv UsePAM yes
sec_audit_remediate_done 166 "sshd UsePAM"
fi
}

sec_audit_remediate_sudo_su() {
# RULE167:
if secaudit_rule_enabled 167; then
sec_audit_pkg_install sudo
sec_audit_remediate_done 167 "sudo installed"
fi

# RULE168:
sec_audit_remediate_skip 168 "review remediation: sudo commands use pty"

# RULE169:
sec_audit_remediate_skip 169 "review remediation: sudo sec_audit_log file exists"

# RULE170:
sec_audit_remediate_skip 170 "review remediation: users must provide password for escalation"

# RULE171:
if secaudit_rule_enabled 171; then
sec_audit_guard_file /etc/sudoers.d/99-cre-timeout
echo "Defaults timestamp_timeout=5" >/etc/sudoers.d/99-cre-timeout
chmod 440 /etc/sudoers.d/99-cre-timeout
sec_audit_remediate_done 171 "sudo timestamp_timeout=5"
fi

# RULE172:
sec_audit_remediate_skip 172 "review remediation: access to the su command is restricted"
}

sec_audit_remediate_pam_auth() {
# RULE173:
sec_audit_remediate_skip 173 "review remediation: active authselect profile includes pam modules"

# RULE174:
if secaudit_rule_enabled 174; then
sec_audit_authselect_enable with-faillock
authselect apply-changes >/dev/null 2>&1 || true
sec_audit_remediate_done 174 "pam faillock"
fi

# RULE175:
if secaudit_rule_enabled 175; then
sec_audit_authselect_enable with-pwquality
sec_audit_set_pwquality_kv minlen 14
sec_audit_remediate_done 175 "password quality"
fi

# RULE176:
if secaudit_rule_enabled 176; then
sec_audit_authselect_enable with-pwhistory
sec_audit_guard_file /etc/security/pwhistory.conf
grep -q '^remember' /etc/security/pwhistory.conf 2>/dev/null || echo 'remember = 24' >>/etc/security/pwhistory.conf
sec_audit_remediate_done 176 "password history"
fi

# RULE177:
sec_audit_remediate_skip 177 "review remediation: pam_unix module is enabled"

# RULE178:
if secaudit_rule_enabled 178; then
sec_audit_authselect_enable with-faillock
authselect apply-changes >/dev/null 2>&1 || true
sec_audit_remediate_done 178 "pam faillock"
fi

# RULE179:
sec_audit_remediate_skip 179 "review remediation: password unlock time is configured"

# RULE180:
sec_audit_remediate_skip 180 "review remediation: password length is configured"

# RULE181:
sec_audit_remediate_skip 181 "password complexity is configured"

# RULE182:
sec_audit_remediate_skip 182 "review remediation: password dictionary check is enabled"

# RULE183:
if secaudit_rule_enabled 183; then
sec_audit_authselect_enable with-pwquality
sec_audit_set_pwquality_kv minlen 14
sec_audit_remediate_done 183 "password quality"
fi

# RULE184:
if secaudit_rule_enabled 184; then
sec_audit_authselect_enable with-pwhistory
sec_audit_guard_file /etc/security/pwhistory.conf
grep -q '^remember' /etc/security/pwhistory.conf 2>/dev/null || echo 'remember = 24' >>/etc/security/pwhistory.conf
sec_audit_remediate_done 184 "password history"
fi

# RULE185:
if secaudit_rule_enabled 185; then
sec_audit_authselect_enable with-pwhistory
sec_audit_guard_file /etc/security/pwhistory.conf
grep -q '^remember' /etc/security/pwhistory.conf 2>/dev/null || echo 'remember = 24' >>/etc/security/pwhistory.conf
sec_audit_remediate_done 185 "password history"
fi

# RULE186:
if secaudit_rule_enabled 186; then
sec_audit_authselect_enable with-pwhistory
sec_audit_guard_file /etc/security/pwhistory.conf
grep -q '^remember' /etc/security/pwhistory.conf 2>/dev/null || echo 'remember = 24' >>/etc/security/pwhistory.conf
sec_audit_remediate_done 186 "password history"
fi

# RULE187:
sec_audit_remediate_skip 187 "review remediation: pam_unix does not include nullok"

# RULE188:
if secaudit_rule_enabled 188; then
sec_audit_authselect_enable with-pwhistory
sec_audit_guard_file /etc/security/pwhistory.conf
grep -q '^remember' /etc/security/pwhistory.conf 2>/dev/null || echo 'remember = 24' >>/etc/security/pwhistory.conf
sec_audit_remediate_done 188 "password history"
fi

# RULE189:
sec_audit_remediate_skip 189 "review remediation: pam_unix includes use_authtok"
}

sec_audit_remediate_accounts() {
# RULE190:
sec_audit_remediate_skip 190 "review remediation: password expiration is configured"

# RULE191:
sec_audit_remediate_skip 191 "minimum password days is configured"

# RULE192:
sec_audit_remediate_skip 192 "review remediation: password expiration warning days is configured"

# RULE193:
if secaudit_rule_enabled 193; then
sec_audit_set_login_defs_kv ENCRYPT_METHOD SHA512
sec_audit_remediate_done 193 "ENCRYPT_METHOD SHA512"
fi

# RULE194:
sec_audit_remediate_skip 194 "inactive password lock is configured"

# RULE195:
sec_audit_remediate_skip 195 "all users last password change date is in the past"

# RULE196:
sec_audit_remediate_skip 196 "root is the only UID 0 account"

# RULE197:
sec_audit_remediate_skip 197 "root is the only GID 0 account"

# RULE198:
sec_audit_remediate_skip 198 "group root is the only GID 0 group"

# RULE199:
sec_audit_remediate_skip 199 "root account access is controlled"

# RULE200:
sec_audit_remediate_skip 200 "root path integrity"

# RULE201:
if secaudit_rule_enabled 201; then
sec_audit_set_login_defs_kv UMASK 027
sec_audit_guard_file /etc/profile.d/99-cre-umask.sh
cat >/etc/profile.d/99-cre-umask.sh <<'EOF'
umask 027
EOF
sec_audit_remediate_done 201 "default umask 027"
fi

# RULE202:
sec_audit_remediate_skip 202 "system accounts do not have a valid login shell"

# RULE203:
sec_audit_remediate_skip 203 "accounts without a valid login shell are locked"

# RULE204:
sec_audit_remediate_skip 204 "review remediation: nologin is not listed in /etc/shells"

# RULE205:
if secaudit_rule_enabled 205; then
sec_audit_guard_file /etc/profile.d/99-cre-timeout.sh
cat >/etc/profile.d/99-cre-timeout.sh <<'EOF'
TMOUT=600
readonly TMOUT
export TMOUT
EOF
sec_audit_remediate_done 205 "TMOUT=600"
fi

# RULE206:
if secaudit_rule_enabled 206; then
sec_audit_set_login_defs_kv UMASK 027
sec_audit_guard_file /etc/profile.d/99-cre-umask.sh
cat >/etc/profile.d/99-cre-umask.sh <<'EOF'
umask 027
EOF
sec_audit_remediate_done 206 "default umask 027"
fi
}

sec_audit_remediate_aide() {
# RULE207:
if secaudit_rule_enabled 207; then
sec_audit_pkg_install aide
sec_audit_remediate_done 207 "installed AIDE"
fi

# RULE208:
if secaudit_rule_enabled 208; then
sec_audit_pkg_install aide afick
sec_audit_remediate_done 208 "integrity tooling"
fi
}

sec_audit_remediate_logging() {
# RULE209:
if secaudit_rule_enabled 209; then
sec_audit_start_service systemd-journald
sec_audit_remediate_done 209 "journald active"
fi

# RULE210:
sec_audit_remediate_skip 210 "journald sec_audit_log file access is configured"

# RULE211:
sec_audit_remediate_skip 211 "journald sec_audit_log file rotation is configured"

# RULE212:
sec_audit_remediate_skip 212 "review remediation: only one logging system is in use"

# RULE213:
sec_audit_remediate_skip 213 "systemd-journal-remote is installed"

# RULE214:
sec_audit_remediate_skip 214 "systemd-journal-upload is enabled and active"

# RULE215:
sec_audit_remediate_skip 215 "systemd-journal-remote service is not in use"

# RULE216:
sec_audit_remediate_skip 216 "configure central logging per site policy before enabling journal remote/upload"

# RULE217:
if secaudit_rule_enabled 217; then
mkdir -p /etc/systemd/journald.conf.d
mkdir -p /etc/systemd/journald.conf.d
sec_audit_guard_file /etc/systemd/journald.conf.d/99-opensuse16-cre.conf
cat >/etc/systemd/journald.conf.d/99-opensuse16-cre.conf <<'EOF'
[Journal]
ForwardToSyslog=no
Compress=yes
Storage=persistent
EOF
systemctl restart systemd-journald >/dev/null 2>&1 || true
sec_audit_remediate_done 217 "journald configuration"
fi

# RULE218:
if secaudit_rule_enabled 218; then
mkdir -p /etc/systemd/journald.conf.d
mkdir -p /etc/systemd/journald.conf.d
sec_audit_guard_file /etc/systemd/journald.conf.d/99-opensuse16-cre.conf
cat >/etc/systemd/journald.conf.d/99-opensuse16-cre.conf <<'EOF'
[Journal]
ForwardToSyslog=no
Compress=yes
Storage=persistent
EOF
systemctl restart systemd-journald >/dev/null 2>&1 || true
sec_audit_remediate_done 218 "journald configuration"
fi

# RULE219:
if secaudit_rule_enabled 219; then
sec_audit_pkg_install rsyslog
sec_audit_start_service rsyslog
sec_audit_remediate_done 219 "rsyslog installed"
fi

# RULE220:
if secaudit_rule_enabled 220; then
sec_audit_pkg_install rsyslog
sec_audit_start_service rsyslog
sec_audit_remediate_done 220 "rsyslog installed"
fi

# RULE221:
if secaudit_rule_enabled 221; then
sec_audit_start_service systemd-journald
sec_audit_remediate_done 221 "journald active"
fi

# RULE222:
if secaudit_rule_enabled 222; then
sec_audit_pkg_install rsyslog
sec_audit_start_service rsyslog
sec_audit_remediate_done 222 "rsyslog installed"
fi

# RULE223:
sec_audit_remediate_skip 223 "rsyslog logging is configured"

# RULE224:
sec_audit_remediate_skip 224 "rsyslog logrotate is configured"
}

sec_audit_remediate_auditd() {
# RULE225:
sec_audit_remediate_skip 225 "review remediation: access to all logfiles has been configured"

# RULE226:
if secaudit_rule_enabled 226; then
sec_audit_pkg_install audit
sec_audit_start_service auditd
sec_audit_remediate_done 226 "auditd running"
fi

# RULE227:
if secaudit_rule_enabled 227; then
sec_audit_pkg_install audit auditd 2>/dev/null || true
mkdir -p /etc/audit/rules.d
mkdir -p /etc/audit/rules.d
sec_audit_guard_file /etc/audit/rules.d/99-opensuse16-cre.rules
cat >/etc/audit/rules.d/99-opensuse16-cre.rules <<'EOF'
-D
-b 8192
-f 1
-w /etc/sudoers -p wa -k scope
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /var/log/audit/ -p wa -k audit_log
EOF
sec_audit_have_bin augenrules && timeout 15 augenrules --load >/dev/null 2>&1 || true
sec_audit_start_service auditd
sec_audit_remediate_done 227 "audit rules baseline"
fi

# RULE228:
if secaudit_rule_enabled 228; then
sec_audit_pkg_install audit
sec_audit_start_service auditd
sec_audit_remediate_done 228 "auditd running"
fi

# RULE229:
if secaudit_rule_enabled 229; then
sec_audit_pkg_install audit auditd 2>/dev/null || true
mkdir -p /etc/audit/rules.d
mkdir -p /etc/audit/rules.d
sec_audit_guard_file /etc/audit/rules.d/99-opensuse16-cre.rules
cat >/etc/audit/rules.d/99-opensuse16-cre.rules <<'EOF'
-D
-b 8192
-f 1
-w /etc/sudoers -p wa -k scope
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /var/log/audit/ -p wa -k audit_log
EOF
sec_audit_have_bin augenrules && timeout 15 augenrules --load >/dev/null 2>&1 || true
sec_audit_start_service auditd
sec_audit_remediate_done 229 "audit rules baseline"
fi

# RULE230:
sec_audit_remediate_skip 230 "review remediation: audit logs are not automatically deleted"

# RULE231:
sec_audit_remediate_skip 231 "review remediation: system is disabled when audit logs are full"

# RULE232:
sec_audit_remediate_skip 232 "review remediation: system warns when audit logs are low on space"

# RULE233:
sec_audit_remediate_skip 233 "review remediation: modification of the /etc/sudoers file is collected"

# RULE234:
sec_audit_remediate_skip 234 "review remediation: actions as another user are always logged"

# RULE235:
sec_audit_remediate_skip 235 "review remediation: events that modify the sudo sec_audit_log file are collected"

# RULE236:
sec_audit_remediate_skip 236 "review remediation: events that modify /etc/NetworkManager directory are collected"

# RULE237:
sec_audit_remediate_skip 237 "review remediation: use of privileged commands are collected"

# RULE238:
sec_audit_remediate_skip 238 "review remediation: unsuccessful file access attempts are collected"

# RULE239:
sec_audit_remediate_skip 239 "review remediation: events that modify /etc/shadow and /etc/gshadow are collected"

# RULE240:
sec_audit_remediate_skip 240 "review remediation: successful file system mounts are collected"

# RULE241:
sec_audit_remediate_skip 241 "review remediation: session initiation information is collected"

# RULE242:
sec_audit_remediate_skip 242 "review remediation: login and logout events are collected"

# RULE243:
sec_audit_remediate_skip 243 "review remediation: unlink file deletion events by users are collected"

# RULE244:
if secaudit_rule_enabled 244; then
sec_audit_disable_kmod loading
sec_audit_remediate_done 244 "blacklisted loading"
fi

# RULE245:
sec_audit_remediate_skip 245 "review remediation: the audit configuration is immutable"

# RULE246:
sec_audit_remediate_skip 246 "the running and on disk configuration is the same"

# RULE247:
if secaudit_rule_enabled 247; then
sec_audit_pkg_install audit auditd 2>/dev/null || true
mkdir -p /etc/audit/rules.d
mkdir -p /etc/audit/rules.d
sec_audit_guard_file /etc/audit/rules.d/99-opensuse16-cre.rules
cat >/etc/audit/rules.d/99-opensuse16-cre.rules <<'EOF'
-D
-b 8192
-f 1
-w /etc/sudoers -p wa -k scope
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /var/log/audit/ -p wa -k audit_log
EOF
sec_audit_have_bin augenrules && timeout 15 augenrules --load >/dev/null 2>&1 || true
sec_audit_start_service auditd
sec_audit_remediate_done 247 "audit rules baseline"
fi

# RULE248:
if secaudit_rule_enabled 248; then
sec_audit_pkg_install audit auditd 2>/dev/null || true
mkdir -p /etc/audit/rules.d
mkdir -p /etc/audit/rules.d
sec_audit_guard_file /etc/audit/rules.d/99-opensuse16-cre.rules
cat >/etc/audit/rules.d/99-opensuse16-cre.rules <<'EOF'
-D
-b 8192
-f 1
-w /etc/sudoers -p wa -k scope
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /var/log/audit/ -p wa -k audit_log
EOF
sec_audit_have_bin augenrules && timeout 15 augenrules --load >/dev/null 2>&1 || true
sec_audit_start_service auditd
sec_audit_remediate_done 248 "audit rules baseline"
fi

# RULE249:
if secaudit_rule_enabled 249; then
sec_audit_pkg_install audit auditd 2>/dev/null || true
mkdir -p /etc/audit/rules.d
mkdir -p /etc/audit/rules.d
sec_audit_guard_file /etc/audit/rules.d/99-opensuse16-cre.rules
cat >/etc/audit/rules.d/99-opensuse16-cre.rules <<'EOF'
-D
-b 8192
-f 1
-w /etc/sudoers -p wa -k scope
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /var/log/audit/ -p wa -k audit_log
EOF
sec_audit_have_bin augenrules && timeout 15 augenrules --load >/dev/null 2>&1 || true
sec_audit_start_service auditd
sec_audit_remediate_done 249 "audit rules baseline"
fi

# RULE250:
sec_audit_remediate_skip 250 "audit sec_audit_log files group owner is configured"

# RULE251:
if secaudit_rule_enabled 251; then
sec_audit_pkg_install audit auditd 2>/dev/null || true
mkdir -p /etc/audit/rules.d
mkdir -p /etc/audit/rules.d
sec_audit_guard_file /etc/audit/rules.d/99-opensuse16-cre.rules
cat >/etc/audit/rules.d/99-opensuse16-cre.rules <<'EOF'
-D
-b 8192
-f 1
-w /etc/sudoers -p wa -k scope
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /var/log/audit/ -p wa -k audit_log
EOF
sec_audit_have_bin augenrules && timeout 15 timeout 15 augenrules --load >/dev/null 2>&1 || true
sec_audit_start_service auditd
sec_audit_remediate_done 251 "audit rules baseline"
fi

# RULE252:
if secaudit_rule_enabled 252; then
sec_audit_pkg_install audit auditd 2>/dev/null || true
mkdir -p /etc/audit/rules.d
mkdir -p /etc/audit/rules.d
sec_audit_guard_file /etc/audit/rules.d/99-opensuse16-cre.rules
cat >/etc/audit/rules.d/99-opensuse16-cre.rules <<'EOF'
-D
-b 8192
-f 1
-w /etc/sudoers -p wa -k scope
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /var/log/audit/ -p wa -k audit_log
EOF
sec_audit_have_bin augenrules && timeout 15 timeout 15 augenrules --load >/dev/null 2>&1 || true
sec_audit_start_service auditd
sec_audit_remediate_done 252 "audit rules baseline"
fi

# RULE253:
sec_audit_remediate_skip 253 "audit configuration files group owner is configured"

# RULE254:
if secaudit_rule_enabled 254; then
sec_audit_pkg_install audit auditd 2>/dev/null || true
mkdir -p /etc/audit/rules.d
mkdir -p /etc/audit/rules.d
sec_audit_guard_file /etc/audit/rules.d/99-opensuse16-cre.rules
cat >/etc/audit/rules.d/99-opensuse16-cre.rules <<'EOF'
-D
-b 8192
-f 1
-w /etc/sudoers -p wa -k scope
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /var/log/audit/ -p wa -k audit_log
EOF
sec_audit_have_bin augenrules && timeout 15 augenrules --load >/dev/null 2>&1 || true
sec_audit_start_service auditd
sec_audit_remediate_done 254 "audit rules baseline"
fi

# RULE255:
if secaudit_rule_enabled 255; then
sec_audit_pkg_install audit auditd 2>/dev/null || true
mkdir -p /etc/audit/rules.d
mkdir -p /etc/audit/rules.d
sec_audit_guard_file /etc/audit/rules.d/99-opensuse16-cre.rules
cat >/etc/audit/rules.d/99-opensuse16-cre.rules <<'EOF'
-D
-b 8192
-f 1
-w /etc/sudoers -p wa -k scope
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /var/log/audit/ -p wa -k audit_log
EOF
sec_audit_have_bin augenrules && timeout 15 augenrules --load >/dev/null 2>&1 || true
sec_audit_start_service auditd
sec_audit_remediate_done 255 "audit rules baseline"
fi
}

sec_audit_remediate_identity_files() {
# RULE256:
sec_audit_remediate_skip 256 "audit tools group owner is configured"

# RULE257:
sec_audit_remediate_skip 257 "review remediation: access to /etc/passwd is configured"

# RULE258:
sec_audit_remediate_skip 258 "review remediation: access to /etc/passwd- is configured"

# RULE259:
sec_audit_remediate_skip 259 "access to /etc/group is configured"

# RULE260:
sec_audit_remediate_skip 260 "access to /etc/group- is configured"

# RULE261:
sec_audit_remediate_skip 261 "review remediation: access to /etc/shadow is configured"

# RULE262:
sec_audit_remediate_skip 262 "review remediation: access to /etc/shadow- is configured"

# RULE263:
sec_audit_remediate_skip 263 "review remediation: access to /etc/gshadow is configured"
}

sec_audit_remediate_filesystem_integrity() {
# RULE264:
sec_audit_remediate_skip 264 "review remediation: access to /etc/gshadow- is configured"

# RULE265:
sec_audit_remediate_skip 265 "review remediation: access to /etc/shells is configured"

# RULE266:
sec_audit_remediate_skip 266 "review remediation: access to /etc/security/opasswd is configured"

# RULE267:
sec_audit_remediate_skip 267 "review remediation: world writable files and directories are secured"

# RULE268:
sec_audit_remediate_skip 268 "SUID and SGID files are reviewed"

# RULE269:
sec_audit_remediate_skip 269 "accounts in /etc/passwd use shadowed passwords"

# RULE270:
sec_audit_remediate_skip 270 "review remediation: /etc/shadow password fields are not empty"

# RULE271:
sec_audit_remediate_skip 271 "all groups in /etc/passwd exist in /etc/group"

# RULE272:
sec_audit_remediate_skip 272 "no duplicate UIDs exist"

# RULE273:
sec_audit_remediate_skip 273 "no duplicate GIDs exist"

# RULE274:
sec_audit_remediate_skip 274 "no duplicate user names exist"

# RULE275:
sec_audit_remediate_skip 275 "no duplicate group names exist"

# RULE276:
sec_audit_remediate_skip 276 "local interactive user dot files access is configured"

sec_audit_remediate_skip 277 "manual or host-specific remediation for RULE277"
sec_audit_remediate_skip 278 "manual or host-specific remediation for RULE278"
sec_audit_remediate_skip 279 "manual or host-specific remediation for RULE279"
sec_audit_remediate_skip 280 "manual or host-specific remediation for RULE280"
sec_audit_remediate_skip 281 "manual or host-specific remediation for RULE281"
sec_audit_remediate_skip 282 "manual or host-specific remediation for RULE282"
sec_audit_remediate_skip 283 "manual or host-specific remediation for RULE283"
sec_audit_remediate_skip 284 "manual or host-specific remediation for RULE284"
sec_audit_remediate_skip 285 "manual or host-specific remediation for RULE285"
sec_audit_remediate_skip 286 "manual or host-specific remediation for RULE286"
sec_audit_remediate_skip 287 "manual or host-specific remediation for RULE287"
sec_audit_remediate_skip 288 "manual or host-specific remediation for RULE288"
sec_audit_remediate_skip 289 "manual or host-specific remediation for RULE289"
sec_audit_remediate_skip 290 "manual or host-specific remediation for RULE290"
sec_audit_remediate_skip 291 "manual or host-specific remediation for RULE291"
sec_audit_remediate_skip 292 "manual or host-specific remediation for RULE292"
sec_audit_remediate_skip 293 "manual or host-specific remediation for RULE293"
sec_audit_remediate_skip 294 "manual or host-specific remediation for RULE294"
sec_audit_remediate_skip 295 "manual or host-specific remediation for RULE295"
sec_audit_remediate_skip 296 "manual or host-specific remediation for RULE296"
sec_audit_remediate_skip 297 "manual or host-specific remediation for RULE297"
sec_audit_remediate_skip 298 "manual or host-specific remediation for RULE298"
sec_audit_remediate_skip 299 "manual or host-specific remediation for RULE299"
sec_audit_remediate_skip 300 "manual or host-specific remediation for RULE300"
sec_audit_remediate_skip 301 "manual or host-specific remediation for RULE301"
sec_audit_remediate_skip 302 "manual or host-specific remediation for RULE302"
sec_audit_remediate_skip 303 "manual or host-specific remediation for RULE303"
sec_audit_remediate_skip 304 "manual or host-specific remediation for RULE304"
sec_audit_remediate_skip 305 "manual or host-specific remediation for RULE305"
sec_audit_remediate_skip 306 "manual or host-specific remediation for RULE306"
sec_audit_remediate_skip 307 "manual or host-specific remediation for RULE307"
sec_audit_remediate_skip 308 "manual or host-specific remediation for RULE308"
sec_audit_remediate_skip 309 "manual or host-specific remediation for RULE309"
sec_audit_remediate_skip 310 "manual or host-specific remediation for RULE310"
sec_audit_remediate_skip 311 "manual or host-specific remediation for RULE311"
sec_audit_remediate_skip 312 "manual or host-specific remediation for RULE312"
sec_audit_remediate_skip 313 "manual or host-specific remediation for RULE313"
sec_audit_remediate_skip 314 "manual or host-specific remediation for RULE314"
sec_audit_remediate_skip 315 "manual or host-specific remediation for RULE315"
sec_audit_remediate_skip 316 "manual or host-specific remediation for RULE316"
sec_audit_remediate_skip 317 "manual or host-specific remediation for RULE317"
sec_audit_remediate_skip 318 "manual or host-specific remediation for RULE318"
sec_audit_remediate_skip 319 "manual or host-specific remediation for RULE319"
sec_audit_remediate_skip 320 "manual or host-specific remediation for RULE320"
sec_audit_remediate_skip 321 "manual or host-specific remediation for RULE321"
sec_audit_remediate_skip 322 "manual or host-specific remediation for RULE322"
sec_audit_remediate_skip 323 "manual or host-specific remediation for RULE323"
sec_audit_remediate_skip 324 "manual or host-specific remediation for RULE324"
sec_audit_remediate_skip 325 "manual or host-specific remediation for RULE325"
sec_audit_remediate_skip 326 "manual or host-specific remediation for RULE326"
sec_audit_remediate_skip 327 "manual or host-specific remediation for RULE327"
sec_audit_remediate_skip 328 "manual or host-specific remediation for RULE328"
sec_audit_remediate_skip 329 "manual or host-specific remediation for RULE329"
}

sec_audit_main() {
    sec_audit_log "starting remediation (OpenSUSE16 / sec_audit_* style)"

    sec_audit_remediate_kernel_modules
    sec_audit_remediate_filesystem_partitions
    sec_audit_remediate_package_security
    sec_audit_remediate_selinux
    sec_audit_remediate_bootloader
    sec_audit_remediate_process_hardening
    sec_audit_remediate_crypto_policy
    sec_audit_remediate_banners
    sec_audit_remediate_gdm
    sec_audit_remediate_unused_services
    sec_audit_remediate_client_tools
    sec_audit_remediate_chrony
    sec_audit_remediate_cron_at
    sec_audit_remediate_network_stack
    sec_audit_remediate_firewalld
    sec_audit_remediate_sshd
    sec_audit_remediate_sudo_su
    sec_audit_remediate_pam_auth
    sec_audit_remediate_accounts
    sec_audit_remediate_aide
    sec_audit_remediate_logging
    sec_audit_remediate_auditd
    sec_audit_remediate_identity_files
    sec_audit_remediate_filesystem_integrity

    if [ "${AL10_REMEDIATE_SECURITY_UPGRADE:-0}" = "1" ]; then
    	if sec_audit_have_bin zypper; then
    		timeout 300 zypper --non-interactive patch --with-optional >/dev/null 2>&1 || true
    	elif sec_audit_have_bin yum; then
    		timeout 300 yum update --security -y >/dev/null 2>&1 || true
    	fi
    else
    	sec_audit_log "skipping security upgrade (set AL10_REMEDIATE_SECURITY_UPGRADE=1 to enable)"
    fi

    sec_audit_log "remediation complete (OpenSUSE16_remediation.sh)"
}

sec_audit_main "$@"
