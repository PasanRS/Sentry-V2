#!/bin/bash
# SENTRY — Real-Time Watchdog Library v2.0
# Monitors: suspicious PIDs, new binds, service tampering,
#           kernel modules, iptables, binary integrity,
#           APT and systemd configuration, USB devices, outbound connections
#
# Throttling: prevents DoS from rapid trigger loops

# ═══════════════════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════════

SUSPICIOUS_PATHS=(
    "/tmp" "/dev/shm" "/var/tmp" "/run/shm" "/var/run" "/boot"
)

HARDENED_SERVICES=(
    "bluetooth" "avahi-daemon" "cups-browsed"
    "smbd" "nmbd" "samba" "hostapd" "ipp-usb"
)

BLACKLISTED_MODULES=(
    "bluetooth" "btusb" "bnep" "rfcomm" "hidp" "usb_storage"
)

CRITICAL_BINS=(
    "/usr/sbin/sshd" "/usr/bin/sudo" "/sbin/iptables"
    "/usr/bin/passwd" "/usr/bin/su" "/bin/bash" "/usr/bin/ssh"
    "/usr/bin/dpkg" "/usr/bin/apt" "/usr/bin/apt-get"
    "/usr/bin/wget" "/usr/bin/curl"
)

# Throttling: max alerts per trigger type per minute
# Prevents CPU exhaustion from rapid-fire loops
MAX_ALERTS_PER_MINUTE=10
ALERT_COOLDOWN_SECONDS=60

# Polling interval
WATCHDOG_INTERVAL=10

# State files
WATCHDOG_PIDS="${SENTRY_BASELINE}/known_pids"
WATCHDOG_PORTS="${SENTRY_BASELINE}/known_ports"
WATCHDOG_MODULES="${SENTRY_BASELINE}/known_modules"
WATCHDOG_IPTABLES="${SENTRY_BASELINE}/iptables_rules_sha256"
WATCHDOG_BINS="${SENTRY_BASELINE}/bin_hashes"

# ═══════════════════════════════════════════════════════════════════════════
# THROTTLING — Prevent alert/DoS loops
# ══════════════════════════════════════════════════════════════════════════=

declare -A ALERT_TIMESTAMPS

throttled_alert() {
    local alert_type="$1"
    local message="$2"
    local now
    now=$(date +%s)

    # Count this alert type and discard expired entries.
    local count=0 sequence=0 key
    for key in "${!ALERT_TIMESTAMPS[@]}"; do
        if (( now - ALERT_TIMESTAMPS[$key] >= ALERT_COOLDOWN_SECONDS )); then
            unset 'ALERT_TIMESTAMPS[$key]'
        elif [[ "$key" == "${alert_type}:"* ]]; then
            (( ++count ))
        fi
    done

    if (( count >= MAX_ALERTS_PER_MINUTE )); then
        return 0
    fi
    while [[ -v ALERT_TIMESTAMPS["${alert_type}:${now}:${sequence}"] ]]; do
        (( ++sequence ))
    done

    # Record and fire.
    ALERT_TIMESTAMPS["${alert_type}:${now}:${sequence}"]=$now
    scream_alert "$alert_type" "$message"
    return 0
}

# ═══════════════════════════════════════════════════════════════════════════
# BASELINE
# ═══════════════════════════════════════════════════════════════════════════

create_baseline() {
    log "Creating security baseline..."
    install -d -m 0700 "$SENTRY_BASELINE"

    ps -eo pid,comm,args 2>/dev/null > "$WATCHDOG_PIDS"
    ss -tlnp 2>/dev/null > "$WATCHDOG_PORTS"
    lsmod 2>/dev/null > "$WATCHDOG_MODULES"
    if [[ "${WATCH_IPTABLES:-yes}" == yes ]]; then snapshot_integrity iptables; fi

    > "$WATCHDOG_BINS"
    for bin in "${CRITICAL_BINS[@]}"; do
        [[ -f "$bin" ]] && md5sum "$bin" >> "$WATCHDOG_BINS"
    done

    ss -tnp 2>/dev/null | awk '$1 == "ESTAB" {print $5}' | cut -d: -f1 | sort -u > "${SENTRY_BASELINE}/known_ips"
    systemctl list-units --type=service --all 2>/dev/null > "${SENTRY_BASELINE}/systemd_units"
    lsusb 2>/dev/null > "${SENTRY_BASELINE}/usb_devices"

    if [[ "${WATCH_APT:-yes}" == yes && -d /etc/apt ]]; then
        snapshot_integrity apt
    fi
    if [[ "${WATCH_SYSTEMD:-yes}" == yes ]]; then
        snapshot_integrity systemd
    fi

    log "  ✓ Baseline created"
}

ensure_baseline() {
    if [[ ! -f "$WATCHDOG_BINS" ]]; then
        create_baseline
    fi
}

integrity_manifest() (
    set -o pipefail
    shopt -s nullglob
    local path
    case "$1" in
        iptables)
            iptables-save | sed '/^#/d' | sha256sum
            ;;
        apt)
            local apt_dir="${2:-/etc/apt}"
            for path in "$apt_dir/sources.list" "$apt_dir/auth.conf" \
                "$apt_dir"/sources.list.d/*.list "$apt_dir"/sources.list.d/*.sources \
                "$apt_dir"/auth.conf.d/*.conf; do
                [[ -f "$path" ]] || continue
                sha256sum -- "$path" || return 1
            done
            ;;
        systemd)
            shift
            if (( $# == 0 )); then
                set -- /etc/systemd/system /run/systemd/system /usr/lib/systemd/system
            fi
            local dirs=()
            for path in "$@"; do
                [[ -d "$path" ]] && dirs+=("$path")
            done
            (( ${#dirs[@]} > 0 )) || return 0
            find "${dirs[@]}" \( -type f -o -xtype f \) \
                \( -name '*.service' -o -path '*.service.d/*.conf' \) -print0 |
                LC_ALL=C sort -zu | xargs -0 -r sha256sum --
            ;;
        *) return 2 ;;
    esac
)

snapshot_integrity() {
    local kind="$1"
    local baseline="$SENTRY_BASELINE/${kind}_integrity"
    if [[ "$kind" == iptables ]]; then baseline="$WATCHDOG_IPTABLES"; fi
    local temporary
    temporary=$(mktemp "$SENTRY_BASELINE/.${kind}.XXXXXX") || return 1
    if integrity_manifest "$@" > "$temporary"; then
        mv -f -- "$temporary" "$baseline"
    else
        rm -f -- "$temporary"
        return 1
    fi
}

check_integrity() {
    local kind="$1"
    local baseline="$SENTRY_BASELINE/${kind}_integrity"
    if [[ "$kind" == iptables ]]; then baseline="$WATCHDOG_IPTABLES"; fi
    local current
    if [[ ! -f "$baseline" ]]; then
        if snapshot_integrity "$@"; then
            log "Initialized ${kind} integrity baseline from current files."
        else
            throttled_alert "INTEGRITY CHECK FAILED" "Could not record ${kind} files."
        fi
        return 0
    fi
    if ! current=$(integrity_manifest "$@"); then
        throttled_alert "INTEGRITY CHECK FAILED" "Could not read all ${kind} files."
        return 0
    fi
    if [[ "$current" != "$(cat -- "$baseline")" ]]; then
        throttled_alert "${kind^^} CONFIGURATION CHANGED" \
            "Files were added, removed or modified since the approved baseline."
    fi
}

# ═══════════════════════════════════════════════════════════════════════════

# CHECK: Suspicious process execution
# ═══════════════════════════════════════════════════════════════════════════

check_suspicious_processes() {
    for pid_dir in /proc/[0-9]*; do
        local pid
        pid=$(basename "$pid_dir" 2>/dev/null)
        [[ "$pid" =~ ^[0-9]+$ ]] || continue

        local exe
        exe=$(readlink "$pid_dir/exe" 2>/dev/null) || continue

        for path in "${SUSPICIOUS_PATHS[@]}"; do
            if [[ "$exe" == "$path/"* ]]; then
                local comm
                comm=$(ps -p "$pid" -o comm= 2>/dev/null || echo "unknown")

                case "$comm" in
                    bash|sh|zsh|python*|perl|node|systemd|sshd|cron|cat|grep|awk|sed) continue ;;
                esac

                throttled_alert "SUSPICIOUS PROCESS" \
                    "PID=${pid} COMM=${comm} EXE=${exe}"
            fi
        done
    done
}

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: Hardened services
# ═══════════════════════════════════════════════════════════════════════════

check_hardened_services() {
    local svc
    for svc in "${HARDENED_SERVICES[@]}"; do
        case "$svc" in
            bluetooth) [[ "${HARDEN_BLUETOOTH:-yes}" == yes ]] || continue ;;
            hostapd) [[ "${HARDEN_HOSTAPD:-yes}" == yes ]] || continue ;;
            ipp-usb) [[ "${HARDEN_USB:-yes}" == yes || "${HARDEN_DISCOVERY:-yes}" == yes ]] || continue ;;
            *) [[ "${HARDEN_DISCOVERY:-yes}" == yes ]] || continue ;;
        esac
        local status
        status=$(systemctl is-active "$svc" 2>/dev/null || echo "inactive")

        if [[ "$status" == "active" || "$status" == "activating" ]]; then
            throttled_alert "HARDENED SERVICE ACTIVE" \
                "Service '${svc}' is ${status}! Stopping..."

            systemctl stop "$svc" 2>/dev/null || true
            systemctl mask "$svc" 2>/dev/null || true
        fi
    done
}

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: New listening ports
# ═══════════════════════════════════════════════════════════════════════════

check_new_ports() {
    local current_hash
    current_hash=$(ss -tlnp 2>/dev/null | md5sum | awk '{print $1}') || return 0
    local baseline_hash
    baseline_hash=$(cat "$WATCHDOG_PORTS" 2>/dev/null | md5sum | awk '{print $1}')

    if [[ "$current_hash" != "$baseline_hash" ]]; then
        local new_ports
        new_ports=$(comm -13 <(ss -tlnp 2>/dev/null | sort) <(cat "$WATCHDOG_PORTS" 2>/dev/null | sort))

        if [[ -n "$new_ports" ]]; then
            local suspicious
            suspicious=$(echo "$new_ports" | grep -vE "sshd|cron|systemd|NetworkManager|dbus" || true)
            if [[ -n "$suspicious" ]]; then
                throttled_alert "NEW LISTENING PORT" \
                    "Unexpected port opened:\n${suspicious}"
            fi
        fi
        ss -tlnp 2>/dev/null > "$WATCHDOG_PORTS"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: Blacklisted kernel modules
# ═══════════════════════════════════════════════════════════════════════════

check_kernel_modules() {
    local mod
    for mod in "${BLACKLISTED_MODULES[@]}"; do
        if [[ "$mod" == usb_storage ]]; then
            [[ "${HARDEN_USB:-yes}" == yes ]] || continue
        else
            [[ "${HARDEN_BLUETOOTH:-yes}" == yes ]] || continue
        fi
        if [[ -d "/sys/module/$mod" ]]; then
            throttled_alert "BLACKLISTED KERNEL MODULE" \
                "Module '${mod}' loaded! Removing..."
            rmmod "$mod" 2>/dev/null || true
        fi
    done
}

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: IPTables integrity
# ═══════════════════════════════════════════════════════════════════════════

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: Binary integrity
# ═══════════════════════════════════════════════════════════════════════════

check_binary_integrity() {
    local changed=0
    local changes=""

    for bin in "${CRITICAL_BINS[@]}"; do
        if [[ -f "$bin" ]]; then
            local new_hash
            new_hash=$(md5sum "$bin" 2>/dev/null | awk '{print $1}')
            local baseline_hash
            baseline_hash=$(awk -v file="$bin" '$2 == file {print $1}' "$WATCHDOG_BINS")

            if [[ -n "$baseline_hash" && "$new_hash" != "$baseline_hash" ]]; then
                changes="${changes}  ${bin}: hash changed\n"
                changed=1
            fi
        fi
    done

    if [[ "$changed" -eq 1 ]]; then
        throttled_alert "BINARY INTEGRITY CHANGED" \
            "Critical binaries differ from the approved baseline:\n${changes}"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: Outbound connections
# ═══════════════════════════════════════════════════════════════════════════

check_outbound_connections() {
    local current_ips
    current_ips=$(ss -tnp 2>/dev/null | awk '$1 == "ESTAB" {print $5}' | cut -d: -f1 | sort -u)
    local known_ips
    known_ips=$(cat "${SENTRY_BASELINE}/known_ips" 2>/dev/null || true)

    if [[ -z "$known_ips" ]]; then
        echo "$current_ips" > "${SENTRY_BASELINE}/known_ips"
        return
    fi

    local new_ips
    new_ips=$(comm -13 <(echo "$known_ips" | sort) <(echo "$current_ips" | sort))

    if [[ -n "$new_ips" ]]; then
        local suspicious
        suspicious=$(echo "$new_ips" | grep -vE "^(127\.|10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)" | grep -vE "^$" || true)

        if [[ -n "$suspicious" ]]; then
            local details=""
            while IFS= read -r ip; do
                local proc
                proc=$(ss -tnp 2>/dev/null | awk -v ip="$ip" 'index($5, ip ":") == 1 && ++matches <= 3')
                details="${details}  ${ip}: ${proc}\n"
            done <<< "$suspicious"
            throttled_alert "NEW OUTBOUND CONNECTION" \
                "New external connection(s):\n${details}"
        fi

        sort -u <(echo "$known_ips") <(echo "$current_ips") > "${SENTRY_BASELINE}/known_ips"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: USB devices
# ═══════════════════════════════════════════════════════════════════════════

check_usb_devices() {
    local current_hash
    current_hash=$(lsusb 2>/dev/null | md5sum | awk '{print $1}') || return 0
    local baseline_hash
    baseline_hash=$(cat "${SENTRY_BASELINE}/usb_devices" 2>/dev/null | md5sum | awk '{print $1}')

    if [[ -n "$baseline_hash" && "$current_hash" != "$baseline_hash" ]]; then
        local new_devs
        new_devs=$(comm -13 <(lsusb 2>/dev/null | sort) <(cat "${SENTRY_BASELINE}/usb_devices" 2>/dev/null | sort))
        if [[ -n "$new_devs" ]]; then
            throttled_alert "USB DEVICE INSERTED" \
                "New USB device:\n${new_devs}"
        fi
    fi
    lsusb 2>/dev/null > "${SENTRY_BASELINE}/usb_devices"
}

# ═══════════════════════════════════════════════════════════════════════════
# WATCHDOG MAIN LOOP
# ═══════════════════════════════════════════════════════════════════════════

watchdog_loop() {
    install -d -m 0700 "$SENTRY_BASELINE"
    local watch_lock
    exec {watch_lock}>"$SENTRY_BASELINE/watch.lock"
    if ! flock -n "$watch_lock"; then
        warn "A Sentry watchdog is already running."
        return 1
    fi
    ensure_baseline
    if ! [[ "$WATCHDOG_INTERVAL" =~ ^[1-9][0-9]*$ && "$MAX_ALERTS_PER_MINUTE" =~ ^[1-9][0-9]*$ ]]; then
        warn "Watchdog interval and alert limit must be positive integers."
        return 1
    fi

    log "══════════════════════════════════════════════════════════════"
    log "  SENTRY WATCHDOG v2.0 ACTIVE"
    log "  Polling: ${WATCHDOG_INTERVAL}s | Throttle: ${MAX_ALERTS_PER_MINUTE}/min"
    log "  Ctrl+C to stop"
    log "══════════════════════════════════════════════════════════════"
    echo ""

    notify_info "Watchdog started — monitoring active"

    local cycle=0

    while true; do
        if [[ "${WATCH_SERVICES:-yes}" == yes ]]; then check_hardened_services; fi
        if [[ "${WATCH_MODULES:-yes}" == yes ]]; then check_kernel_modules; fi
        if [[ "${WATCH_IPTABLES:-yes}" == yes ]]; then check_integrity iptables; fi

        if (( cycle % 2 == 0 )); then
            if [[ "${WATCH_PROCESSES:-yes}" == yes ]]; then check_suspicious_processes; fi
            if [[ "${WATCH_PORTS:-yes}" == yes ]]; then check_new_ports; fi
        fi

        if (( cycle % 6 == 0 )); then
            if [[ "${WATCH_BINS:-yes}" == yes ]]; then check_binary_integrity; fi
            if [[ "${WATCH_OUTBOUND:-yes}" == yes ]]; then check_outbound_connections; fi
            if [[ "${WATCH_USB:-yes}" == yes ]]; then check_usb_devices; fi
            if [[ "${WATCH_APT:-yes}" == yes && -d /etc/apt ]]; then check_integrity apt; fi
            if [[ "${WATCH_SYSTEMD:-yes}" == yes ]]; then check_integrity systemd; fi
        fi

        sleep "$WATCHDOG_INTERVAL"
        (( cycle++ )) || true
    done
}
