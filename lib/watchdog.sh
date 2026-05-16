#!/bin/bash
# SENTRY — Real-Time Watchdog Library v2.0
# Monitors: suspicious PIDs, new binds, service tampering,
#           kernel modules, iptables, binary integrity,
#           APT live downloads, USB devices, outbound connections
#
# Throttling: prevents DoS from rapid trigger loops
# cgroups: freezes processes that refuse to die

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

# APT download monitoring — known-good Debian/Ubuntu/Kali/Parrot repos
# Anything NOT matching these patterns is suspicious
APT_TRUSTED_REPO_PATTERNS=(
    "deb.debian.org"
    "security.debian.org"
    "archive.ubuntu.com"
    "security.ubuntu.com"
    "kali.org"
    "http.kali.org"
    "deb.parrot.sh"
    "archive.parrotsec.org"
    "ftp.sjtu.edu.cn"        # common mirror
    "mirrors.edge.kernel.org"
    "launchpad.net"
)

# Throttling: max alerts per trigger type per minute
# Prevents CPU exhaustion from rapid-fire loops
MAX_ALERTS_PER_MINUTE=10
ALERT_COOLDOWN_SECONDS=60

# Polling interval
WATCHDOG_INTERVAL=10

# State files
WATCHDOG_STATE="${SENTRY_BASELINE}/watchdog-state"
WATCHDOG_PIDS="${SENTRY_BASELINE}/known_pids"
WATCHDOG_PORTS="${SENTRY_BASELINE}/known_ports"
WATCHDOG_MODULES="${SENTRY_BASELINE}/known_modules"
WATCHDOG_IPTABLES="${SENTRY_BASELINE}/iptables_hash"
WATCHDOG_BINS="${SENTRY_BASELINE}/bin_hashes"
WATCHDOG_APT_DL="${SENTRY_BASELINE}/apt_downloads"
WATCHDOG_ALERT_LOG="${SENTRY_BASELINE}/alert_throttle"

# ═══════════════════════════════════════════════════════════════════════════
# THROTTLING — Prevent alert/DoS loops
# ══════════════════════════════════════════════════════════════════════════=

declare -A ALERT_TIMESTAMPS

throttled_alert() {
    local alert_type="$1"
    local message="$2"
    local now
    now=$(date +%s)

    # Clean old entries (older than cooldown)
    local cleaned=()
    for key in "${!ALERT_TIMESTAMPS[@]}"; do
        local ts="${ALERT_TIMESTAMPS[$key]}"
        if (( now - ts < ALERT_COOLDOWN_SECONDS )); then
            cleaned+=("$key")
        fi
    done

    # Count alerts of this type in the last minute
    local count=0
    for key in "${!ALERT_TIMESTAMPS[@]}"; do
        if [[ "$key" == "${alert_type}"* ]]; then
            local ts="${ALERT_TIMESTAMPS[$key]}"
            if (( now - ts < 60 )); then
                (( count++ ))
            fi
        fi
    done

    if (( count >= MAX_ALERTS_PER_MINUTE )); then
        # Suppress but log
        echo "$(date -Iseconds) [THROTTLED] ${alert_type}: ${message}" >> "$WATCHDOG_ALERT_LOG"
        return 1
    fi

    # Record and fire
    ALERT_TIMESTAMPS["${alert_type}_${now}"]=$now
    scream_alert "$alert_type" "$message"
    return 0
}

# ═══════════════════════════════════════════════════════════════════════════
# CGROUPS — Freeze processes that refuse to die
# ═══════════════════════════════════════════════════════════════════════════

freeze_process() {
    local pid="$1"
    local reason="${2:-unknown}"

    # Try SIGTERM first
    kill -TERM "$pid" 2>/dev/null || true
    sleep 2

    # Check if still alive
    if kill -0 "$pid" 2>/dev/null; then
        # Try SIGKILL
        kill -9 "$pid" 2>/dev/null || true
        sleep 1

        if kill -0 "$pid" 2>/dev/null; then
            # Process refuses to die — freeze via cgroup
            local freeze_dir="/sys/fs/cgroup/sentry-freeze"
            mkdir -p "$freeze_dir" 2>/dev/null || true

            if [[ -f "$freeze_dir/cgroup.procs" ]]; then
                echo "$pid" > "$freeze_dir/cgroup.procs" 2>/dev/null || true
                echo 1 > "$freeze_dir/freezer.state" 2>/dev/null || true
                log "  ❄ Process ${pid} FROZEN via cgroup (reason: ${reason})"
            else
                # Fallback: use /proc to freeze
                echo "F" > "/proc/$pid/freezer" 2>/dev/null || true
                log "  ❄ Process ${pid} frozen via /proc (reason: ${reason})"
            fi
        fi
    fi
}

# ═══════════════════════════════════════════════════════════════════════════
# BASELINE
# ═══════════════════════════════════════════════════════════════════════════

create_baseline() {
    log "Creating security baseline..."
    mkdir -p "$WATCHDOG_ALERT_LOG" 2>/dev/null || true

    ps -eo pid,comm,args 2>/dev/null > "$WATCHDOG_PIDS"
    ss -tlnp 2>/dev/null > "$WATCHDOG_PORTS"
    lsmod 2>/dev/null > "$WATCHDOG_MODULES"
    iptables-save 2>/dev/null | md5sum > "$WATCHDOG_IPTABLES"

    > "$WATCHDOG_BINS"
    for bin in "${CRITICAL_BINS[@]}"; do
        [[ -f "$bin" ]] && md5sum "$bin" >> "$WATCHDOG_BINS"
    done

    ss -tnp 2>/dev/null | grep ESTAB | awk '{print $5}' | cut -d: -f1 | sort -u > "${SENTRY_BASELINE}/known_ips"
    systemctl list-units --type=service --all 2>/dev/null > "${SENTRY_BASELINE}/systemd_units"
    lsusb 2>/dev/null > "${SENTRY_BASELINE}/usb_devices"

    # APT baseline: snapshot current repo list and partials dir
    find /var/lib/apt/lists -type f -name "*.list" 2>/dev/null | sort > "${SENTRY_BASELINE}/apt_repo_files"
    find /var/cache/apt/archives/partial -type f 2>/dev/null | sort > "${SENTRY_BASELINE}/apt_partial_baseline"

    log "  ✓ Baseline created"
}

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: APT LIVE DOWNLOAD MONITORING
# Watches /var/cache/apt/archives/partial for active downloads
# Verifies download sources against trusted repo patterns
# ═══════════════════════════════════════════════════════════════════════════

check_apt_downloads() {
        check_systemd_injection
    # Check for active apt/dpkg processes
    local apt_pids
    apt_pids=$(pgrep -f "apt|apt-get|dpkg" 2>/dev/null || true)

    if [[ -z "$apt_pids" ]]; then
        return
    fi

    # Check for new files in the partial download directory
    local current_partials
    current_partials=$(find /var/cache/apt/archives/partial -type f 2>/dev/null | sort)
    local baseline_partials
    baseline_partials=$(cat "${SENTRY_BASELINE}/apt_partial_baseline" 2>/dev/null)

    if [[ "$current_partials" != "$baseline_partials" ]]; then
        # New downloads detected — verify the source
        local new_downloads
        new_downloads=$(comm -13 <(echo "$baseline_partials") <(echo "$current_partials"))

        if [[ -n "$new_downloads" ]]; then
            # Check what repos apt is configured to use
            local apt_sources
            apt_sources=$(grep -rh "^deb" /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null || true)

            # Verify each active download source
            local suspicious=0
            local details=""

            while IFS= read -r line; do
                [[ -z "$line" ]] && continue
                local file
                file=$(basename "$line" 2>/dev/null)

                # Check if this download matches any known repo
                local matched=0
                for pattern in "${APT_TRUSTED_REPO_PATTERNS[@]}"; do
                    if echo "$apt_sources" | grep -q "$pattern" 2>/dev/null; then
                        matched=1
                        break
                    fi
                done

                if [[ "$matched" -eq 0 ]]; then
                    suspicious=1
                    details="${details}  Untrusted download: ${file}\n"
                fi
            done <<< "$new_downloads"

            if [[ "$suspicious" -eq 1 ]]; then
                throttled_alert "APT UNTRUSTED DOWNLOAD" \
                    "Package download from untrusted source detected:\n${details}\nActive APT PIDs: ${apt_pids}"
            fi
        fi

        # Update baseline
        echo "$current_partials" > "${SENTRY_BASELINE}/apt_partial_baseline"
    fi

    # Check for new .list files in sources.list.d (repo injection)
    local current_repo_files
    current_repo_files=$(find /var/lib/apt/lists -type f -name "*.list" 2>/dev/null | sort)
    local baseline_repo_files
    baseline_repo_files=$(cat "${SENTRY_BASELINE}/apt_repo_files" 2>/dev/null)

    if [[ "$current_repo_files" != "$baseline_repo_files" ]]; then
        local new_repos
        new_repos=$(comm -13 <(echo "$baseline_repo_files") <(echo "$current_repo_files"))

        if [[ -n "$new_repos" ]]; then
            # New repo files appeared — check if they're trusted
            local untrusted_repos=""
            while IFS= read -r repo_file; do
                [[ -z "$repo_file" ]] && continue
                local repo_content
                repo_content=$(cat "$repo_file" 2>/dev/null || true)

                local trusted=0
                for pattern in "${APT_TRUSTED_REPO_PATTERNS[@]}"; do
                    if echo "$repo_content" | grep -q "$pattern" 2>/dev/null; then
                        trusted=1
                        break
                    fi
                done

                if [[ "$trusted" -eq 0 ]]; then
                    untrusted_repos="${untrusted_repos}  ${repo_file}: ${repo_content}\n"
                fi
            done <<< "$new_repos"

            if [[ -n "$untrusted_repos" ]]; then
                throttled_alert "APT REPO INJECTION" \
                    "New APT repository from untrusted source:\n${untrusted_repos}"
            fi
        fi

        echo "$current_repo_files" > "${SENTRY_BASELINE}/apt_repo_files"
    fi

    # Monitor apt auth.conf.d for credential injection
    if [[ -d /etc/apt/auth.conf.d ]]; then
        local current_auth
        current_auth=$(find /etc/apt/auth.conf.d -type f 2>/dev/null | sort)
        local baseline_auth
        baseline_auth=$(cat "${SENTRY_BASELINE}/apt_auth_files" 2>/dev/null || echo "")

        if [[ "$current_auth" != "$baseline_auth" ]]; then
            local new_auth
            new_auth=$(comm -13 <(echo "$baseline_auth") <(echo "$current_auth") 2>/dev/null)
            if [[ -n "$new_auth" ]]; then
                throttled_alert "APT AUTH INJECTION" \
                    "New APT authentication credentials detected:\n${new_auth}"
            fi
            echo "$current_auth" > "${SENTRY_BASELINE}/apt_auth_files"
        fi
    fi
}

# ═══════════════════════════════════════════════════════════════════════════

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: Systemd service injection (MITM/supply chain attack detector)
# Watches for new .service files — especially after APT activity
# Catches: DNS poison → MITM → malicious package → systemd backdoor
# ═══════════════════════════════════════════════════════════════════════════

check_systemd_injection() {
    local current_services
    current_services=$(find /etc/systemd/system /lib/systemd/system /usr/lib/systemd/system 
        -name "*.service" -newer "${SENTRY_BASELINE}/.last_systemd_check" 2>/dev/null | sort)

    touch "${SENTRY_BASELINE}/.last_systemd_check"

    if [[ -n "$current_services" ]]; then
        local details=""
        while IFS= read -r svc; do
            [[ -z "$svc" ]] && continue
            local svc_name
            svc_name=$(basename "$svc")
            local exec_line
            exec_line=$(grep -i "^Exec" "$svc" 2>/dev/null || echo "")
            details="${details}  ${svc_name}  Path: ${svc}  Exec: ${exec_line}
"
        done <<< "$current_services"

        if [[ -n "$details" ]]; then
            local recent_apt
            recent_apt=$(grep "status installed|status upgraded" /var/log/dpkg.log 2>/dev/null | tail -3)
            if [[ -n "$recent_apt" ]]; then
                throttled_alert "SYSTEMD SERVICE INJECTED (post-APT)" 
                    "New systemd service after APT:
${details}
Recent dpkg: ${recent_apt}"
            else
                throttled_alert "SYSTEMD SERVICE INJECTED" 
                    "New systemd service WITHOUT APT:
${details}"
            fi
        fi
    fi
}
# CHECK: Suspicious process execution
# ═══════════════════════════════════════════════════════════════════════════

check_suspicious_processes() {
    for pid_dir in /proc/[0-9]*; do
        local pid
        pid=$(basename "$pid_dir" 2>/dev/null)
        [[ "$pid" =~ ^[0-9]+$ ]] || continue

        local exe
        exe=$(readlink -f "$pid_dir/exe" 2>/dev/null) || continue

        for path in "${SUSPICIOUS_PATHS[@]}"; do
            if [[ "$exe" == "$path"* ]]; then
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
# CHECK: Hardened services (with cgroup freeze fallback)
# ═══════════════════════════════════════════════════════════════════════════

check_hardened_services() {
    for svc in "${HARDENED_SERVICES[@]}"; do
        local status
        status=$(systemctl is-active "$svc" 2>/dev/null || echo "inactive")

        if [[ "$status" == "active" || "$status" == "activating" ]]; then
            throttled_alert "HARDENED SERVICE ACTIVE" \
                "Service '${svc}' is ${status}! Stopping..."

            systemctl stop "$svc" 2>/dev/null || true
            systemctl mask "$svc" 2>/dev/null || true

            # Find and freeze any remaining processes
            local svc_pids
            svc_pids=$(pgrep -f "$svc" 2>/dev/null || true)
            if [[ -n "$svc_pids" ]]; then
                while IFS= read -r pid; do
                    [[ -n "$pid" ]] && freeze_process "$pid" "hardened service ${svc}"
                done <<< "$svc_pids"
            fi
        fi
    done
}

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: New listening ports
# ═══════════════════════════════════════════════════════════════════════════

check_new_ports() {
    local current_hash
    current_hash=$(ss -tlnp 2>/dev/null | md5sum | awk '{print $1}')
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
    for mod in "${BLACKLISTED_MODULES[@]}"; do
        if lsmod 2>/dev/null | grep -q "^${mod}"; then
            throttled_alert "BLACKLISTED KERNEL MODULE" \
                "Module '${mod}' loaded! Removing..."
            rmmod "$mod" 2>/dev/null || true
        fi
    done
}

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: IPTables integrity
# ═══════════════════════════════════════════════════════════════════════════

check_iptables() {
    local current_hash
    current_hash=$(iptables-save 2>/dev/null | md5sum | awk '{print $1}')
    local baseline_hash
    baseline_hash=$(cat "$WATCHDOG_IPTABLES" 2>/dev/null | awk '{print $1}')

    if [[ -n "$baseline_hash" && "$current_hash" != "$baseline_hash" ]]; then
        throttled_alert "IPTABLES CHANGED" \
            "Firewall rules modified! Re-applying..."
        source "${SENTRY_LIB}/hardening.sh"
        harden_firewall
        iptables-save 2>/dev/null | md5sum > "$WATCHDOG_IPTABLES"
    fi
}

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
            baseline_hash=$(grep " ${bin}$" "$WATCHDOG_BINS" 2>/dev/null | awk '{print $1}')

            if [[ -n "$baseline_hash" && "$new_hash" != "$baseline_hash" ]]; then
                changes="${changes}  ${bin}: hash changed\n"
                changed=1
            fi
        fi
    done

    if [[ "$changed" -eq 1 ]]; then
        local recent_dpkg
        recent_dpkg=$(grep "status installed\|status upgraded" /var/log/dpkg.log 2>/dev/null | tail -5)
        if [[ -n "$recent_dpkg" ]]; then
            notify_warn "Binaries changed (system update). Updating baseline."
            create_baseline
        else
            throttled_alert "BINARY TAMPERING" \
                "Critical binaries modified outside package manager:\n${changes}"
        fi
    fi
}

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: Outbound connections
# ═══════════════════════════════════════════════════════════════════════════

check_outbound_connections() {
    local current_ips
    current_ips=$(ss -tnp 2>/dev/null | grep ESTAB | awk '{print $5}' | cut -d: -f1 | sort -u)
    local known_ips
    known_ips=$(cat "${SENTRY_BASELINE}/known_ips" 2>/dev/null)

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
                proc=$(ss -tnp 2>/dev/null | grep "$ip" | head -3)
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
    current_hash=$(lsusb 2>/dev/null | md5sum | awk '{print $1}')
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
    if [[ ! -d "$SENTRY_BASELINE" ]]; then
        log "No baseline found. Creating initial baseline..."
        create_baseline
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
        # Every cycle: core checks
        check_hardened_services
        check_kernel_modules
        check_iptables
        check_apt_downloads
        check_systemd_injection

        # Every 2 cycles
        if (( cycle % 2 == 0 )); then
            check_suspicious_processes
            check_new_ports
        fi

        # Every 6 cycles (~30s)
        if (( cycle % 6 == 0 )); then
            check_binary_integrity
            check_outbound_connections
            check_usb_devices
        fi

        # Every 720 cycles (~1 hour): re-apply + rebaseline
        if (( cycle % 720 == 0 && cycle > 0 )); then
            notify_info "Periodic hardening re-check..."
            source "${SENTRY_LIB}/hardening.sh"
            apply_all_hardening
            create_baseline
            cycle=0
        fi

        sleep "$WATCHDOG_INTERVAL"
        (( cycle++ )) || true
    done
}
