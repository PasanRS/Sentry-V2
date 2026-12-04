#!/bin/bash
# ╔═══════════════════════════════════════════════════════════════════════════╗
# ║                                                                           ║
# ║   ███████╗███████╗███╗   ██╗████████╗██████╗ ██╗   ██╗                   ║
# ║   ██╔════╝██╔════╝████╗  ██║╚══██╔══╝██╔══██╗╚██╗ ██╔╝                   ║
# ║   ███████╗█████╗  ██╔██╗ ██║   ██║   ██████╔╝ ╚████╔╝                    ║
# ║   ╚════██║██╔══╝  ██║╚██╗██║   ██║   ██╔══██╗  ╚██╔╝                     ║
# ║   ███████║███████╗██║ ╚████║   ██║   ██║  ██║   ██║                      ║
# ║   ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝  ╚═╝   ╚═╝                      ║
# ║                                                                           ║
# ╠═══════════════════════════════════════════════════════════════════════════╣
# ║  SENTRY — Linux Hardening & Real-Time Monitoring Suite                  ║
# ║  Authors: 🔥 Ash 🜂  +  🎯 Pasan Senanayake                             ║
# ║  Version: 2.0.3  |  License: MIT                                         ║
# ╚═══════════════════════════════════════════════════════════════════════════╝

set -euo pipefail

# ═══════════════════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════════

readonly SENTRY_VERSION="2.0.3"
readonly SENTRY_NAME="Sentry"
readonly SENTRY_DIR="/opt/sentry"
readonly SENTRY_LIB="${SENTRY_DIR}/lib"
readonly SENTRY_CONFIG="${SENTRY_DIR}/sentry.conf"
readonly SENTRY_BASELINE="${SENTRY_DIR}/.baseline"
readonly SENTRY_STATE="/var/lib/sentry"
readonly SENTRY_ORIGINAL="${SENTRY_STATE}/.pre-install"
readonly SENTRY_FIREWALL_APPROVED="${SENTRY_STATE}/firewall-approved.nft"
readonly SENTRY_FIREWALL_LOCK="${SENTRY_STATE}/firewall.lock"
readonly SENTRY_FIREWALL_PAUSED="/run/sentry/firewall-paused"
readonly SCRIPT_DIR="$(dirname "$(readlink -f -- "${BASH_SOURCE[0]}")")"

# Default log locations (overridable via sentry.conf)
SENTRY_LOG="/var/log/sentry.log"
SENTRY_ALERT_LOG="/var/log/sentry-alerts.log"

# Installed entry points resolve to /opt/sentry. Checkout commands use checkout code.
if [[ "${1:-}" != "help" && "${1:-}" != "--help" && "${1:-}" != "-h" &&
      "${1:-}" != "version" && "${1:-}" != "--version" && "${1:-}" != "-v" ]]; then
    source "${SCRIPT_DIR}/lib/dependencies.sh"
    source "${SCRIPT_DIR}/lib/network.sh"
    source "${SCRIPT_DIR}/lib/bluetooth.sh"
    source "${SCRIPT_DIR}/lib/integrity.sh"
    source "${SCRIPT_DIR}/lib/firewall.sh"
    source "${SCRIPT_DIR}/lib/rollback.sh"
    source "${SCRIPT_DIR}/lib/hardening.sh"
    source "${SCRIPT_DIR}/lib/watchdog.sh"
    source "${SCRIPT_DIR}/lib/notify.sh"
    if [[ -f "$SENTRY_CONFIG" ]]; then
        source "$SENTRY_CONFIG"
    elif [[ -f "${SCRIPT_DIR}/config/sentry.conf" ]]; then
        source "${SCRIPT_DIR}/config/sentry.conf"
    fi
fi

# Make log paths readonly after config is sourced
readonly SENTRY_LOG
readonly SENTRY_ALERT_LOG

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
BOLD='\033[1m'
DIM='\033[2m'
NC='\033[0m'

# ═══════════════════════════════════════════════════════════════════════════
# HELP / USAGE
# ═══════════════════════════════════════════════════════════════════════════

show_help() {
    echo ""
    echo -e "${CYAN}${BOLD}"
    echo "  ███████╗███████╗███╗   ██╗████████╗██████╗ ██╗   ██╗"
    echo "  ██╔════╝██╔════╝████╗  ██║╚══██╔══╝██╔══██╗╚██╗ ██╔╝"
    echo "  ███████╗█████╗  ██╔██╗ ██║   ██║   ██████╔╝ ╚████╔╝ "
    echo "  ╚════██║██╔══╝  ██║╚██╗██║   ██║   ██╔══██╗  ╚██╔╝  "
    echo "  ███████║███████╗██║ ╚████║   ██║   ██║  ██║   ██║   "
    echo "  ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝  ╚═╝   ╚═╝  "
    echo -e "${NC}"
    echo -e "  ${BOLD}SENTRY — Linux Hardening & Real-Time Monitoring Suite${NC}"
    echo -e "  ${DIM}Version ${SENTRY_VERSION}  |  MIT License${NC}"
    echo -e "  ${YELLOW}🔥 Ash 🜂  +  🎯 Pasan Senanayake${NC}"
    echo ""
    echo -e "  ${BOLD}USAGE:${NC}"
    echo -e "    ${GREEN}sudo sentry${NC} ${CYAN}<command>${NC} [options]"
    echo ""
    echo -e "  ${BOLD}COMMANDS:${NC}"
    echo ""
    echo -e "    ${CYAN}preflight${NC}      Detect the OS and report missing dependencies"
    echo -e "    ${CYAN}install${NC}        Full install: hardening + watchdog + persistence"
    echo -e "                   Applies all hardening rules, starts watchdog daemon,"
    echo -e "                   and enables systemd services."
    echo ""
    echo -e "    ${CYAN}harden${NC}         Apply hardening only (no persistence)"
    echo -e "                   Runs all hardening functions without installing"
    echo -e "                   systemd services."
    echo ""
    echo -e "    ${CYAN}watch${NC}          Real-time watchdog [pause | resume [--approve] | status]"
    echo -e "    ${CYAN}bluetooth${NC}      Manage Bluetooth policy [status | private | block | enable]"
    echo -e "    ${CYAN}service${NC}        Toggle hardened services [list | allow <unit> | block <unit>]"
    echo -e "    ${CYAN}tui${NC}            Open the interactive dashboard (Textual or built-in curses)"
    echo -e "    ${CYAN}integrity${NC}      Check critical binaries and boot files against the saved baseline"
    echo -e "    ${CYAN}vuln-check${NC}     Check the running kernel and local mitigations [--refresh] [--json]"
    echo ""
    echo -e "    ${CYAN}status${NC}         Show full protection status report"
    echo -e "                   Displays: services, firewall, kernel modules,"
    echo -e "                   listening ports, and recent alerts."
    echo ""
    echo -e "    ${CYAN}update${NC}         Re-apply hardening while retaining integrity baselines"
    echo ""
    echo -e "    ${CYAN}remove${NC}         Uninstall Sentry with optional settings restoration"
    echo -e "                   Choose whether to restore settings from the first install."
    echo ""
    echo -e "    ${CYAN}test${NC}           Test notification system"
    echo -e "                   Sends test alerts via all configured channels."
    echo ""
    echo -e "    ${CYAN}baseline${NC}       Recreate the security baseline"
    echo -e "                   Resnapshots system state for integrity monitoring."
    echo ""
    echo -e "    ${CYAN}version${NC}        Show version information"
    echo ""
    echo -e "    ${CYAN}help${NC}           Show this help message"
    echo ""
    echo -e "  ${BOLD}OPTIONS:${NC}"
    echo -e "    ${MAGENTA}--help${NC}         Show help for a specific command"
    echo -e "    ${MAGENTA}--version${NC}      Show version"
    echo ""
    echo -e "  ${BOLD}CONFIGURATION:${NC}"
    echo -e "    Edit ${DIM}${SENTRY_CONFIG}${NC} to customize:"
    echo -e "      • ${CYAN}ALLOWED_PORTS${NC}    — Comma-separated inbound ports to allow"
    echo -e "      • ${CYAN}WATCHDOG_INTERVAL${NC} — Polling interval in seconds"
    echo -e "      • Toggle individual hardening/watchdog features on/off"
    echo ""
    echo -e "  ${BOLD}EXAMPLES:${NC}"
    echo -e "    ${DIM}# Full install with SSH allowed${NC}"
    echo -e "    ${GREEN}Set ALLOWED_PORTS=\"22\" in sentry.conf before install${NC}"
    echo ""
    echo -e "    ${DIM}# Allow SSH and HTTPS, then install${NC}"
    echo -e "    ${GREEN}Set ALLOWED_PORTS=\"22,443\" in sentry.conf before install${NC}"
    echo ""
    echo -e "    ${DIM}# Check status${NC}"
    echo -e "    ${GREEN}sudo sentry status${NC}"
    echo ""
    echo -e "    ${DIM}# Re-apply after system update${NC}"
    echo -e "    ${GREEN}sudo sentry update${NC}"
    echo ""
    echo -e "  ${DIM}Logs:     ${SENTRY_LOG}${NC}"
    echo -e "  ${DIM}Alerts:   ${SENTRY_ALERT_LOG}${NC}"
    echo ""
    echo -e "  ${BOLD}PHILOSOPHY:${NC}"
    echo -e "    ${DIM}We don't just lock the door.${NC}"
    echo -e "    ${DIM}We watch the lock.${NC}"
    echo ""
}

show_version() {
    echo -e "${CYAN}${BOLD}Sentry${NC} v${SENTRY_VERSION}"
    echo -e "${DIM}Linux Hardening & Real-Time Monitoring Suite${NC}"
    echo -e "Authors: 🔥 Ash 🜂  +  🎯 Pasan Senanayake"
    echo -e "License: MIT"
    echo -e "Linux host protection for a running systemd system manager"
}

# ═══════════════════════════════════════════════════════════════════════════
# BASH AUTO-COMPLETION INSTALLER
# ═══════════════════════════════════════════════════════════════════════════

install_completion() {
    install -d -m 0755 /etc/bash_completion.d
    cat > /etc/bash_completion.d/sentry << 'COMPLETION_EOF'
#!/bin/bash
# Sentry bash completion

_sentry_commands() {
    local commands="preflight install harden watch bluetooth service tui integrity vuln-check status update remove test baseline version help"
    COMPREPLY=($(compgen -W "$commands" -- "${COMP_WORDS[1]}"))
}

_sentry_completions() {
    local cur="${COMP_WORDS[COMP_CWORD]}"
    case "$cur" in
        -*)
            COMPREPLY=($(compgen -W "--help --version" -- "$cur"))
            ;;
        *)
            _sentry_commands
            ;;
    esac
}

complete -F _sentry_completions sentry
COMPLETION_EOF
    chmod 644 /etc/bash_completion.d/sentry
    log "Bash auto-completion installed"
}

# ═══════════════════════════════════════════════════════════════════════════
# UTILITY FUNCTIONS
# ═══════════════════════════════════════════════════════════════════════════

log()     { echo -e "${GREEN}[SENTRY]${NC} $1" | tee -a "$SENTRY_LOG" 2>/dev/null; }
warn()    { echo -e "${YELLOW}[SENTRY]${NC} $1" | tee -a "$SENTRY_LOG" 2>/dev/null; }
err()     { echo -e "${RED}[SENTRY]${NC} $1" | tee -a "$SENTRY_LOG" 2>/dev/null; }
alert()   { echo -e "${RED}[SENTRY ALERT]${NC} $1" | tee -a "$SENTRY_ALERT_LOG" 2>/dev/null; }
header()  { echo -e "${CYAN}${BOLD}$1${NC}"; }

check_root() {
    if [[ $EUID -ne 0 ]]; then
        err "This script must be run as root (use sudo)"
        exit 1
    fi
}

sentry_prepare_host() {
    sentry_require_platform || return 1
    maintenance_lock || return 1
    capture_original_state || return 1

    # An empty resolver can prevent any dependency download. Bootstrap it
    # only when required, with the same pre-install backup and validation.
    local missing nameservers
    missing=$(sentry_missing_dependencies) || return 1
    if [[ -n "$missing" && "${HARDEN_DNS:-yes}" == yes ]]; then
        nameservers=$(dns_show_effective "$SENTRY_ORIGINAL/dns" | awk 'NF') || return 1
        if [[ -z "$nameservers" ]]; then dns_configure_initial || return 1; fi
    fi

    sentry_install_dependencies || return 1
    ensure_network_access || return 1
    dns_configure_initial || return 1
    firewall_install || return 1
    dns_flush_cache
}

# ═══════════════════════════════════════════════════════════════════════════
# INSTALL
# ═══════════════════════════════════════════════════════════════════════════

sentry_install() {
    check_root
    if [[ "$SCRIPT_DIR" == "$SENTRY_DIR" ]]; then
        err "Run install from a Sentry checkout."
        return 1
    fi

    echo ""
    header "╔══════════════════════════════════════════════════════════════╗"
    header "║          SENTRY HARDENING SUITE v${SENTRY_VERSION}                       ║"
    header "║          Installer                                           ║"
    header "╚══════════════════════════════════════════════════════════════╝"
    echo ""
    log "Installing to: ${SENTRY_DIR}"
    echo ""

    sentry_prepare_host

    # Create directory structure
    mkdir -p "$SENTRY_DIR" "${SENTRY_LIB}" "${SENTRY_DIR}/config"
    install -d -m 0700 "$SENTRY_BASELINE"

    # Copy all components
    cp "${SCRIPT_DIR}/config/"{public-resolvers,kernel-advisories.tsv} "${SENTRY_DIR}/config/"
    cp "${SCRIPT_DIR}/lib/"{kernel-audit,tui}.py "${SENTRY_LIB}/"
    cp "${SCRIPT_DIR}/lib/integrity.sh" "${SENTRY_LIB}/integrity.sh"
    cp "${SCRIPT_DIR}/lib/bluetooth.sh" "${SENTRY_LIB}/bluetooth.sh"
    cp "${SCRIPT_DIR}/lib/network.sh" "${SENTRY_LIB}/network.sh"
    cp "${SCRIPT_DIR}/lib/dependencies.sh" "${SENTRY_LIB}/dependencies.sh"
    cp "${SCRIPT_DIR}/lib/firewall.sh" "${SENTRY_LIB}/firewall.sh"
    cp "${SCRIPT_DIR}/lib/rollback.sh" "${SENTRY_LIB}/rollback.sh"
    cp "${SCRIPT_DIR}/lib/hardening.sh" "${SENTRY_LIB}/hardening.sh"
    cp "${SCRIPT_DIR}/lib/watchdog.sh" "${SENTRY_LIB}/watchdog.sh"
    cp "${SCRIPT_DIR}/lib/notify.sh" "${SENTRY_LIB}/notify.sh"
    if [[ ! -e "$SENTRY_CONFIG" ]]; then
        install -m 0600 "${SCRIPT_DIR}/config/sentry.conf" "$SENTRY_CONFIG"
    fi

    # Copy this script itself
    cp "${SCRIPT_DIR}/sentry.sh" "${SENTRY_DIR}/sentry.sh"
    chmod +x "${SENTRY_DIR}/sentry.sh"

    # Create symlink for easy access
    ln -sf "${SENTRY_DIR}/sentry.sh" /usr/local/bin/sentry

    # Install systemd services
    install_systemd_services

    # Apply hardening
    echo ""
    log "Applying system hardening..."
    apply_all_hardening

    install_completion
    if [[ -s "$SENTRY_FIREWALL_APPROVED" ]]; then
        systemctl enable sentry-firewall-restore.service
    fi
    systemctl enable sentry-hardening.service sentry-watchdog.service sentry-integrity.service

    # Record systemd state after installing and enabling Sentry's own units.
    ensure_baseline
    if [[ ! -f "$SENTRY_FILES_MANIFEST" || ! -f "$SENTRY_BOOT_MANIFEST" ]]; then approve_protected_files; fi
    systemctl start sentry-integrity.service
    systemctl restart sentry-watchdog.service
    systemctl is-active --quiet sentry-integrity.service
    systemctl is-active --quiet sentry-watchdog.service

    echo ""
    log "══════════════════════════════════════════════════════════════"
    log "  INSTALLATION COMPLETE"
    log "══════════════════════════════════════════════════════════════"
    echo ""
    log "  Hardening:     ACTIVE"
    log "  Watchdog:      RUNNING (systemd service)"
    log "  Completion:    bash auto-completion installed"
    log "  Logs:          ${SENTRY_LOG}"
    log "  Alerts:        ${SENTRY_ALERT_LOG}"
    echo ""
    log "  Commands:"
    log "    sentry status    — View protection status"
    log "    sentry watch     — Watch alerts in real-time"
    log "    sentry update    — Re-apply after system updates"
    log "    sentry remove    — Remove all protections"
    log "    sentry help      — Show full help"
    echo ""
    log "  🛡️  Your system is now protected."
    echo ""
}

install_systemd_services() {
    cp "${SCRIPT_DIR}/systemd/sentry-hardening.service" /etc/systemd/system/
    cp "${SCRIPT_DIR}/systemd/sentry-watchdog.service" /etc/systemd/system/
    cp "${SCRIPT_DIR}/systemd/sentry-integrity.service" /etc/systemd/system/
    cp "${SCRIPT_DIR}/systemd/sentry-firewall-restore.service" /etc/systemd/system/

    systemctl daemon-reload
    log "Systemd services installed"
}

# ═══════════════════════════════════════════════════════════════════════════
# STATUS
# ═══════════════════════════════════════════════════════════════════════════

sentry_status() {
    echo ""
    header "╔══════════════════════════════════════════════════════════════╗"
    header "║          SENTRY STATUS REPORT                                ║"
    header "╚══════════════════════════════════════════════════════════════╝"
    echo ""

    log "Version: ${SENTRY_VERSION}"
    log "Distro:  $(sentry_os_identity)"
    echo ""

    # Systemd services
    header "── Systemd Services ────────────────────────────────────────"
    for svc in sentry-firewall-restore sentry-hardening sentry-integrity sentry-watchdog; do
        local status
        status=$(systemctl is-active "$svc" 2>/dev/null || echo "inactive")
        local enabled
        enabled=$(systemctl is-enabled "$svc" 2>/dev/null || echo "disabled")
        if [[ "$status" == "active" ]]; then
            log "  ${svc}: ${GREEN}${status}${NC} (${enabled})"
        else
            warn "  ${svc}: ${YELLOW}${status}${NC} (${enabled})"
        fi
    done
    echo ""

    # Hardened services
    header "── Proximity & Hardened Services ───────────────────────────"
    log "  Bluetooth policy: $(bluetooth_policy)"
    local bt_conn
    bt_conn=$(bluetooth_connected_devices 2>/dev/null || true)
    if [[ -n "$bt_conn" ]]; then
        log "  Bluetooth connected: $(printf '%s' "$bt_conn" | paste -sd ', ' -)"
    fi
    for svc in bluetooth avahi-daemon cups-browsed cups ipp-usb smbd nmbd samba wsdd wsdd2 nfs-server rpcbind udisks2 hostapd; do
        [[ "$svc" != bluetooth || "$(bluetooth_policy)" == block ]] || continue
        local load status
        load=$(systemctl show --property=LoadState --value "$svc" 2>/dev/null || echo not-found)
        [[ "$load" != not-found ]] || continue
        status=$(systemctl is-active "$svc" 2>/dev/null || echo "inactive")
        if [[ "$status" == "inactive" || "$status" == "unknown" ]]; then
            log "  ${svc}: ${GREEN}inactive ✓${NC}"
        else
            warn "  ${svc}: ${RED}ACTIVE ✗${NC}"
        fi
    done
    echo ""

    # DNS
    header "── DNS Configuration ───────────────────────────────────────"
    if [[ -f "$SENTRY_ORIGINAL/dns/owner" ]]; then
        dns_describe_source "$SENTRY_ORIGINAL/dns"
        local cur_dns
        cur_dns=$(dns_show_effective "$SENTRY_ORIGINAL/dns" 2>/dev/null | awk 'NF' | LC_ALL=C sort -u | paste -sd ', ' -)
        log "  Effective DNS: ${cur_dns:-none}"
    elif [[ -r /etc/resolv.conf ]]; then
        log "  Effective DNS: $(awk '$1 == "nameserver" {print $2}' /etc/resolv.conf | paste -sd ', ' -)"
    fi
    echo ""

    header "── Firewall ────────────────────────────────────────────────"
    if [[ -f "$SENTRY_FIREWALL_PAUSED" ]]; then
        warn "  Enforcement paused."
    elif [[ -s "$SENTRY_FIREWALL_APPROVED" ]]; then
        local live_rules
        if live_rules=$(firewall_snapshot_approved) && [[ "$live_rules" == "$(<"$SENTRY_FIREWALL_APPROVED")" ]]; then
            log "  Live firewall matches the approved ruleset."
        else
            warn "  Live firewall differs from the approved ruleset or could not be read."
        fi
    else
        log "  No approved Sentry firewall configured."
    fi
    echo ""

    # Kernel modules
    header "── Kernel Modules ──────────────────────────────────────────"
    for mod in bluetooth btusb bnep rfcomm; do
        [[ "$(bluetooth_policy)" == block ]] || break
        if lsmod 2>/dev/null | grep -q "^${mod}"; then
            warn "  ${mod}: ${RED}LOADED ✗${NC}"
        else
            log "  ${mod}: ${GREEN}not loaded ✓${NC}"
        fi
    done
    echo ""

    # Listening ports
    header "── Listening Ports ─────────────────────────────────────────"
    ss -tlnp 2>/dev/null | tail -n +2 | while read -r line; do
        log "  ${line}"
    done
    echo ""

    # Recent alerts
    header "── Recent Alerts (last 10) ─────────────────────────────────"
    if [[ -f "$SENTRY_ALERT_LOG" ]]; then
        tail -10 "$SENTRY_ALERT_LOG" | while read -r line; do
            echo -e "  ${RED}⚠${NC} ${line}"
        done
    else
        log "  No alerts yet"
    fi
    echo ""
}

# ═══════════════════════════════════════════════════════════════════════════
# UPDATE (re-apply after system updates)
# ═══════════════════════════════════════════════════════════════════════════

sentry_update() {
    check_root
    maintenance_lock
    require_original_state
    log "Re-applying Sentry hardening..."
    apply_all_hardening
    log "Update complete. Integrity baselines retained."
}

# ═══════════════════════════════════════════════════════════════════════════
# REMOVE
# ═══════════════════════════════════════════════════════════════════════════

sentry_remove() {
    check_root
    echo "1) Uninstall Sentry and restore the original settings"
    echo "2) Uninstall Sentry and keep the hardened settings"
    echo "3) Cancel"
    local choice unit path archived
    if ! read -rp "Select [1/2/3, default 3]: " choice; then return 0; fi
    case "$choice" in
        1|2) ;;
        *) echo "Cancelled."; return 0 ;;
    esac

    maintenance_lock
    if [[ "$choice" == 1 ]]; then validate_restore; fi
    stop_sentry_unit sentry-watchdog.service
    stop_sentry_unit sentry-hardening.service
    if [[ "$choice" == 1 ]]; then
        stop_sentry_unit sentry-firewall-restore.service
        restore_original_state
    elif [[ -s "$SENTRY_FIREWALL_APPROVED" ]]; then
        if [[ ! -f /etc/systemd/system/sentry-firewall-restore.service ]]; then
            install -m 0644 "$SCRIPT_DIR/systemd/sentry-firewall-restore.service" /etc/systemd/system/
            systemctl daemon-reload
        fi
        systemctl enable sentry-firewall-restore.service
    fi

    for unit in "${SENTRY_UNITS[@]}"; do
        if [[ "$choice" == 2 && "$unit" == sentry-firewall-restore.service &&
              -s "$SENTRY_FIREWALL_APPROVED" ]]; then continue; fi
        stop_sentry_unit "$unit"
        rm -f -- "/etc/systemd/system/$unit"
    done
    systemctl daemon-reload
    rm -f -- /etc/cron.d/sentry /etc/bash_completion.d/sentry
    if [[ -L /usr/local/bin/sentry && "$(readlink /usr/local/bin/sentry)" == "$SENTRY_DIR/sentry.sh" ]]; then
        rm -f -- /usr/local/bin/sentry
    fi
    if [[ -d "$SENTRY_ORIGINAL" ]]; then
        archived=$(mktemp -d "$SENTRY_STATE/.removed.XXXXXXXX")
        mv -- "$SENTRY_ORIGINAL" "$archived/pre-install"
        if [[ "$choice" == 1 && -f "$SENTRY_FIREWALL_APPROVED" ]]; then
            mv -- "$SENTRY_FIREWALL_APPROVED" "$archived/last-approved.nft"
        fi
        log "Pre-install backup retained at $archived/pre-install"
    fi
    rm -f -- "$SENTRY_FIREWALL_PAUSED" "$SENTRY_STATE/dns-decision" "$SENTRY_STATE/dns-changed" "$SENTRY_STATE/dns-approved" "$SENTRY_STATE/restore-network-pending" \
        "$SENTRY_STATE/restore-grub-pending"
    for path in dependencies network bluetooth firewall integrity rollback hardening watchdog notify; do
        rm -f -- "$SENTRY_LIB/$path.sh"
    done
    rm -f -- "$SENTRY_DIR/config/"{public-resolvers,kernel-advisories.tsv} "$SENTRY_LIB/"{kernel-audit,tui}.py "$SENTRY_DIR/sentry.sh"

    if [[ "$choice" == 1 ]]; then
        log "Sentry removed and managed settings restored. Boot-time changes take effect after reboot."
    else
        log "Sentry removed. Hardened settings were kept."
    fi
}

# ═══════════════════════════════════════════════════════════════════════════
# TEST NOTIFICATIONS
# ═══════════════════════════════════════════════════════════════════════════

sentry_test() {
    notify_test
}

# ═══════════════════════════════════════════════════════════════════════════
# BASELINE
# ═══════════════════════════════════════════════════════════════════════════

sentry_baseline() {
    check_root
    maintenance_lock
    create_baseline
    approve_protected_files
    log "Integrity baselines recreated."
}

# ═══════════════════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════════════════

case "${1:-}" in
    install)    sentry_install ;;
    harden)
        check_root
        sentry_prepare_host
        apply_all_hardening
        ;;
    watch)
        check_root
        case "${2:-}" in
            "") watchdog_loop ;;
            pause) firewall_pause ;;
            resume) firewall_resume "${3:-}" ;;
            status)
                if [[ -f "$SENTRY_FIREWALL_PAUSED" ]]; then
                    warn "Firewall enforcement: PAUSED (other watchdog checks remain active)"
                else
                    log "Firewall enforcement: ACTIVE (auto-flushing unauthorized changes every ${WATCHDOG_INTERVAL}s)"
                fi
                ;;
            *) err "Usage: sentry watch [pause | resume [--approve] | status]"; exit 2 ;;
        esac
        ;;
    firewall-boot) check_root; firewall_enforce boot ;;
    bluetooth)  check_root; bluetooth_set_policy "${2:-status}" ;;
    service)    check_root; sentry_service_toggle "${2:-list}" "${3:-}" ;;
    status)     sentry_status ;;
    preflight)  sentry_report_host; sentry_missing_dependencies ;;
    integrity)  check_root; check_protected_files "${2:-manual}" ;;
    vuln-check) shift; python3 "${SCRIPT_DIR}/lib/kernel-audit.py" "$@" ;;
    tui)        check_root; python3 "${SCRIPT_DIR}/lib/tui.py" ;;
    update)     sentry_update ;;
    remove)     sentry_remove ;;
    test)       sentry_test ;;
    baseline)   sentry_baseline ;;
    version|--version|-v)  show_version ;;
    help|--help|-h)        show_help ;;
    "")
        show_help
        ;;
    *)
        err "Unknown command: $1"
        echo "  Run '${GREEN}sentry help${NC}' for usage information."
        exit 1
        ;;
esac
