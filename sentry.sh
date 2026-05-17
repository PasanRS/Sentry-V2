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
# ║  Version: 2.0.0  |  License: MIT                                         ║
# ╚═══════════════════════════════════════════════════════════════════════════╝

set -euo pipefail

# ═══════════════════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════════

readonly SENTRY_VERSION="2.0.0"
readonly SENTRY_NAME="Sentry"
readonly SENTRY_DIR="/opt/sentry"
readonly SENTRY_LIB="${SENTRY_DIR}/lib"
readonly SENTRY_CONFIG="${SENTRY_DIR}/sentry.conf"
readonly SENTRY_BASELINE="${SENTRY_DIR}/.baseline"
readonly SENTRY_LOCK="/var/run/sentry.lock"

# Default log locations (overridable via sentry.conf)
SENTRY_LOG="/var/log/sentry.log"
SENTRY_ALERT_LOG="/var/log/sentry-alerts.log"

# Source library files
source "${SENTRY_LIB}/hardening.sh" 2>/dev/null || true
source "${SENTRY_LIB}/watchdog.sh" 2>/dev/null || true
source "${SENTRY_LIB}/notify.sh" 2>/dev/null || true

# Source user config (overrides defaults including log paths)
[[ -f "$SENTRY_CONFIG" ]] && source "$SENTRY_CONFIG"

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
    echo -e "    ${CYAN}install${NC}        Full install: hardening + watchdog + persistence"
    echo -e "                   Applies all hardening rules, starts watchdog daemon,"
    echo -e "                   enables systemd services, and sets up cron re-checks."
    echo ""
    echo -e "    ${CYAN}harden${NC}         Apply hardening only (no persistence)"
    echo -e "                   Runs all hardening functions without installing"
    echo -e "                   systemd services or cron jobs."
    echo ""
    echo -e "    ${CYAN}watch${NC}          Start real-time watchdog (foreground)"
    echo -e "                   Runs the monitoring daemon in the foreground."
    echo -e "                   Press Ctrl+C to stop."
    echo ""
    echo -e "    ${CYAN}status${NC}         Show full protection status report"
    echo -e "                   Displays: services, firewall, kernel modules,"
    echo -e "                   listening ports, and recent alerts."
    echo ""
    echo -e "    ${CYAN}update${NC}         Re-apply hardening (after apt upgrade)"
    echo -e "                   Re-runs all hardening functions and updates"
    echo -e "                   the integrity baseline."
    echo ""
    echo -e "    ${CYAN}remove${NC}         Remove all Sentry protections"
    echo -e "                   Stops services, removes rules, re-enables"
    echo -e "                   hardened services. ${RED}Irreversible.${NC}"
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
    echo -e "    ${MAGENTA}--force${NC}        Skip confirmation prompts"
    echo -e "    ${MAGENTA}--quiet${NC}        Suppress non-essential output"
    echo ""
    echo -e "  ${BOLD}CONFIGURATION:${NC}"
    echo -e "    Edit ${DIM}${SENTRY_CONFIG}${NC} to customize:"
    echo -e "      • ${CYAN}ALLOWED_PORTS${NC}    — Comma-separated inbound ports to allow"
    echo -e "      • ${CYAN}ALLOWED_IPS${NC}      — Newline-separated outbound IPs to allow"
    echo -e "      • ${CYAN}WATCHDOG_INTERVAL${NC} — Polling interval in seconds"
    echo -e "      • Toggle individual hardening/watchdog features on/off"
    echo ""
    echo -e "  ${BOLD}EXAMPLES:${NC}"
    echo -e "    ${DIM}# Full install with SSH allowed${NC}"
    echo -e "    ${GREEN}ALLOWED_PORTS=\"22\" sudo sentry install${NC}"
    echo ""
    echo -e "    ${DIM}# Allow SSH and HTTPS, then install${NC}"
    echo -e "    ${GREEN}ALLOWED_PORTS=\"22,443\" sudo sentry install${NC}"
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
    echo -e "Compatibility: Debian, Ubuntu, Kali, Parrot OS, Mint"
}

# ═══════════════════════════════════════════════════════════════════════════
# BASH AUTO-COMPLETION INSTALLER
# ═══════════════════════════════════════════════════════════════════════════

install_completion() {
    cat > /etc/bash_completion.d/sentry << 'COMPLETION_EOF'
#!/bin/bash
# Sentry bash completion

_sentry_commands() {
    local commands=(
        "install:Full install (hardening + watchdog + persistence)"
        "harden:Apply hardening only (no persistence)"
        "watch:Start real-time watchdog (foreground)"
        "status:Show full protection status report"
        "update:Re-apply hardening (after system updates)"
        "remove:Remove all Sentry protections"
        "test:Test notification system"
        "baseline:Recreate the security baseline"
        "version:Show version information"
        "help:Show help message"
    )
    COMPREPLY=($(compgen -W "${commands[*]}" -- "${COMP_WORDS[1]}"))
}

_sentry_completions() {
    local cur="${COMP_WORDS[COMP_CWORD]}"
    case "$cur" in
        -*)
            COMPREPLY=($(compgen -W "--help --version --force --quiet" -- "$cur"))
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

detect_distro() {
    if [[ -f /etc/os-release ]]; then
        source /etc/os-release
        echo "${ID}"
    else
        echo "unknown"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════
# INSTALL
# ═══════════════════════════════════════════════════════════════════════════

sentry_install() {
    check_root

    echo ""
    header "╔══════════════════════════════════════════════════════════════╗"
    header "║          SENTRY HARDENING SUITE v${SENTRY_VERSION}                    ║"
    header "║          Installer                                           ║"
    header "╚══════════════════════════════════════════════════════════════╝"
    echo ""
    log "Detected distro: $(detect_distro)"
    log "Installing to: ${SENTRY_DIR}"
    echo ""

    # Create directory structure
    mkdir -p "$SENTRY_DIR" "${SENTRY_LIB}" "${SENTRY_DIR}/systemd"
    mkdir -p "$SENTRY_BASELINE"

    # Copy all components
    local SCRIPT_DIR
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

    cp "${SCRIPT_DIR}/lib/hardening.sh" "${SENTRY_LIB}/hardening.sh"
    cp "${SCRIPT_DIR}/lib/watchdog.sh" "${SENTRY_LIB}/watchdog.sh"
    cp "${SCRIPT_DIR}/lib/notify.sh" "${SENTRY_LIB}/notify.sh"
    cp "${SCRIPT_DIR}/config/sentry.conf" "${SENTRY_CONFIG}"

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
    source "${SENTRY_LIB}/hardening.sh"
    apply_all_hardening

    # Create initial baseline
    log "Creating security baseline..."
    source "${SENTRY_LIB}/watchdog.sh"
    create_baseline

    # Enable and start watchdog
    systemctl daemon-reload
    systemctl enable sentry-watchdog.service
    systemctl start sentry-watchdog.service

    # Enable hardening service
    systemctl enable sentry-hardening.service

    # Setup cron for periodic re-check
    setup_cron

    # Install bash completion
    install_completion

    echo ""
    log "══════════════════════════════════════════════════════════════"
    log "  INSTALLATION COMPLETE"
    log "══════════════════════════════════════════════════════════════"
    echo ""
    log "  Hardening:     ACTIVE"
    log "  Watchdog:      RUNNING (systemd service)"
    log "  Cron:          Every 15 minutes"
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
    local SCRIPT_DIR
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

    cp "${SCRIPT_DIR}/systemd/sentry-hardening.service" /etc/systemd/system/
    cp "${SCRIPT_DIR}/systemd/sentry-watchdog.service" /etc/systemd/system/
    cp "${SCRIPT_DIR}/systemd/sentry-iptables-restore.service" /etc/systemd/system/

    systemctl daemon-reload
    log "Systemd services installed"
}

setup_cron() {
    cat > /etc/cron.d/sentry << EOF
# Sentry hardening re-check every 15 minutes
*/15 * * * * root ${SENTRY_DIR}/sentry.sh update >/dev/null 2>&1
EOF
    chmod 644 /etc/cron.d/sentry
    log "Cron job installed (15-minute re-check)"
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
    log "Distro:  $(detect_distro)"
    echo ""

    # Systemd services
    header "── Systemd Services ────────────────────────────────────────"
    for svc in sentry-hardening sentry-watchdog sentry-iptables-restore; do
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
    header "── Hardened Services ───────────────────────────────────────"
    for svc in bluetooth ModemManager avahi-daemon cups-browsed smbd nmbd samba udisks2 hostapd; do
        local status
        status=$(systemctl is-active "$svc" 2>/dev/null || echo "inactive")
        if [[ "$status" == "inactive" || "$status" == "unknown" ]]; then
            log "  ${svc}: ${GREEN}inactive ✓${NC}"
        else
            warn "  ${svc}: ${RED}ACTIVE ✗${NC}"
        fi
    done
    echo ""

    # Firewall
    header "── Firewall ────────────────────────────────────────────────"
    if command -v ufw &>/dev/null; then
        local ufw_status
        ufw_status=$(ufw status 2>/dev/null | head -1)
        log "  UFW: ${ufw_status}"
    fi
    local iptables_rules
    iptables_rules=$(iptables -L INPUT -n 2>/dev/null | grep -c "DROP" || echo "0")
    log "  iptables INPUT DROP rules: ${iptables_rules}"
    if [[ -n "${ALLOWED_PORTS:-}" ]]; then
        log "  Allowed ports: ${ALLOWED_PORTS}"
    else
        log "  Allowed ports: ${YELLOW}(none — pure deny-all)${NC}"
    fi
    echo ""

    # Kernel modules
    header "── Kernel Modules ──────────────────────────────────────────"
    for mod in bluetooth btusb bnep rfcomm; do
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
    log "Re-applying Sentry hardening..."
    source "${SENTRY_LIB}/hardening.sh"
    apply_all_hardening
    source "${SENTRY_LIB}/watchdog.sh"
    create_baseline
    log "Update complete"
}

# ═══════════════════════════════════════════════════════════════════════════
# REMOVE
# ═══════════════════════════════════════════════════════════════════════════

sentry_remove() {
    check_root

    echo ""
    warn "This will remove ALL Sentry protections."
    read -rp "Are you sure? [y/N] " confirm
    if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
        log "Aborted."
        exit 0
    fi

    log "Removing Sentry..."

    # Stop and disable services
    systemctl stop sentry-watchdog.service 2>/dev/null || true
    systemctl stop sentry-hardening.service 2>/dev/null || true
    systemctl disable sentry-watchdog.service 2>/dev/null || true
    systemctl disable sentry-hardening.service 2>/dev/null || true
    systemctl disable sentry-iptables-restore.service 2>/dev/null || true

    # Remove systemd unit files
    rm -f /etc/systemd/system/sentry-hardening.service
    rm -f /etc/systemd/system/sentry-watchdog.service
    rm -f /etc/systemd/system/sentry-iptables-restore.service
    systemctl daemon-reload

    # Remove cron
    rm -f /etc/cron.d/sentry

    # Remove bash completion
    rm -f /etc/bash_completion.d/sentry

    # Re-enable hardened services
    for svc in bluetooth ModemManager avahi-daemon cups-browsed smbd nmbd udisks2 hostapd; do
        systemctl unmask "$svc" 2>/dev/null || true
        systemctl enable "$svc" 2>/dev/null || true
    done

    # Remove kernel blacklists
    rm -f /etc/modprobe.d/sentry-*.conf

    # Remove sysctl configs
    rm -f /etc/sysctl.d/99-sentry-*.conf

    # Remove iptables rules
    iptables -F 2>/dev/null || true
    iptables -P INPUT ACCEPT 2>/dev/null || true
    iptables -P FORWARD ACCEPT 2>/dev/null || true

    # Remove files
    rm -rf "$SENTRY_DIR"
    rm -f /usr/local/bin/sentry

    log "Sentry removed. A reboot is recommended."
}

# ═══════════════════════════════════════════════════════════════════════════
# TEST NOTIFICATIONS
# ═══════════════════════════════════════════════════════════════════════════

sentry_test() {
    source "${SENTRY_LIB}/notify.sh" 2>/dev/null || source /opt/sentry/lib/notify.sh
    notify_test
}

# ═══════════════════════════════════════════════════════════════════════════
# BASELINE
# ═══════════════════════════════════════════════════════════════════════════

sentry_baseline() {
    check_root
    source "${SENTRY_LIB}/watchdog.sh"
    create_baseline
    log "Baseline recreated"
}

# ═══════════════════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════════════════

case "${1:-}" in
    install)    sentry_install ;;
    harden)     check_root; source "${SENTRY_LIB}/hardening.sh"; apply_all_hardening ;;
    watch)      check_root; source "${SENTRY_LIB}/watchdog.sh"; watchdog_loop ;;
    status)     sentry_status ;;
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
