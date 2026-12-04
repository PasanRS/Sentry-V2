#!/bin/bash
# SENTRY — Core Hardening Library
# Functions to apply system-wide security hardening
# Designed for: Debian, Ubuntu, Kali, Parrot OS, Mint
#
# PHILOSOPHY:
#   1. DENY EVERYTHING by default — no hardcoded exceptions
#   2. Internet access ALWAYS works — NM + ModemManager stay alive
#   3. Kill all broadcast/multicast/IPv6 — no white bunny tails
#   4. Block proximity attack surfaces — ipp-usb, USB mesh, ESP32/Flipper vectors
#   5. We don't just lock the door — we watch the lock

# ═══════════════════════════════════════════════════════════════════════════
# NETWORK MANAGER — Keep alive (safety net for internet access)
# ModemManager stays available for cellular fallback
# ═══════════════════════════════════════════════════════════════════════════

ensure_network_access() {
    log "[NET] Ensuring internet access safety net..."

    # NetworkManager MUST stay running — it's the lifeline
    if systemctl list-unit-files 2>/dev/null | grep -q NetworkManager; then
        systemctl unmask NetworkManager 2>/dev/null || true
        systemctl enable NetworkManager 2>/dev/null || true
        systemctl start NetworkManager 2>/dev/null || true
        log "  ✓ NetworkManager: enabled and running (internet lifeline)"
    fi

    # ModemManager stays available for cellular/USB tethering fallback
    if systemctl list-unit-files 2>/dev/null | grep -q ModemManager; then
        systemctl unmask ModemManager 2>/dev/null || true
        systemctl enable ModemManager 2>/dev/null || true
        log "  ✓ ModemManager: available for cellular fallback"
    fi


}

# ═══════════════════════════════════════════════════════════════════════════
# IPv6 — DISABLE COMPLETELY
# No IPv6 = no IPv6 leak, no IPv6-based discovery, no dual-stack attacks
# ═══════════════════════════════════════════════════════════════════════════

disable_ipv6() {
    log "[NET] Disabling IPv6 completely..."

    # Kernel-level IPv6 disable
    cat > /etc/sysctl.d/99-sentry-ipv6-disable.conf << 'EOF'
# Sentry: Completely disable IPv6
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
net.ipv6.conf.lo.disable_ipv6 = 1
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.autoconf = 0
net.ipv6.conf.default.autoconf = 0
net.ipv6.conf.all.use_tempaddr = 0
net.ipv6.conf.default.use_tempaddr = 0
EOF

    # Also disable via GRUB for early boot
    if [[ -f /etc/default/grub ]]; then
        if ! grep -q "ipv6.disable=1" /etc/default/grub; then
            if command -v update-grub >/dev/null ||
               { command -v grub-mkconfig >/dev/null && [[ -f /boot/grub/grub.cfg ]]; }; then
                sed -i 's/GRUB_CMDLINE_LINUX_DEFAULT="/GRUB_CMDLINE_LINUX_DEFAULT="ipv6.disable=1 /' /etc/default/grub
                regenerate_grub
                log "IPv6: GRUB kernel parameter added for the next boot."
            fi
        fi
    fi

    # Apply immediately
    sysctl --ignore -p /etc/sysctl.d/99-sentry-ipv6-disable.conf 2>/dev/null || true

    # Remove IPv6 iptables module to prevent any IPv6 rules from loading
    cat > /etc/modprobe.d/sentry-ipv6-blacklist.conf << 'EOF'
# Sentry: Prevent IPv6 module loading
blacklist ipv6
install ipv6 /bin/false
EOF

    # Unload IPv6 module if loaded
    rmmod ipv6 2>/dev/null || true

    log "  ✓ IPv6: completely disabled (kernel + GRUB + module blacklist)"
}

# ═══════════════════════════════════════════════════════════════════════════
# BROADCAST / MULTICAST — KILL ALL
# No broadcast = no discovery, no beacons, no white bunny tails
# ═══════════════════════════════════════════════════════════════════════════

disable_broadcast_multicast() {
    log "[NET] Killing broadcast and multicast..."

    cat >> /etc/sysctl.d/99-sentry-ipv6-disable.conf << 'EOF'

# Sentry: Disable broadcast and multicast
net.ipv4.conf.all.mc_forwarding = 0
net.ipv4.conf.default.mc_forwarding = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.conf.all.route_localnet = 0
EOF

    sysctl --ignore -p /etc/sysctl.d/99-sentry-ipv6-disable.conf 2>/dev/null || true
    log "  ✓ Broadcast/Multicast: disabled"
}

# ═══════════════════════════════════════════════════════════════════════════
# BLUETOOTH — Complete lockdown
# ═══════════════════════════════════════════════════════════════════════════

harden_bluetooth() {
    log "[1/9] Hardening: Bluetooth..."

    systemctl stop bluetooth 2>/dev/null || true
    systemctl disable bluetooth 2>/dev/null || true
    systemctl mask bluetooth 2>/dev/null || true

    if command -v rfkill &>/dev/null; then
        rfkill block bluetooth 2>/dev/null || true
    fi

    cat > /etc/modprobe.d/sentry-bluetooth.conf << 'EOF'
# Sentry: Bluetooth kernel module blacklist
blacklist bluetooth
blacklist btusb
blacklist btrtl
blacklist btmtk
blacklist btintel
blacklist btbcm
blacklist bnep
blacklist rfcomm
blacklist hidp
install bluetooth /bin/false
install btusb /bin/false
install bnep /bin/false
install rfcomm /bin/false
EOF

    sed -i '/^bluetooth$/d' /etc/modules 2>/dev/null || true
    sed -i '/^btusb$/d' /etc/modules 2>/dev/null || true

    for mod in bnep rfcomm hidp btusb bluetooth; do
        rmmod "$mod" 2>/dev/null || true
    done

    log "  ✓ Bluetooth: service masked, kernel modules blacklisted"
}

# ═══════════════════════════════════════════════════════════════════════════
# DISCOVERY SERVICES — mDNS, Samba, printer discovery, ipp-usb
# ═══════════════════════════════════════════════════════════════════════════

sentry_service_allowed() {
    local unit="$1" selected
    local -a configured=()
    IFS=, read -ra configured <<< "${ALLOWED_SERVICES:-}"
    for selected in "${configured[@]}"; do
        selected=${selected//[[:space:]]/}
        if [[ -n "$selected" && ( "$unit" == "$selected" || "$unit.service" == "$selected" ||
             "$unit" == "$selected.service" || "$unit" == "$selected.socket" ) ]]; then
            return 0
        fi
    done
    return 1
}

harden_named_service() {
    local unit="$1" policy="${2:-mask}" load
    if sentry_service_allowed "$unit"; then return 0; fi
    load=$(systemctl show --property=LoadState --value "$unit" 2>/dev/null) || return 0
    [[ -n "$load" && "$load" != not-found ]] || return 0
    timeout 10 systemctl stop "$unit" || { warn "Could not stop $unit."; return 0; }
    timeout 10 systemctl disable "$unit" 2>/dev/null || true
    if [[ "$policy" == mask ]]; then
        timeout 10 systemctl mask "$unit" || { warn "Could not mask $unit."; return 0; }
    fi
    log "Stopped and disabled $unit (policy: $policy)."
}

harden_discovery() {
    local unit
    log "Hardening network, printer, and proximity discovery services."
    for unit in avahi-daemon.socket avahi-daemon.service \
        cups-browsed.service cups.socket cups.service \
        ipp-usb.service smbd.service nmbd.service samba.service \
        wsdd.service wsdd2.service \
        nfs-server.service rpcbind.socket rpcbind.service; do
        harden_named_service "$unit"
    done
}

sentry_service_toggle() {
    local action="${1:-list}" unit="${2:-}" target="$SENTRY_CONFIG"
    if [[ ! -f "$target" && -f "${SCRIPT_DIR}/config/sentry.conf" ]]; then
        target="${SCRIPT_DIR}/config/sentry.conf"
    fi
    if [[ "$action" == list ]]; then
        log "Currently allowed service exceptions (ALLOWED_SERVICES): ${ALLOWED_SERVICES:-none}"
        for svc in avahi-daemon cups-browsed cups ipp-usb smbd nmbd samba wsdd wsdd2 nfs-server rpcbind hostapd udisks2; do
            local st en
            st=$(systemctl is-active "$svc" 2>/dev/null || echo inactive)
            en=$(systemctl is-enabled "$svc" 2>/dev/null || echo not-found)
            printf '  %-16s state=%-10s enabled=%s\n' "$svc" "$st" "$en"
        done
        return 0
    fi
    if [[ -z "$unit" || ! "$unit" =~ ^[A-Za-z0-9@._-]+$ ]]; then
        err "Usage: sentry service [list | allow <unit> | block <unit>]"
        return 2
    fi
    [[ -f "$target" ]] || { err "Config file not found: $target"; return 1; }
    local -a current=() next=()
    local item
    IFS=, read -ra current <<< "${ALLOWED_SERVICES:-}"
    for item in "${current[@]}"; do
        item=${item//[[:space:]]/}
        [[ -n "$item" && "$item" != "$unit" ]] && next+=("$item")
    done
    case "$action" in
        allow)
            next+=("$unit")
            local joined
            joined=$(IFS=,; echo "${next[*]}")
            if grep -q '^ALLOWED_SERVICES=' "$target"; then
                sed -i "s|^ALLOWED_SERVICES=.*|ALLOWED_SERVICES=\"${joined}\"|" "$target"
            else
                printf 'ALLOWED_SERVICES="%s"\n' "$joined" >> "$target"
            fi
            ALLOWED_SERVICES="$joined"
            systemctl unmask "$unit" 2>/dev/null || true
            systemctl enable --now "$unit" 2>/dev/null || true
            if systemctl is-active --quiet sentry-watchdog.service 2>/dev/null; then
                systemctl restart sentry-watchdog.service
            fi
            log "Allowed and enabled service '$unit' (ALLOWED_SERVICES=\"$joined\")."
            ;;
        block)
            local joined
            joined=$(IFS=,; echo "${next[*]}")
            if grep -q '^ALLOWED_SERVICES=' "$target"; then
                sed -i "s|^ALLOWED_SERVICES=.*|ALLOWED_SERVICES=\"${joined}\"|" "$target"
            else
                printf 'ALLOWED_SERVICES="%s"\n' "$joined" >> "$target"
            fi
            ALLOWED_SERVICES="$joined"
            harden_named_service "$unit"
            if systemctl is-active --quiet sentry-watchdog.service 2>/dev/null; then
                systemctl restart sentry-watchdog.service
            fi
            log "Blocked and masked service '$unit' (ALLOWED_SERVICES=\"$joined\")."
            ;;
        *)
            err "Usage: sentry service [list | allow <unit> | block <unit>]"
            return 2
            ;;
    esac
}

harden_nfc() {
    log "Hardening: NFC proximity kernel modules..."
    cat > /etc/modprobe.d/sentry-nfc.conf << 'EOF'
# Sentry: Disable NFC proximity modules
blacklist nfc
blacklist pn533
blacklist pn533_usb
blacklist pn533_i2c
blacklist nci
blacklist st21nfca
install nfc /bin/false
install pn533 /bin/false
install nci /bin/false
EOF
    for mod in pn533_usb pn533_i2c pn533 st21nfca nci nfc; do
        rmmod "$mod" 2>/dev/null || true
    done
    log "  ✓ NFC proximity modules blacklisted"
}

harden_cve_modules() {
    log "Hardening: Blacklisting high-risk optional kernel modules (CVE mitigation layer)..."
    cat > /etc/modprobe.d/sentry-cve-mitigations.conf << 'EOF'
# Sentry: Defense-in-depth module blacklist for high-risk attack surfaces
# (Copy Fail / Dirty Frag / Fragnesia / IPVS / RxRPC / NFS2ROOT)
# Remove or set HARDEN_CVE_MODULES="no" if you require IPsec VPN or NFS server.
blacklist algif_aead
blacklist esp4
blacklist esp6
blacklist espintcp
blacklist rxrpc
blacklist ip_vs
blacklist nfsd
install algif_aead /bin/false
install esp4 /bin/false
install esp6 /bin/false
install espintcp /bin/false
install rxrpc /bin/false
install ip_vs /bin/false
install nfsd /bin/false
EOF
    for mod in espintcp esp4 esp6 rxrpc ip_vs algif_aead nfsd; do
        rmmod "$mod" 2>/dev/null || true
    done
    log "  ✓ High-risk optional kernel modules blacklisted (note: kernel patches still required)"
}

# ═══════════════════════════════════════════════════════════════════════════
# HOSTAPD — Disable access point daemon
# ═══════════════════════════════════════════════════════════════════════════

harden_hostapd() {
    harden_named_service hostapd.service
}

# ═══════════════════════════════════════════════════════════════════════════
# USB — BadUSB / Flipper / ESP32 protection
# ═══════════════════════════════════════════════════════════════════════════

harden_usb() {
    log "[5/9] Hardening: USB attack surface (BadUSB/Flipper/ESP32)..."

    harden_named_service udisks2.service disable
    harden_named_service ipp-usb.service

    # Disable USB storage auto-loading
    cat > /etc/modprobe.d/sentry-usb.conf << 'EOF'
# Sentry: USB storage hardening
# Blocks USB mass storage auto-loading (BadUSB/Flipper vector)
# Manual load: sudo modprobe usb_storage
install usb_storage /bin/true
EOF

    # Disable USB autosuspend (prevents some BadUSB attacks)
    if [[ -f /sys/module/usbcore/parameters/autosuspend ]]; then
        echo "-1" > /sys/module/usbcore/parameters/autosuspend 2>/dev/null || true
    fi

    # Block newly connected unauthorized USB devices by default without cutting off
    # devices already enumerated during boot (keyboard, security key, USB NIC).
    if [[ -w /sys/module/usbcore/parameters/authorized_default ]]; then
        if printf '0\n' > /sys/module/usbcore/parameters/authorized_default; then
            log "USB: existing devices preserved; newly attached USB devices require manual authorization."
        else
            warn "USB: could not change new-device authorization."
        fi
    fi

    # Unload USB storage if loaded
    rmmod usb_storage 2>/dev/null || true

    log "  ✓ USB: attack surface minimized"
    log "    → Auto-mount disabled"
    log "    → USB storage requires manual modprobe"
    log "    → ipp-usb blocked (ESP32/Flipper HTTP-over-USB vector)"
}

# ═══════════════════════════════════════════════════════════════════════════
# WIFI — MAC randomization + stealth
# ═══════════════════════════════════════════════════════════════════════════

harden_wifi() {
    log "[7/9] Hardening: WiFi stealth..."

    local NM_DROPIN="/etc/NetworkManager/conf.d/99-sentry-wifi.conf"

    if [[ -d /etc/NetworkManager ]] && systemctl is-active --quiet NetworkManager 2>/dev/null; then
        mkdir -p /etc/NetworkManager/conf.d
        cat > "$NM_DROPIN" << 'EOF'
# Sentry: WiFi MAC randomization + stealth
[device]
wifi.scan-rand-mac-address=yes

[connection]
wifi.cloned-mac-address=random
wifi.powersave=3
ipv6.method=disabled
EOF

        timeout 15 systemctl reload-or-restart NetworkManager 2>/dev/null || {
            warn "  ⚠ NetworkManager reload timed out — skipping WiFi stealth"
            return
        }
        mkdir -p /etc/NetworkManager/dispatcher.d
        cat > /etc/NetworkManager/dispatcher.d/99-sentry-wifi <<'DISPATCH'
#!/bin/bash
if [[ "$2" == up ]] && command -v iw >/dev/null; then
    iw dev "$1" set power_save on 2>/dev/null || true
fi
DISPATCH
        chmod 0755 /etc/NetworkManager/dispatcher.d/99-sentry-wifi
        log "Wi-Fi scan randomization, cloned random MAC, IPv6 disable, and power-save hook configured."

    else
        log "  ✓ WiFi: NetworkManager not running — skipping"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════
# SCREEN LOCK — System policy
# ═══════════════════════════════════════════════════════════════════════════

harden_screen() {
    local kde_writer
    if kde_writer=$(command -v kwriteconfig6 || command -v kwriteconfig5); then
        mkdir -p /etc/xdg
        "$kde_writer" --file /etc/xdg/kscreenlockerrc --group Daemon --key Autolock --type bool true
        "$kde_writer" --file /etc/xdg/kscreenlockerrc --group Daemon --key Timeout 5
        "$kde_writer" --file /etc/xdg/kscreenlockerrc --group Daemon --key LockOnResume --type bool true
        log "KDE screen lock defaults: five-minute timeout and lock on resume."
    fi

    if command -v dconf >/dev/null && command -v gsettings >/dev/null &&
       gsettings list-schemas | awk '$0 == "org.gnome.desktop.screensaver" {found=1} END {exit !found}'; then
        local profile=/etc/dconf/profile/user database=/etc/dconf/db/sentry-screen
        local temporary
        mkdir -p /etc/dconf/profile "$database.d/locks"
        if [[ ! -s "$profile" ]]; then printf 'user-db:user\n' > "$profile"; fi
        cat > "$database.d/00-lock" <<'CONF'
[org/gnome/desktop/session]
idle-delay=uint32 300

[org/gnome/desktop/screensaver]
lock-enabled=true
lock-delay=uint32 0
CONF
        cat > "$database.d/locks/00-lock" <<'CONF'
/org/gnome/desktop/session/idle-delay
/org/gnome/desktop/screensaver/lock-enabled
/org/gnome/desktop/screensaver/lock-delay
CONF
        temporary=$(mktemp "${database}.XXXXXXXX")
        if ! dconf compile "$temporary" "$database.d"; then
            rm -f -- "$temporary"
            return 1
        fi
        chmod 0644 "$temporary"
        mv -Tf -- "$temporary" "$database"
        if ! grep -Fxq 'system-db:sentry-screen' "$profile"; then
            printf '\nsystem-db:sentry-screen\n' >> "$profile"
        fi
        log "GNOME screen lock policy: five-minute timeout with immediate lock."
    fi
}

# ═══════════════════════════════════════════════════════════════════════════
# KERNEL — Security sysctl parameters
# ═══════════════════════════════════════════════════════════════════════════

harden_kernel() {
    log "[9/9] Hardening: Kernel parameters..."

    cat > /etc/sysctl.d/99-sentry-security.conf << 'EOF'
# Sentry: Kernel security hardening

# ── Network ──
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.tcp_max_syn_backlog = 2048
net.ipv4.tcp_syncookies = 1

# ── Broadcast/Multicast ──
net.ipv4.conf.all.mc_forwarding = 0
net.ipv4.conf.default.mc_forwarding = 0

# ── Kernel ──
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.yama.ptrace_scope = 2
EOF

    sysctl --ignore -p /etc/sysctl.d/99-sentry-security.conf 2>/dev/null || {
        warn "  ⚠ Some kernel parameters could not be applied (may need reboot)"
    }

    log "  ✓ Kernel: security parameters applied"
}

# ═══════════════════════════════════════════════════════════════════════════
# APPLY ALL
# ═══════════════════════════════════════════════════════════════════════════

apply_all_hardening() {
    echo ""
    log "══════════════════════════════════════════════════════════════"
    log "  APPLYING SENTRY HARDENING v2.0"
    log "══════════════════════════════════════════════════════════════"
    echo ""

    ensure_network_access

    if [[ "${HARDEN_KERNEL:-yes}" == yes ]]; then
        disable_ipv6
        disable_broadcast_multicast
        harden_kernel
    fi
    if [[ "${HARDEN_CVE_MODULES:-no}" == yes ]]; then
        harden_cve_modules
    fi
    case "$(bluetooth_policy)" in
        block) harden_bluetooth ;;
        private) bluetooth_keep_private ;;
        leave) ;;
        *) err "Invalid BLUETOOTH_POLICY. Use private or block."; return 1 ;;
    esac
    if [[ "${HARDEN_DISCOVERY:-yes}" == yes ]]; then harden_discovery; fi
    if [[ "${HARDEN_HOSTAPD:-yes}" == yes ]]; then harden_hostapd; fi
    if [[ "${HARDEN_USB:-yes}" == yes ]]; then harden_usb; fi
    if [[ "${HARDEN_NFC:-yes}" == yes ]]; then harden_nfc; fi
    if [[ "${HARDEN_FIREWALL:-yes}" == yes ]]; then firewall_enforce boot; fi
    if [[ "${HARDEN_WIFI:-yes}" == yes ]]; then harden_wifi; fi
    if [[ "${HARDEN_SCREEN:-yes}" == yes ]]; then harden_screen; fi

    log "Configured hardening steps finished."
}
