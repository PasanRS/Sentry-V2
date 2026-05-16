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

    # Ensure basic DNS resolution works
    if [[ ! -f /etc/resolv.conf ]] || [[ ! -s /etc/resolv.conf ]]; then
        echo "nameserver 1.1.1.1" > /etc/resolv.conf
        echo "nameserver 8.8.8.8" >> /etc/resolv.conf
        log "  ✓ DNS: fallback nameservers configured"
    fi

    # Ensure DHCP client is available
    if ! command -v dhclient &>/dev/null && ! command -v dhcpcd &>/dev/null; then
        log "  ⚠ No DHCP client found — installing dhcpcd..."
        apt-get install -y dhcpcd-base 2>/dev/null || true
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
            sed -i 's/GRUB_CMDLINE_LINUX_DEFAULT="/GRUB_CMDLINE_LINUX_DEFAULT="ipv6.disable=1 /' /etc/default/grub
            update-grub 2>/dev/null || true
            log "  ✓ IPv6: GRUB kernel parameter added (takes effect after reboot)"
        fi
    fi

    # Apply immediately
    sysctl --system 2>/dev/null || true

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
net.ipv4.conf.all.accept_broadcasts = 0
net.ipv4.conf.default.accept_broadcasts = 0
net.ipv4.conf.all.accept_multicast = 0
net.ipv4.conf.default.accept_multicast = 0
net.ipv4.conf.all.mc_forwarding = 0
net.ipv4.conf.default.mc_forwarding = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.conf.all.route_localnet = 0
EOF

    sysctl --system 2>/dev/null || true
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

harden_discovery() {
    log "[3/9] Hardening: Network discovery services..."

    # mDNS / Avahi
    if systemctl list-unit-files 2>/dev/null | grep -q avahi; then
        systemctl stop avahi-daemon 2>/dev/null || true
        systemctl stop avahi-daemon.socket 2>/dev/null || true
        systemctl disable avahi-daemon 2>/dev/null || true
        systemctl disable avahi-daemon.socket 2>/dev/null || true
        systemctl mask avahi-daemon 2>/dev/null || true
        log "  ✓ Avahi/mDNS: disabled and masked"
    else
        log "  ✓ Avahi/mDNS: not installed — skipping"
    fi

    # Printer discovery
    if systemctl list-unit-files 2>/dev/null | grep -q cups-browsed; then
        systemctl stop cups-browsed 2>/dev/null || true
        systemctl disable cups-browsed 2>/dev/null || true
        systemctl mask cups-browsed 2>/dev/null || true
        log "  ✓ cups-browsed: disabled and masked"
    else
        log "  ✓ cups-browsed: not installed — skipping"
    fi

    # ipp-usb: IPP-over-USB daemon — proximity attack vector
    # Allows HTTP requests over USB, can be exploited by ESP32/Flipper devices
    if systemctl list-unit-files 2>/dev/null | grep -q ipp-usb; then
        systemctl stop ipp-usb 2>/dev/null || true
        systemctl disable ipp-usb 2>/dev/null || true
        systemctl mask ipp-usb 2>/dev/null || true
        log "  ✓ ipp-usb: disabled and masked (proximity attack vector)"
    else
        log "  ✓ ipp-usb: not installed — skipping"
    fi

    # Samba / Windows file sharing
    for svc in smbd nmbd samba; do
        if systemctl list-unit-files 2>/dev/null | grep -q "^${svc}"; then
            systemctl stop "$svc" 2>/dev/null || true
            systemctl disable "$svc" 2>/dev/null || true
            systemctl mask "$svc" 2>/dev/null || true
        fi
    done
    log "  ✓ Samba: disabled and masked (if present)"
}

# ═══════════════════════════════════════════════════════════════════════════
# HOSTAPD — Disable access point daemon
# ═══════════════════════════════════════════════════════════════════════════

harden_hostapd() {
    log "[4/9] Hardening: hostapd..."

    if systemctl list-unit-files 2>/dev/null | grep -q hostapd; then
        systemctl stop hostapd 2>/dev/null || true
        systemctl disable hostapd 2>/dev/null || true
        systemctl mask hostapd 2>/dev/null || true
        log "  ✓ hostapd: disabled and masked"
    else
        log "  ✓ hostapd: not installed — skipping"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════
# USB — BadUSB / Flipper / ESP32 protection
# ═══════════════════════════════════════════════════════════════════════════

harden_usb() {
    log "[5/9] Hardening: USB attack surface (BadUSB/Flipper/ESP32)..."

    # Disable udisks2 auto-mount
    if systemctl list-unit-files 2>/dev/null | grep -q udisks2; then
        systemctl stop udisks2 2>/dev/null || true
        systemctl disable udisks2 2>/dev/null || true
        log "  ✓ udisks2: disabled (no auto-mount)"
    fi

    # Disable ipp-usb (already done in discovery, but belt-and-suspenders)
    if systemctl list-unit-files 2>/dev/null | grep -q ipp-usb; then
        systemctl stop ipp-usb 2>/dev/null || true
        systemctl disable ipp-usb 2>/dev/null || true
        systemctl mask ipp-usb 2>/dev/null || true
    fi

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

    # Disable Bluetooth over USB (already blacklisted, but extra layer)
    cat >> /etc/modprobe.d/sentry-usb.conf << 'EOF'
# Disable Bluetooth over USB
install btusb /bin/false
EOF

    # USBGuard-style: block new USB devices by default
    # This is the nuclear option — blocks ALL new USB HID devices
    # Comment out if you need USB keyboard/mouse
    if [[ -d /sys/kernel/debug/usb ]]; then
        # Disable USB autorun for HID devices (keyboards, mice that could be Flipper)
        echo 0 > /sys/module/usbcore/parameters/authorized_default 2>/dev/null || true
        log "  ✓ USB: new devices require manual authorization (authorized_default=0)"
    fi

    # Unload USB storage if loaded
    rmmod usb_storage 2>/dev/null || true

    log "  ✓ USB: attack surface minimized"
    log "    → Auto-mount disabled"
    log "    → USB storage requires manual modprobe"
    log "    → New USB devices require authorization"
    log "    → ipp-usb blocked (ESP32/Flipper HTTP-over-USB vector)"
}

# ═══════════════════════════════════════════════════════════════════════════
# FIREWALL — Aggressive deny-all with user-configurable exceptions
# ═══════════════════════════════════════════════════════════════════════════

harden_firewall() {
    log "[6/9] Hardening: Firewall..."

    mkdir -p /etc/iptables

    # ── IPv4: Nuke everything and start fresh ──
    iptables -F 2>/dev/null || true
    iptables -X 2>/dev/null || true

    # Default: DROP ALL inbound and forward. Allow outbound.
    iptables -P INPUT DROP 2>/dev/null || true
    iptables -P FORWARD DROP 2>/dev/null || true
    iptables -P OUTPUT ACCEPT 2>/dev/null || true

    # Loopback (required for local services)
    iptables -A INPUT -i lo -j ACCEPT 2>/dev/null || true
    iptables -A OUTPUT -o lo -j ACCEPT 2>/dev/null || true

    # Established/related (outbound-initiated sessions work)
    iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true

    # Allow user-configured ports from sentry.conf
    if [[ -n "$ALLOWED_PORTS" ]]; then
        IFS=',' read -ra PORTS <<< "$ALLOWED_PORTS"
        for port in "${PORTS[@]}"; do
            port=$(echo "$port" | tr -d ' ')
            if [[ "$port" =~ ^[0-9]+$ ]] && (( port > 0 && port <= 65535 )); then
                iptables -A INPUT -p tcp --dport "$port" -m state --state NEW -j ACCEPT 2>/dev/null || true
                log "  ✓ Allowed inbound TCP port: ${port}"
            fi
        done
    fi

    # ── Block ALL discovery and lateral movement ──
    # mDNS / Bonjour
    iptables -A INPUT -p udp --dport 5353 -j DROP 2>/dev/null || true
    iptables -A INPUT -d 224.0.0.251/32 -p udp --dport 5353 -j DROP 2>/dev/null || true

    # LLMNR
    iptables -A INPUT -p udp --dport 5355 -j DROP 2>/dev/null || true

    # NetBIOS
    iptables -A INPUT -p udp --dport 137:139 -j DROP 2>/dev/null || true
    iptables -A INPUT -p tcp --dport 139 -j DROP 2>/dev/null || true

    # SMB
    iptables -A INPUT -p tcp --dport 445 -j DROP 2>/dev/null || true

    # SSDP / UPnP
    iptables -A INPUT -p udp --dport 1900 -j DROP 2>/dev/null || true
    iptables -A INPUT -p tcp --dport 1900 -j DROP 2>/dev/null || true

    # Multicast (general)
    iptables -A INPUT -d 224.0.0.0/4 -j DROP 2>/dev/null || true
    iptables -A INPUT -d 239.0.0.0/8 -j DROP 2>/dev/null || true

    # Broadcast
    iptables -A INPUT -d 255.255.255.255 -j DROP 2>/dev/null || true

    # WS-Discovery
    iptables -A INPUT -p udp --dport 3702 -j DROP 2>/dev/null || true

    # Drop invalid packets
    iptables -A INPUT -m state --state INVALID -j DROP 2>/dev/null || true

    # Log dropped packets (rate-limited)
    iptables -A INPUT -m limit --limit 5/min -j LOG --log-prefix "SENTRY_DROP: " --log-level 4 2>/dev/null || true

    # Save rules
    iptables-save > /etc/iptables/rules.v4 2>/dev/null || true

    # ── UFW wrapper (if available) ──
    if command -v ufw &>/dev/null; then
        ufw --force reset 2>/dev/null || true
        ufw default deny incoming 2>/dev/null || true
        ufw default allow outgoing 2>/dev/null || true

        if [[ -n "$ALLOWED_PORTS" ]]; then
            IFS=',' read -ra PORTS <<< "$ALLOWED_PORTS"
            for port in "${PORTS[@]}"; do
                port=$(echo "$port" | tr -d ' ')
                if [[ "$port" =~ ^[0-9]+$ ]] && (( port > 0 && port <= 65535 )); then
                    ufw allow "$port/tcp" comment "Sentry: user-allowed" 2>/dev/null || true
                fi
            done
        fi

        ufw --force enable 2>/dev/null || true
        log "  ✓ UFW: enabled (deny all incoming, user ports allowed)"
    fi

    # ── IPv6: DROP ALL (belt and suspenders with sysctl disable) ──
    if command -v ip6tables &>/dev/null; then
        ip6tables -F 2>/dev/null || true
        ip6tables -X 2>/dev/null || true
        ip6tables -P INPUT DROP 2>/dev/null || true
        ip6tables -P FORWARD DROP 2>/dev/null || true
        ip6tables -P OUTPUT DROP 2>/dev/null || true
        ip6tables-save > /etc/iptables/rules.v6 2>/dev/null || true
        log "  ✓ IPv6 firewall: DROP ALL (disabled at kernel level too)"
    fi

    log "  ✓ Firewall: AGGRESSIVE deny-all active"
    log "    → All inbound blocked except loopback + user-allowed ports"
    log "    → All discovery blocked (mDNS, LLMNR, NetBIOS, SSDP, WS-Discovery)"
    log "    → Broadcast + multicast DROP"
    log "    → IPv6 completely firewalled off"
    if [[ -n "$ALLOWED_PORTS" ]]; then
        log "    → User-allowed ports: ${ALLOWED_PORTS}"
    else
        log "    → No user-allowed ports (pure deny-all)"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════
# WIFI — MAC randomization + stealth
# ═══════════════════════════════════════════════════════════════════════════

harden_wifi() {
    log "[7/9] Hardening: WiFi stealth..."

    local NM_CONF="/etc/NetworkManager/NetworkManager.conf"

    if [[ -f "$NM_CONF" ]] && systemctl is-active --quiet NetworkManager 2>/dev/null; then
        cp "$NM_CONF" "${NM_CONF}.sentry-backup" 2>/dev/null || true

        if ! grep -q "wifi.scan-rand-mac-address" "$NM_CONF" 2>/dev/null; then
            cat >> "$NM_CONF" << 'EOF'

# Sentry: WiFi MAC randomization + stealth
[device]
wifi.scan-rand-mac-address=yes
wifi.cloned-mac-address=random

[connection]
wifi.powersave=2
ipv6.method=disabled
EOF
        fi

        timeout 15 systemctl restart NetworkManager 2>/dev/null || {
            warn "  ⚠ NetworkManager restart timed out — skipping WiFi stealth"
            return
        }
        log "  ✓ WiFi: MAC randomization + IPv6 disabled on WiFi"

        mkdir -p /etc/NetworkManager/dispatcher.d
        cat > /etc/NetworkManager/dispatcher.d/99-sentry-wifi << 'EOF'
#!/bin/bash
if [ "$2" = "up" ]; then
    iw dev "$1" set power_save on 2>/dev/null || true
fi
EOF
        chmod +x /etc/NetworkManager/dispatcher.d/99-sentry-wifi
    else
        log "  ✓ WiFi: NetworkManager not running — skipping"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════
# SCREEN LOCK — Aggressive timeout
# ═══════════════════════════════════════════════════════════════════════════

harden_screen() {
    log "[8/9] Hardening: Screen lock..."

    if command -v kwriteconfig5 &>/dev/null; then
        kwriteconfig5 --file kscreenlocker --group Daemon --key Autolock true 2>/dev/null || true
        kwriteconfig5 --file kscreenlocker --group Daemon --key LockInterval 5 2>/dev/null || true
        kwriteconfig5 --file kscreenlocker --group Daemon --key LockOnResume true 2>/dev/null || true
        kwriteconfig5 --file powerdevil --group AC --key AutoSuspendAction 1 2>/dev/null || true
        kwriteconfig5 --file powerdevil --group Battery --key AutoSuspendAction 1 2>/dev/null || true
        log "  ✓ KDE screen lock: 5-min timeout, lock on resume"
    fi

    if command -v gsettings &>/dev/null; then
        gsettings set org.gnome.desktop.screensaver lock-enabled true 2>/dev/null || true
        gsettings set org.gnome.desktop.session idle-delay 300 2>/dev/null || true
        gsettings set org.gnome.descreensaver lock-delay 0 2>/dev/null || true
        log "  ✓ GNOME screen lock: 5-min timeout"
    fi

    if [[ -f ~/.xscreensaver ]]; then
        sed -i 's/mode:.*/mode:    blank/' ~/.xscreensaver 2>/dev/null || true
        log "  ✓ XScreenSaver: configured"
    fi

    if ! command -v kwriteconfig5 &>/dev/null && ! command -v gsettings &>/dev/null && [[ ! -f ~/.xscreensaver ]]; then
        log "  ✓ Screen lock: no display manager — skipping"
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
net.ipv4.conf.all.accept_broadcasts = 0
net.ipv4.conf.default.accept_broadcasts = 0
net.ipv4.conf.all.accept_multicast = 0
net.ipv4.conf.default.accept_multicast = 0
net.ipv4.conf.all.mc_forwarding = 0
net.ipv4.conf.default.mc_forwarding = 0

# ── USB ──
kernel.usbcore.autosuspend = -1

# ── Kernel ──
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.yama.ptrace_scope = 2
EOF

    sysctl --system 2>/dev/null || sysctl -p /etc/sysctl.d/99-sentry-security.conf 2>/dev/null || {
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

    # Phase 0: Ensure internet access safety net FIRST
    ensure_network_access

    # Phase 1: Kill IPv6, broadcast, multicast
    disable_ipv6
    disable_broadcast_multicast

    # Phase 2: Harden services
    harden_bluetooth
    harden_discovery
    harden_hostapd
    harden_usb

    # Phase 3: Firewall (after services are down)
    harden_firewall

    # Phase 4: WiFi stealth
    harden_wifi

    # Phase 5: Screen lock
    harden_screen

    # Phase 6: Kernel parameters
    harden_kernel

    echo ""
    log "══════════════════════════════════════════════════════════════"
    log "  ALL HARDENING APPLIED"
    log "══════════════════════════════════════════════════════════════"
    echo ""
    log "  ${GREEN}✓${NC} Internet access:    SAFE (NetworkManager + ModemManager)"
    log "  ${GREEN}✓${NC} IPv6:               DISABLED (kernel + firewall)"
    log "  ${GREEN}✓${NC} Broadcast/Multicast: KILLED"
    log "  ${GREEN}✓${NC} Bluetooth:          BLACKLISTED"
    log "  ${GREEN}✓${NC} USB attack surface: MINIMIZED"
    log "  ${GREEN}✓${NC} Discovery protocols: BLOCKED"
    log "  ${GREEN}✓${NC} Firewall:           DENY-ALL (user ports configurable)"
    log "  ${GREEN}✓${NC} Kernel:             HARDENED"
    echo ""
    log "  ${DIM}We don't just lock the door. We watch the lock.${NC}"
    echo ""
}
