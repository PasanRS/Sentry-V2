#!/bin/bash
# Query the resolver owner and persist only explicit, host-local DNS decisions.

dns_active_profile() {
    command -v nmcli >/dev/null && command -v ip >/dev/null || return 1
    local route connections device uuid
    route=$(ip -o -4 route show default | awk '$1 == "default" && !found {for(i=1;i<NF;i++) if($i=="dev") {print $(i+1); found=1; break}}') || return 1
    [[ -n "$route" ]] || return 1
    connections=$(nmcli --escape no -t -f UUID,DEVICE connection show --active 2>/dev/null) || return 1
    while IFS=: read -r uuid device; do
        if [[ "$device" == "$route" && "$uuid" =~ ^[[:xdigit:]-]{36}$ ]]; then
            printf '%s %s\n' "$uuid" "$device"
            return 0
        fi
    done <<< "$connections"
    return 1
}

dns_capture_original() {
    local destination="$1" active profile device
    if active=$(dns_active_profile); then
        read -r profile device <<< "$active"
        printf 'networkmanager\n%s\n%s\n' "$profile" "$device" > "$destination/owner"
        nmcli --get-values ipv4.dns connection show uuid "$profile" > "$destination/ipv4-dns"
        nmcli --get-values ipv4.ignore-auto-dns connection show uuid "$profile" > "$destination/ipv4-ignore"
        nmcli --get-values ipv6.dns connection show uuid "$profile" > "$destination/ipv6-dns"
        nmcli --get-values ipv6.ignore-auto-dns connection show uuid "$profile" > "$destination/ipv6-ignore"
    elif command -v resolvectl >/dev/null &&
         systemctl is-active --quiet systemd-resolved.service; then
        printf 'resolved\n' > "$destination/owner"
    elif [[ ! -L /etc/resolv.conf ]]; then
        printf 'file\n' > "$destination/owner"
    else
        printf 'external\n' > "$destination/owner"
    fi
}

dns_show_effective() {
    local recorded="$1" owner device
    local -a settings
    mapfile -t settings < "$recorded/owner"
    owner="${settings[0]}"
    case "$owner" in
        networkmanager)
            device="${settings[2]}"
            nmcli --get-values IP4.DNS,IP6.DNS device show "$device" 2>/dev/null || true
            cat "$recorded/ipv4-dns"
            ;;
        resolved)
            resolvectl dns 2>/dev/null | awk '{sub(/^[^:]*: */, ""); if (NF) print}' || true
            ;;
        file|external)
            if [[ -r /etc/resolv.conf ]]; then
                awk '$1 == "nameserver" {print $2}' /etc/resolv.conf
            fi
            ;;
    esac
}

dns_restore_file() {
    local path="$1"
    local original="$SENTRY_ORIGINAL/files$path"
    if [[ -f "$original" ]]; then
        cp -a --remove-destination -- "$original" "$path"
    else
        rm -f -- "$path"
    fi
}

dns_restore() {
    [[ -f "$SENTRY_STATE/dns-changed" ]] || return 0
    local recorded="$SENTRY_ORIGINAL/dns" profile device
    local -a settings
    mapfile -t settings < "$recorded/owner"
    case "${settings[0]}" in
        networkmanager)
            profile="${settings[1]}" device="${settings[2]}"
            nmcli connection modify uuid "$profile"                 ipv4.dns "$(<"$recorded/ipv4-dns")"                 ipv4.ignore-auto-dns "$(<"$recorded/ipv4-ignore")" \
                ipv6.dns "$(<"$recorded/ipv6-dns")" \
                ipv6.ignore-auto-dns "$(<"$recorded/ipv6-ignore")" || return 1
            if nmcli --get-values GENERAL.STATE device show "$device" | awk '/^100/ {found=1} END {exit !found}'; then
                nmcli device reapply "$device" || return 1
            fi
            ;;
        resolved)
            dns_restore_file /etc/systemd/resolved.conf.d/90-sentry-dns.conf || return 1
            systemctl try-restart systemd-resolved.service || return 1
            ;;
        file)
            [[ ! -L /etc/resolv.conf ]] || { err "Resolver ownership changed since installation."; return 1; }
            dns_restore_file /etc/resolv.conf || return 1
            ;;
    esac
    rm -f -- "$SENTRY_STATE/dns-changed"
}

dns_ipv4_valid() {
    local octet
    local -a parts
    [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
    IFS=. read -ra parts <<< "$1"
    for octet in "${parts[@]}"; do
        (( 10#$octet <= 255 )) || return 1
    done
}

dns_describe_source() {
    local recorded="$1" owner profile device domains="" manual=""
    local -a settings
    mapfile -t settings < "$recorded/owner"
    owner="${settings[0]}"
    case "$owner" in
        networkmanager)
            profile="${settings[1]}"
            device="${settings[2]}"
            local cname
            cname=$(nmcli -g connection.id connection show uuid "$profile" 2>/dev/null || echo "$profile")
            manual=$(cat "$recorded/ipv4-dns" "$recorded/ipv6-dns" 2>/dev/null | awk 'NF' | paste -sd ', ' -)
            domains=$(nmcli -g IP4.DOMAIN,IP6.DOMAIN device show "$device" 2>/dev/null | awk 'NF' | paste -sd ', ' -)
            printf '  Owner:           NetworkManager (profile: %s, device: %s)\n' "$cname" "$device"
            if [[ -n "$manual" ]]; then
                printf '  Manual override: %s\n' "$manual"
            fi
            if [[ -n "$domains" ]]; then
                printf '  Search domains:  %s\n' "$domains"
            fi
            ;;
        resolved)
            domains=$(resolvectl domain 2>/dev/null | awk '{sub(/^[^:]*: */, ""); if (NF) print}' | paste -sd ', ' -)
            printf '  Owner:           systemd-resolved\n'
            if [[ -n "$domains" ]]; then
                printf '  Search/VPN doms: %s\n' "$domains"
            fi
            ;;
        file)
            domains=$(awk '$1 == "search" || $1 == "domain" {$1=""; print}' /etc/resolv.conf 2>/dev/null | xargs || true)
            printf '  Owner:           static /etc/resolv.conf\n'
            if [[ -n "$domains" ]]; then
                printf '  Search domains:  %s\n' "$domains"
            fi
            ;;
        external)
            printf '  Owner:           external symlink (%s)\n' "$(readlink -f /etc/resolv.conf 2>/dev/null || echo unknown)"
            ;;
    esac
}

dns_detect_vpn() {
    local found=""
    if command -v nmcli >/dev/null 2>&1; then
        found=$(nmcli -t -f NAME,TYPE,DEVICE connection show --active 2>/dev/null |
            awk -F: '$2 ~ /^(vpn|wireguard|tun)$/ {print $1 " (" $2 " on " $3 ")"}' || true)
    fi
    if command -v ip >/dev/null 2>&1; then
        local ifaces
        ifaces=$(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | grep -E '^(tun|tap|wg|tailscale|nordlynx|mullvad|proton|ppp)' || true)
        if [[ -n "$ifaces" ]]; then
            while IFS= read -r i; do
                [[ -n "$i" ]] && found="${found:+${found}$'\n'}interface: $i"
            done <<< "$ifaces"
        fi
    fi
    printf '%s' "$found"
}

dns_collect_preinstall_log() {
    local recorded="$1"
    local log_path="/var/log/sentry-preinstall-network.log"
    local backup_copy="$recorded/preinstall-network.log"
    local vpn_info current_dns
    vpn_info=$(dns_detect_vpn || true)
    current_dns=$(dns_show_effective "$recorded" 2>/dev/null | awk 'NF' | LC_ALL=C sort -u || true)
    {
        echo "=== Sentry V2 Pre-Install Network, VPN & DNS Audit ==="
        echo "Timestamp: $(date -Is)"
        echo ""
        echo "[Resolver Owner & Search Domains]"
        dns_describe_source "$recorded"
        echo ""
        echo "[Active Nameservers]"
        if [[ -n "$current_dns" ]]; then
            printf '%s\n' "$current_dns"
        else
            echo "(none detected)"
        fi
        echo ""
        echo "[Detected VPN Profiles / Tunnel Interfaces]"
        if [[ -n "$vpn_info" ]]; then
            printf '%s\n' "$vpn_info"
        else
            echo "(none active)"
        fi
        echo ""
        echo "[/etc/resolv.conf Snapshot]"
        if [[ -L /etc/resolv.conf ]]; then
            echo "symlink -> $(readlink -f /etc/resolv.conf 2>/dev/null || echo unknown)"
        fi
        if [[ -r /etc/resolv.conf ]]; then
            cat /etc/resolv.conf
        else
            echo "(unreadable or absent)"
        fi
    } > "$backup_copy"
    cp -f "$backup_copy" "$log_path" 2>/dev/null || true
    chmod 0600 "$backup_copy" "$log_path" 2>/dev/null || true
}

dns_configure_initial() {
    [[ "${HARDEN_DNS:-yes}" == yes && ! -f "$SENTRY_STATE/dns-decision" ]] || return 0
    local recorded="$SENTRY_ORIGINAL/dns" current choice profile device temporary vpn_info
    local -a settings
    mapfile -t settings < "$recorded/owner"
    dns_collect_preinstall_log "$recorded"
    current=$(dns_show_effective "$recorded" | awk 'NF' | LC_ALL=C sort -u) || return 1
    vpn_info=$(dns_detect_vpn || true)

    local primary fallback
    { read -r primary; read -r fallback; } < "$SCRIPT_DIR/config/public-resolvers"
    if ! dns_ipv4_valid "$primary" || ! dns_ipv4_valid "$fallback"; then
        err "Invalid DNS addresses in the installer resolver data."
        return 1
    fi

    if [[ -n "$current" || -n "$vpn_info" ]]; then
        echo ""
        warn "WARNING: Existing DNS / VPN settings detected and logged to /var/log/sentry-preinstall-network.log:"
        dns_describe_source "$recorded"
        printf '  Active DNS:      %s\n' "${current:+$(printf '%s\n' "$current" | paste -sd ', ' -)}"
        if [[ -n "$vpn_info" ]]; then
            printf '  Active VPN/Tun:  %s\n' "$(printf '%s\n' "$vpn_info" | paste -sd ', ' -)"
        fi
        echo "  Verify whether YOU intentionally configured or acknowledge these nameservers / VPN rules."
        echo "  Unknown or unverified nameservers can redirect traffic or leak queries."
        if ! read -r -p "Keep these as-is, or harden with Cloudflare secure DNS ($primary, $fallback + DoT)? [keep/harden, default: keep]: " choice; then
            choice=keep
        fi
        case "$choice" in
            harden|replace|h|H|r|R) ;;
            *)
                dns_flush_cache
                printf 'keep\n' > "$SENTRY_STATE/dns-decision"
                log "Flushed DNS cache and preserved user-acknowledged DNS/VPN settings (audit saved to /var/log/sentry-preinstall-network.log)."
                return 0
                ;;
        esac
    else
        log "No nameservers configured — applying Cloudflare secure DNS defaults ($primary, $fallback)."
    fi

    if [[ "${settings[0]}" == external ]]; then
        warn "The resolver is managed by an unrecognized service. Preserving its configuration."
        return 0
    fi

    : > "$SENTRY_STATE/dns-changed"
    local applied=no
    case "${settings[0]}" in
        networkmanager)
            profile="${settings[1]}" device="${settings[2]}"
            local -a nm_args=(
                ipv4.dns "$primary,$fallback"
                ipv4.ignore-auto-dns yes
                ipv6.dns ""
                ipv6.ignore-auto-dns yes
            )
            if [[ "${DNS_OVER_TLS:-yes}" == yes ]]; then
                nm_args+=(connection.dns-over-tls 1)
            fi
            if nmcli connection modify uuid "$profile" "${nm_args[@]}" &&
               nmcli device reapply "$device"; then applied=yes; fi
            ;;
        resolved)
            mkdir -p /etc/systemd/resolved.conf.d
            if [[ "${DNS_OVER_TLS:-yes}" == yes ]]; then
                cat > /etc/systemd/resolved.conf.d/90-sentry-dns.conf <<EOF
[Resolve]
DNS=${primary}#security.cloudflare-dns.com ${fallback}#one.one.one.one
FallbackDNS=${fallback}#one.one.one.one
DNSOverTLS=opportunistic
EOF
            else
                printf '[Resolve]\nDNS=%s %s\n' "$primary" "$fallback" > /etc/systemd/resolved.conf.d/90-sentry-dns.conf
            fi
            if systemctl restart systemd-resolved.service; then applied=yes; fi
            ;;
        file)
            temporary=$(mktemp /etc/.sentry-resolv.XXXXXXXX) || return 1
            if [[ -f /etc/resolv.conf ]]; then
                awk '$1 != "nameserver"' /etc/resolv.conf > "$temporary"
            fi
            printf 'nameserver %s\nnameserver %s\n' "$primary" "$fallback" >> "$temporary"
            chmod 0644 "$temporary"
            if mv -Tf -- "$temporary" /etc/resolv.conf; then applied=yes; fi
            ;;
    esac
    if [[ "$applied" != yes ]] || ! timeout 12 getent ahosts example.com >/dev/null; then
        dns_restore || { err "DNS change failed and could not be reversed."; return 1; }
        err "DNS lookup failed after applying the Sentry defaults. Original DNS restored."
        return 1
    fi
    printf 'replace\n' > "$SENTRY_STATE/dns-decision"
    printf '%s\n%s\n' "$primary" "$fallback" | LC_ALL=C sort -u > "$SENTRY_STATE/dns-approved"
    log "Applied and verified Cloudflare secure DNS ($primary / $fallback${DNS_OVER_TLS:+, DoT=${DNS_OVER_TLS}})."
}

dns_check_integrity() {
    [[ "${WATCH_DNS:-yes}" == yes && -f "$SENTRY_STATE/dns-approved" ]] || return 0
    [[ -f "$SENTRY_ORIGINAL/dns/owner" ]] || return 0
    local observed expected
    observed=$(dns_show_effective "$SENTRY_ORIGINAL/dns" | awk 'NF' | sed 's/#.*//' | LC_ALL=C sort -u) || return 0
    expected=$(<"$SENTRY_STATE/dns-approved")
    if [[ -n "$observed" && "$observed" != "$expected" ]]; then
        throttled_alert "DNS CONFIGURATION CHANGED" \
            "Active nameservers ($(printf '%s' "$observed" | paste -sd ',' -)) differ from approved Sentry DNS ($(printf '%s' "$expected" | paste -sd ',' -))."
    fi
}

dns_flush_cache() {
    if command -v resolvectl >/dev/null && systemctl is-active --quiet systemd-resolved.service; then
        resolvectl flush-caches || warn "Could not flush the systemd-resolved cache."
    fi
}
