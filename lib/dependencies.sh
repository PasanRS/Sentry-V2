#!/bin/bash
# Map actual tool requirements to the package manager selected by os-release.

sentry_package_family() (
    local file="${1:-/etc/os-release}" candidate
    local ID= ID_LIKE=
    if [[ -r "$file" ]]; then source "$file"; fi
    local -a relatives=()
    read -ra relatives <<< "$ID_LIKE"
    for candidate in "$ID" "${relatives[@]}"; do
        case "$candidate" in
            debian|ubuntu|kali|parrot|linuxmint|pop) printf 'apt\n'; return ;;
            arch|archlinux|manjaro|endeavouros|garuda) printf 'pacman\n'; return ;;
        esac
    done
    printf 'provisioned\n'
)

sentry_packages_for() {
    local family="$1" tool="$2"
    case "$tool" in
        nft) echo nftables ;;
        ss|ip) echo iproute2 ;;
        lsusb) echo usbutils ;;
        iw) echo iw ;;
        modprobe|lsmod|rmmod) echo kmod ;;
        flock) echo util-linux ;;
        sysctl) if [[ "$family" == apt ]]; then echo procps; else echo procps-ng; fi ;;
        rfkill) if [[ "$family" == apt ]]; then echo rfkill; else echo util-linux; fi ;;
        notify-send) if [[ "$family" == apt ]]; then echo libnotify-bin; else echo libnotify; fi ;;
        dconf) if [[ "$family" == apt ]]; then echo dconf-cli; else echo dconf; fi ;;
        bluetoothctl) if [[ "$family" == apt ]]; then echo bluez; else printf '%s\n' bluez bluez-utils; fi ;;
        dhcpcd) if [[ "$family" == apt ]]; then echo dhcpcd-base; else echo dhcpcd; fi ;;
        ufw) echo ufw ;;
        python3) if [[ "$family" == apt ]]; then echo python3; else echo python; fi ;;
        sentry-tui-dependencies)
            if [[ "$family" == apt ]]; then
                printf '%s\n' python3-rich python3-textual
            else
                printf '%s\n' python-rich python-textual
            fi
            ;;
    esac
}

sentry_dependency_set() {
    printf '%s\n' ip ss lsmod modprobe rmmod sysctl flock python3
    if [[ "${INSTALL_TUI:-no}" == yes ]]; then printf 'sentry-tui-dependencies\n'; fi
    if [[ "${HARDEN_FIREWALL:-yes}" == yes ]]; then printf 'nft\n'; fi
    if [[ "${HARDEN_USB:-yes}" == yes || "${WATCH_USB:-yes}" == yes ]]; then printf 'lsusb\n'; fi
    if [[ "${HARDEN_BLUETOOTH:-yes}" == yes ]]; then printf 'rfkill\n'; fi
    if [[ "${HARDEN_BLUETOOTH:-yes}" == yes && -d /sys/class/bluetooth ]]; then
        printf 'bluetoothctl\n'
    fi
    if [[ "${HARDEN_WIFI:-yes}" == yes ]]; then printf 'iw\n'; fi
    if [[ "${NOTIFY_DESKTOP:-yes}" == yes ]]; then printf 'notify-send\n'; fi
    if [[ "${HARDEN_SCREEN:-yes}" == yes ]] && command -v gsettings >/dev/null &&
       gsettings list-schemas | awk '$0 == "org.gnome.desktop.screensaver" {found=1} END {exit !found}'; then
        printf 'dconf\n'
    fi
    if [[ "${INSTALL_UFW_TOOL:-no}" == yes ]]; then printf 'ufw\n'; fi
    if [[ "${HARDEN_DHCP_FALLBACK:-yes}" == yes ]] &&
       ! command -v dhclient >/dev/null && ! command -v dhcpcd >/dev/null; then
        printf 'dhcpcd\n'
    fi
    return 0
}

sentry_tui_available() {
    python3 -c 'import rich, textual; from importlib.metadata import version; assert tuple(map(int, version("textual").split(".")[:2])) >= (2, 1)' 2>/dev/null
}

sentry_missing_dependencies() {
    local tool
    while IFS= read -r tool; do
        if [[ "$tool" == sentry-tui-dependencies ]]; then
            if ! sentry_tui_available; then printf '%s\n' "$tool"; fi
        elif ! command -v "$tool" >/dev/null; then
            printf '%s\n' "$tool"
        fi
    done < <(sentry_dependency_set)
}

sentry_package_inventory() {
    case "$(sentry_package_family)" in
        apt)
            dpkg-query -W -f='${db:Status-Abbrev}\t${binary:Package}\t${Version}\n' |
                awk -F '\t' '$1 ~ /^ii/ {print $2, $3}' | LC_ALL=C sort
            ;;
        pacman) pacman -Q | LC_ALL=C sort ;;
        *) printf 'Native package inventory unavailable.\n' ;;
    esac
}

sentry_install_dependencies() {
    local family tool selection missing package candidate
    local -a packages=()
    missing=$(sentry_missing_dependencies) || return 1
    [[ -n "$missing" ]] || return 0
    family=$(sentry_package_family)
    if [[ "$family" == provisioned ]]; then
        err "No automatic package map for this host. Provision these commands and retry: ${missing//$'\n'/, }."
        return 1
    fi
    while IFS= read -r tool; do
        while IFS= read -r package; do packages+=("$package"); done < <(sentry_packages_for "$family" "$tool")
    done <<< "$missing"
    mapfile -t packages < <(printf '%s\n' "${packages[@]}" | LC_ALL=C sort -u)

    printf '\nMissing open-source tools\n%s\n' "$missing"
    case "$family" in
        apt)
            if [[ "$missing" == *sentry-tui-dependencies* ]]; then
                candidate=$(LC_ALL=C apt-cache policy python3-textual | awk '/Candidate:/ {print $2}')
                if [[ -z "$candidate" || "$candidate" == "(none)" ]] ||
                   ! dpkg --compare-versions "$candidate" ge 2.1; then
                    err "The configured APT repositories lack Textual 2.1 or newer. Disable INSTALL_TUI to install the Bash CLI."
                    return 1
                fi
            fi
            apt-get --simulate --no-remove --no-install-recommends install "${packages[@]}" || return 1
            ;;
        pacman)
            # Use the current sync database. Never mix a partial refresh with a package install.
            pacman -S --needed --print --print-format '%n %v' -- "${packages[@]}" || return 1
            ;;
    esac
    if ! read -r -p 'Install the packages shown above? [yes/no]: ' selection; then return 1; fi
    case "$selection" in yes|y|Y) ;; *) err "Dependency installation cancelled."; return 1 ;; esac
    case "$family" in
        apt) apt-get --no-remove --no-install-recommends install "${packages[@]}" || return 1 ;;
        pacman) pacman -S --needed -- "${packages[@]}" || return 1 ;;
    esac
    hash -r
    missing=$(sentry_missing_dependencies) || return 1
    if [[ -n "$missing" ]]; then
        err "Package installation completed but required commands are still missing: ${missing//$'\n'/, }."
        return 1
    fi
    sentry_package_inventory > "$SENTRY_STATE/packages-after-install"
}
