#!/bin/bash
# Map actual tool requirements to the package manager selected by os-release.

sentry_os_release_file() {
    if [[ -r /etc/os-release ]]; then
        printf '/etc/os-release\n'
    elif [[ -r /usr/lib/os-release ]]; then
        printf '/usr/lib/os-release\n'
    fi
}

sentry_os_identity() (
    local file="${1:-$(sentry_os_release_file)}"
    local ID= ID_LIKE= PRETTY_NAME=
    if [[ -n "$file" && -r "$file" ]]; then source "$file"; fi
    printf '%s\n' "${PRETTY_NAME:-${ID:-$(uname -s)}}"
)

sentry_package_family() (
    local file="${1:-$(sentry_os_release_file)}" candidate
    local ID= ID_LIKE=
    if [[ -n "$file" && -r "$file" ]]; then source "$file"; fi
    local -a relatives=()
    if [[ -e /run/ostree-booted ]]; then printf 'rpm-ostree\n'; return; fi
    read -ra relatives <<< "$ID_LIKE"
    for candidate in "$ID" "${relatives[@]}"; do
        case "$candidate" in
            debian|ubuntu|kali|parrot|linuxmint|pop|raksha) printf 'apt\n'; return ;;
            arch|archlinux|manjaro|endeavouros|garuda|cachyos) printf 'pacman\n'; return ;;
            opensuse*|suse|sles|sled) printf 'zypper\n'; return ;;
            fedora|rhel|centos|rocky|almalinux|ol|amzn)
                if command -v dnf >/dev/null; then printf 'dnf\n'; return; fi
                if command -v dnf5 >/dev/null; then printf 'dnf5\n'; return; fi
                if command -v yum >/dev/null; then printf 'yum\n'; return; fi
                printf 'dnf\n'; return ;;
            alpine) printf 'apk\n'; return ;;
            void) printf 'xbps-install\n'; return ;;
            gentoo) printf 'emerge\n'; return ;;
            nixos) printf 'nix\n'; return ;;
        esac
    done

    # An unfamiliar release ID can use the same manager. Check for its
    # installed-package database so a stray executable cannot select it.
    if [[ -f /var/lib/dpkg/status ]] && command -v apt-get >/dev/null; then
        printf 'apt\n'; return
    fi
    if [[ -d /var/lib/pacman/local ]] && command -v pacman >/dev/null; then
        printf 'pacman\n'; return
    fi
    if [[ -d /usr/lib/sysimage/rpm || -d /var/lib/rpm ]]; then
        for candidate in zypper dnf dnf5 yum; do
            if command -v "$candidate" >/dev/null; then printf '%s\n' "$candidate"; return; fi
        done
    fi
    if [[ -f /lib/apk/db/installed ]] && command -v apk >/dev/null; then printf 'apk\n'; return; fi
    if [[ -d /var/db/xbps ]] && command -v xbps-install >/dev/null; then printf 'xbps-install\n'; return; fi
    if [[ -d /var/db/pkg ]] && command -v emerge >/dev/null; then printf 'emerge\n'; return; fi
    if [[ -d /nix/store ]] && command -v nix >/dev/null; then printf 'nix\n'; return; fi
    printf 'unknown\n'
)

sentry_native_install_supported() {
    case "$1" in
        apt|pacman|dnf|dnf5|yum|zypper|apk|xbps-install) return 0 ;;
        *) return 1 ;;
    esac
}

sentry_report_host() {
    printf 'Detected OS: %s\n' "$(sentry_os_identity)"
    printf 'Kernel: %s\n' "$(uname -s)"
    printf 'Package manager: %s\n' "$(sentry_package_family)"
}

sentry_require_platform() {
    local manager missing executable
    sentry_report_host
    if [[ "$(uname -s)" != Linux ]]; then
        err "Sentry's host protection requires a Linux kernel."
        return 1
    fi
    if ! command -v systemctl >/dev/null ||
       ! systemctl show --property=Version --value >/dev/null 2>&1; then
        err "Sentry's boot and watchdog services require an active systemd system manager."
        return 1
    fi
    manager=$(sentry_package_family)
    missing=$(sentry_missing_dependencies) || return 1
    if [[ -n "$missing" ]]; then
        if ! sentry_native_install_supported "$manager"; then
            err "Detected package manager '$manager' has no automatic Sentry installer. Provision the missing tools before applying hardening: ${missing//$'\n'/, }."
            return 1
        fi
        executable="$manager"
        if [[ "$manager" == apt ]]; then executable=apt-get; fi
        if ! command -v "$executable" >/dev/null; then
            err "The detected native package manager is unavailable: $executable."
            return 1
        fi
    fi
}

sentry_packages_for() {
    local family="$1" tool="$2"
    case "$family" in
        apk)
            case "$tool" in
                nft) echo nftables ;;
                ip|ss) echo iproute2 ;;
                flock|rfkill) echo util-linux ;;
                modprobe|lsmod|rmmod) echo kmod ;;
                sysctl) echo procps-ng ;;
                lsusb) echo usbutils ;;
                notify-send) echo libnotify ;;
                bluetoothctl) echo bluez ;;
                usbguard) echo usbguard ;;
                sentry-tui-dependencies) printf '%s\n' py3-rich py3-textual ;;
                *) printf '%s\n' "$tool" ;;
            esac
            return
            ;;
        xbps-install)
            case "$tool" in
                nft) echo nftables ;;
                ip|ss) echo iproute2 ;;
                flock|rfkill) echo util-linux ;;
                modprobe|lsmod|rmmod) echo kmod ;;
                sysctl) echo procps-ng ;;
                lsusb) echo usbutils ;;
                notify-send) echo libnotify ;;
                bluetoothctl) echo bluez ;;
                usbguard) echo usbguard ;;
                sentry-tui-dependencies) printf '%s\n' python3-rich python3-textual ;;
                *) printf '%s\n' "$tool" ;;
            esac
            return
            ;;
        dnf|dnf5|yum|zypper)
            case "$tool" in
                nft) echo nftables ;;
                ip|ss) if [[ "$family" == zypper ]]; then echo iproute2; else echo iproute; fi ;;
                flock|rfkill) echo util-linux ;;
                modprobe|lsmod|rmmod) echo kmod ;;
                sysctl) if [[ "$family" == zypper ]]; then echo procps; else echo procps-ng; fi ;;
                lsusb) echo usbutils ;;
                notify-send) if [[ "$family" == zypper ]]; then echo libnotify-tools; else echo libnotify; fi ;;
                bluetoothctl) echo bluez ;;
                usbguard) echo usbguard ;;
                sentry-tui-dependencies) printf '%s\n' 'python3dist(rich)' 'python3dist(textual) >= 2.1' ;;
                *) printf '%s\n' "$tool" ;;
            esac
            return
            ;;
    esac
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
        usbguard) echo usbguard ;;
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
    if [[ "${HARDEN_BLUETOOTH:-yes}" == yes && "${BLUETOOTH_POLICY:-private}" == private && -d /sys/class/bluetooth ]]; then
        printf 'bluetoothctl\n'
    fi
    if [[ "${HARDEN_WIFI:-yes}" == yes ]]; then printf 'iw\n'; fi
    if [[ "${NOTIFY_DESKTOP:-yes}" == yes ]]; then printf 'notify-send\n'; fi
    if [[ "${HARDEN_SCREEN:-yes}" == yes ]] && command -v gsettings >/dev/null &&
       gsettings list-schemas | awk '$0 == "org.gnome.desktop.screensaver" {found=1} END {exit !found}'; then
        printf 'dconf\n'
    fi
    if [[ "${INSTALL_UFW_TOOL:-no}" == yes ]]; then printf 'ufw\n'; fi
    if [[ "${INSTALL_USBGUARD:-no}" == yes ]]; then printf 'usbguard\n'; fi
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
        dnf|dnf5|yum|zypper|rpm-ostree) rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\n' | LC_ALL=C sort ;;
        *) printf 'Native package inventory unavailable.\n' ;;
    esac
}

sentry_install_dependencies() {
    local family tool selection missing package candidate executable
    local -a packages=()
    missing=$(sentry_missing_dependencies) || return 1
    [[ -n "$missing" ]] || return 0
    family=$(sentry_package_family)
    if ! sentry_native_install_supported "$family"; then
        err "No automatic package map for this host. Provision these commands and retry: ${missing//$'\n'/, }."
        return 1
    fi
    executable="$family"
    if [[ "$family" == apt ]]; then executable=apt-get; fi
    if ! command -v "$executable" >/dev/null; then
        err "The detected native package manager is unavailable: $executable."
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
        dnf|dnf5|yum)
            # DNF/Yum display their solver transaction before any package is installed.
            printf 'Requested repository capabilities:\n'
            printf '  %s\n' "${packages[@]}"
            ;;
        zypper)
            zypper --non-interactive install --dry-run --no-recommends -- "${packages[@]}" || return 1
            ;;
        apk)
            apk add --simulate -- "${packages[@]}" || return 1
            ;;
        xbps-install)
            xbps-install -n -- "${packages[@]}" || return 1
            ;;
    esac
    if ! read -r -p 'Install the packages shown above? [yes/no]: ' selection; then return 1; fi
    case "$selection" in yes|y|Y) ;; *) err "Dependency installation cancelled."; return 1 ;; esac
    case "$family" in
        apt) apt-get --no-remove --no-install-recommends install "${packages[@]}" || return 1 ;;
        pacman) pacman -S --needed -- "${packages[@]}" || return 1 ;;
        dnf|dnf5|yum) "$family" install -- "${packages[@]}" || return 1 ;;
        zypper) zypper install --no-recommends -- "${packages[@]}" || return 1 ;;
        apk) apk add -- "${packages[@]}" || return 1 ;;
        xbps-install) xbps-install -y -- "${packages[@]}" || return 1 ;;
    esac
    hash -r
    missing=$(sentry_missing_dependencies) || return 1
    if [[ -n "$missing" ]]; then
        err "Package installation completed but required commands are still missing: ${missing//$'\n'/, }."
        return 1
    fi
    sentry_package_inventory > "$SENTRY_STATE/packages-after-install"
}
