#!/bin/bash
# No package, service, or firewall changes. The installer functions are mocked.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
temporary=$(mktemp -d)
trap 'rm -rf -- "$temporary"' EXIT
source "$repo/sentry.sh" "" >/dev/null
manager_is() {
    printf '%b\n' "$1" > "$temporary/os-release"
    test "$(sentry_package_family "$temporary/os-release")" = "$2"
}
manager_is 'ID=raksha\nID_LIKE=debian' apt
manager_is 'ID=manjaro' pacman
manager_is 'ID=fedora' dnf
manager_is 'ID=opensuse-tumbleweed' zypper
manager_is 'ID=alpine' apk
manager_is 'ID=void' xbps-install
manager_is 'ID=gentoo' emerge
manager_is 'ID=nixos' nix
printf 'ID=custom\nPRETTY_NAME="Custom OS"\n' > "$temporary/os-release"
test "$(sentry_os_identity "$temporary/os-release")" = "Custom OS"

sequence=""
stage() { sequence+=" $1"; }
sentry_require_platform() { stage platform; }
maintenance_lock() { stage lock; }
capture_original_state() { stage snapshot; }
sentry_missing_dependencies() { echo nft; }
sentry_install_dependencies() { stage dependencies; [[ "${DEPENDENCY_FAIL:-no}" != yes ]]; }
ensure_network_access() { stage network; }
dns_configure_initial() { stage dns; }
firewall_install() { stage firewall; }
dns_flush_cache() { stage flush; }

HARDEN_DNS=no sentry_prepare_host
test "$sequence" = ' platform lock snapshot dependencies network dns firewall flush'
sequence=""
if HARDEN_DNS=no DEPENDENCY_FAIL=yes sentry_prepare_host; then
    exit 1
fi
test "$sequence" = ' platform lock snapshot dependencies'
echo 'OS discovery and preflight installation order passed.'
