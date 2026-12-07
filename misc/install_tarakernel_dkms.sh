#!/usr/bin/env bash
# Register the TaraSec kernel module with DKMS. Does not load it or reboot.
set -euo pipefail

if (( EUID != 0 )); then
    echo "Run as root: sudo bash misc/install_tarakernel_dkms.sh" >&2
    exit 1
fi

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
managed_upgrade=0
if (( $# )); then
    [[ $# == 1 && "$1" == "--managed-upgrade" ]] || {
        echo "Usage: $0 [--managed-upgrade]" >&2
        exit 2
    }
    managed_upgrade=1
fi
kernel="$(uname -r)"
# /vmlinuz may still point at the running kernel while a newer one is pending.
next_kernel="$kernel"
installed_kernels=()
for image in /boot/vmlinuz-*; do
    [[ -f "$image" ]] || continue
    installed_kernels+=("${image##*/vmlinuz-}")
done
if (( ${#installed_kernels[@]} )); then
    newest="$(printf '%s\n' "${installed_kernels[@]}" | sort -V | tail -n 1)"
    if [[ "$(printf '%s\n%s\n' "$kernel" "$newest" | sort -V | tail -n 1)" == "$newest" ]]; then
        next_kernel="$newest"
    fi
fi
version=1.0
source_dir="/usr/src/tarakernel-${version}"

command -v dkms >/dev/null || { echo "Install dkms first" >&2; exit 1; }
command -v make >/dev/null || { echo "Install build-essential first" >&2; exit 1; }
for target in "$kernel" "$next_kernel"; do
    test -f "/lib/modules/${target}/build/Makefile" || {
        echo "Install matching headers for ${target} before continuing" >&2
        exit 1
    }
done

if test -e "$source_dir"; then
    if ! diff -qr "$repo_root/tarakernel" "$source_dir" >/dev/null; then
        echo "$source_dir contains a different registered source version; refusing to replace it." >&2
        exit 1
    fi
else
    install -d "$source_dir"
    cp -a "$repo_root/tarakernel/." "$source_dir/"
    make -C "$source_dir" KVER="$kernel" clean
fi

registered="$(dkms status -m tarakernel -v "$version" 2>/dev/null || true)"
if [[ ! "$registered" =~ ^tarakernel/${version}, ]]; then
    dkms add -m tarakernel -v "$version"
fi

for target in "$kernel" "$next_kernel"; do
    status="$(dkms status -m tarakernel -v "$version" -k "$target" 2>/dev/null || true)"
    if [[ "$status" == *": installed" ]]; then
        echo "tarakernel DKMS is already installed for $target."
    else
        if [[ "$status" != *": built" ]]; then
            dkms build -m tarakernel -v "$version" -k "$target"
        fi
        dkms install -m tarakernel -v "$version" -k "$target"
    fi
    depmod -a "$target"
done

for target in "$kernel" "$next_kernel"; do
    module_vermagic="$(modinfo -k "$target" -F vermagic tarakernel)"
    [[ "${module_vermagic%% *}" == "$target" ]] || {
        echo "Installed tarakernel does not match kernel $target" >&2
        exit 1
    }
    status="$(dkms status -m tarakernel -v "$version" -k "$target")"
    [[ "$status" == *": installed" ]] || {
        echo "DKMS installation for $target was not verified" >&2
        exit 1
    }
done

if (( ! managed_upgrade )); then
    # The check is diagnostic: a remote DB outage or schema mismatch cannot
    # prevent the kernel module and its reporting service from starting.
    if systemctl cat taralink.service >/dev/null 2>&1; then
        dropin=/etc/systemd/system/taralink.service.d
        install -d "$dropin"
        printf '[Service]\nExecStartPre=-/usr/bin/perl %s/misc/check_db_version.pl\n' "$repo_root" > "$dropin/20-db-version-check.conf"
        systemctl daemon-reload
    fi
    bash "$repo_root/misc/install_db_migrations.sh"
fi
echo "DKMS module verified for $kernel and selected next kernel $next_kernel."
echo "Current running module was not replaced. Verify: dkms status -m tarakernel; modinfo -n tarakernel"
