#!/usr/bin/env bash
# Register the TaraSec kernel module with DKMS. Does not load it or reboot.
set -euo pipefail

if (( EUID != 0 )); then
    echo "Run as root: sudo bash misc/install_tarakernel_dkms.sh" >&2
    exit 1
fi

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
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
    echo "$source_dir already exists; inspect the registered source before reinstalling" >&2
    exit 1
fi

install -d "$source_dir"
cp -a "$repo_root/tarakernel/." "$source_dir/"
make -C "$source_dir" KVER="$kernel" clean
dkms add -m tarakernel -v "$version"
dkms build -m tarakernel -v "$version" -k "$kernel"
dkms install -m tarakernel -v "$version" -k "$kernel"
depmod -a "$kernel"
if [[ "$next_kernel" != "$kernel" ]]; then
    dkms build -m tarakernel -v "$version" -k "$next_kernel"
    dkms install -m tarakernel -v "$version" -k "$next_kernel"
    depmod -a "$next_kernel"
fi

# Installs the root-owned copies the drop-in below runs.
bash "$repo_root/misc/install_db_migrations.sh"

# The check is diagnostic: a remote DB outage or schema mismatch cannot
# prevent the kernel module and its reporting service from starting.
if systemctl cat taralink.service >/dev/null 2>&1; then
    dropin=/etc/systemd/system/taralink.service.d
    install -d "$dropin"
    printf '[Service]\nExecStartPre=-/usr/bin/perl %s/check_db_version.pl\n' /usr/local/lib/tarasec-db-migrate > "$dropin/20-db-version-check.conf"
    systemctl daemon-reload
fi

echo "DKMS module installed for $kernel and selected next kernel $next_kernel."
echo "Current running module was not replaced. Verify: dkms status -m tarakernel; modinfo -n tarakernel"
