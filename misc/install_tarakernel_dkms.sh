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

# Build output left in the source tree (by an in-place make) is not a different source.
source_differs() {
    diff -qr \
        -x '*.o' -x '*.ko' -x '*.mod' -x '*.mod.c' -x '*.cmd' -x '*.o.d' -x '*.order' \
        -x 'Module.symvers' -x '.tmp_versions' -x '.cache.mk' -x '.*.cmd' -x '*.dwo' \
        "$repo_root/tarakernel" "$source_dir" >/dev/null && return 1
    return 0
}

old_source_backup=""
restore_old_source() {
    # Called only on failure after replacing a stale source: put the previous
    # registered source and its modules back, so a reboot still finds a module.
    local status=$?
    if (( status != 0 )) && [[ -n "$old_source_backup" ]]; then
        echo "Restoring the previous tarakernel DKMS source from $old_source_backup." >&2
        dkms remove -m tarakernel -v "$version" --all >/dev/null 2>&1 || true
        rm -rf "$source_dir"
        cp -a "$old_source_backup" "$source_dir"
        dkms add -m tarakernel -v "$version" >/dev/null 2>&1 || true
        dkms install -m tarakernel -v "$version" -k "$kernel" >/dev/null 2>&1 || \
            echo "Previous module could not be reinstalled; the loaded module keeps running until reboot." >&2
    fi
    exit "$status"
}

install_source() {
    install -d "$source_dir"
    cp -a "$repo_root/tarakernel/." "$source_dir/"
    make -C "$source_dir" KVER="$kernel" clean
}

if test -e "$source_dir"; then
    if source_differs; then
        # Same DKMS version, different source (an older checkout registered it).
        # Keep a copy, re-register the release source, and roll back on failure.
        old_source_backup="/var/lib/tarasec/upgrade/backups/dkms-source-$(date -u +%Y%m%dT%H%M%SZ)/tarakernel-${version}"
        install -d -m 0700 "$(dirname "$old_source_backup")"
        cp -a "$source_dir" "$old_source_backup"
        echo "Replacing stale $source_dir (previous source kept in $old_source_backup)."
        trap restore_old_source EXIT
        dkms remove -m tarakernel -v "$version" --all >/dev/null 2>&1 || true
        rm -rf "$source_dir"
        install_source
    fi
else
    install_source
fi

registered="$(dkms status -m tarakernel -v "$version" 2>/dev/null || true)"
if [[ ! "$registered" =~ ^tarakernel/${version}, ]]; then
    dkms add -m tarakernel -v "$version"
fi

backup_conflicting_module() {
    local target="$1" module_path backup_path
    module_path="$(modinfo -k "$target" -F filename tarakernel 2>/dev/null || true)"
    [[ "$module_path" == "/lib/modules/${target}/"* && -f "$module_path" ]] || {
        echo "Refusing to force-install over an unverified tarakernel path for $target" >&2
        return 1
    }
    backup_path="/var/lib/tarasec/upgrade/backups/dkms-$(date -u +%Y%m%dT%H%M%SZ)/${target}/${module_path#/lib/modules/${target}/}"
    install -D -o root -g root -m 0600 "$module_path" "$backup_path"
    echo "Backed up conflicting $target module to $backup_path."
}

for target in "$kernel" "$next_kernel"; do
    status="$(dkms status -m tarakernel -v "$version" -k "$target" 2>/dev/null || true)"
    # DKMS 2 and DKMS 3 word "the installed module is not the one built for this version" differently.
    if [[ "$status" == *": installed (Differences between built and installed modules)" ||
          "$status" == *": installed (WARNING! Diff between built and installed module!)" ]]; then
        backup_conflicting_module "$target"
        dkms install --force -m tarakernel -v "$version" -k "$target"
    elif [[ "$status" == *": installed" ]]; then
        echo "tarakernel DKMS is already installed for $target."
    else
        if [[ "$status" != *": built" ]]; then
            dkms build -m tarakernel -v "$version" -k "$target"
        fi
        if ! install_output="$(dkms install -m tarakernel -v "$version" -k "$target" 2>&1)"; then
            if [[ "$install_output" == *"already installed (unversioned module)"* ]]; then
                backup_conflicting_module "$target"
                dkms install --force -m tarakernel -v "$version" -k "$target"
            else
                printf '%s\n' "$install_output" >&2
                exit 1
            fi
        fi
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
    [[ "$status" == *": installed" || "$status" == *": installed (Original modules exist)" ]] || {
        echo "DKMS installation for $target was not verified" >&2
        exit 1
    }
done

# The module is verified: later steps must not roll the DKMS source back.
trap - EXIT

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
