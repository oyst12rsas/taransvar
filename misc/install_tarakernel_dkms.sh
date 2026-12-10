#!/usr/bin/env bash
# Register the TaraSec kernel module with DKMS. Does not load it or reboot.
set -euo pipefail

# Tests run the script against a scratch tree: every system path is below $root.
root="${TARASEC_DKMS_ROOT:-}"
if [[ -z "$root" ]] && (( EUID != 0 )); then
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
for image in "$root"/boot/vmlinuz-*; do
    [[ -f "$image" ]] || continue
    installed_kernels+=("${image##*/vmlinuz-}")
done
if (( ${#installed_kernels[@]} )); then
    newest="$(printf '%s\n' "${installed_kernels[@]}" | sort -V | tail -n 1)"
    if [[ "$(printf '%s\n%s\n' "$kernel" "$newest" | sort -V | tail -n 1)" == "$newest" ]]; then
        next_kernel="$newest"
    fi
fi
targets=("$kernel")
[[ "$next_kernel" == "$kernel" ]] || targets+=("$next_kernel")

# Each distinct module source is its own DKMS version, <base>+<source digest>.
# A source change therefore registers a new version next to the old one instead
# of being refused, and an unchanged source maps to the same version again.
base_version="$(sed -n 's/^PACKAGE_VERSION="\([^"]*\)"$/\1/p' "$repo_root/tarakernel/dkms.conf")"
[[ "$base_version" =~ ^[0-9][0-9A-Za-z.]*$ ]] || { echo "Invalid PACKAGE_VERSION in tarakernel/dkms.conf" >&2; exit 1; }
digest="$(cd "$repo_root/tarakernel" && find . -type f ! -name '*.o' ! -name '*.ko' ! -name '*.mod*' ! -name '.*.cmd' \
    ! -name Module.symvers ! -name modules.order -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum)"
version="${base_version}+${digest:0:12}"
source_dir="$root/usr/src/tarakernel-${version}"
backup_root="$root/var/lib/tarasec/upgrade/backups/dkms-$(date -u +%Y%m%dT%H%M%SZ)"

command -v dkms >/dev/null || { echo "Install dkms first" >&2; exit 1; }
command -v make >/dev/null || { echo "Install build-essential first" >&2; exit 1; }
for target in "${targets[@]}"; do
    test -f "$root/lib/modules/${target}/build/Makefile" || {
        echo "Install matching headers for ${target} before continuing" >&2
        exit 1
    }
done

# The registered copy is the repo source with only PACKAGE_VERSION rewritten.
staged="$(mktemp -d)"
trap 'rm -rf "$staged"' EXIT
cp -a "$repo_root/tarakernel/." "$staged/"
sed -i "s/^PACKAGE_VERSION=.*/PACKAGE_VERSION=\"${version}\"/" "$staged/dkms.conf"
if test -e "$source_dir"; then
    if ! diff -qr "$staged" "$source_dir" >/dev/null; then
        echo "$source_dir differs from the source it is named after; refusing to use it." >&2
        exit 1
    fi
else
    install -d "$source_dir"
    cp -a "$staged/." "$source_dir/"
    make -C "$source_dir" KVER="$kernel" clean
fi

registered="$(dkms status -m tarakernel -v "$version" 2>/dev/null || true)"
if [[ "$registered" != "tarakernel/${version},"* ]]; then
    dkms add -m tarakernel -v "$version"
fi

# Other registered versions (DKMS 3 "tarakernel/V, ..." and DKMS 2 "tarakernel, V, ...").
other_versions() {
    dkms status -m tarakernel 2>/dev/null | sed -n 's/^tarakernel[/,] *\([^,:]*\)[,:].*/\1/p' | sort -u | grep -vxF "$version" || true
}
installed_version_for() {
    local target="$1" line
    while IFS= read -r line; do
        [[ "$line" == *", ${target}, "*": installed"* ]] || continue
        sed -n 's/^tarakernel[/,] *\([^,:]*\)[,:].*/\1/p' <<<"$line"
        return
    done < <(dkms status -m tarakernel 2>/dev/null || true)
}

backup_conflicting_module() {
    local target="$1" module_path backup_path
    module_path="$(modinfo -k "$target" -F filename tarakernel 2>/dev/null || true)"
    [[ "$module_path" == "$root/lib/modules/${target}/"* && -f "$module_path" ]] || {
        echo "Refusing to force-install over an unverified tarakernel path for $target" >&2
        return 1
    }
    backup_path="$backup_root/${target}/${module_path#$root/lib/modules/${target}/}"
    install -D -m 0600 "$module_path" "$backup_path"
    echo "Backed up conflicting $target module to $backup_path."
}

# 1. Build for every target first: a source that does not build changes nothing.
for target in "${targets[@]}"; do
    status="$(dkms status -m tarakernel -v "$version" -k "$target" 2>/dev/null || true)"
    if [[ "$status" != *": built"* && "$status" != *": installed"* ]]; then
        dkms build -m tarakernel -v "$version" -k "$target"
    fi
done

# 2. Switch each target: uninstall the previous version, install this one, and
#    put the previous one back if the install fails.
for target in "${targets[@]}"; do
    status="$(dkms status -m tarakernel -v "$version" -k "$target" 2>/dev/null || true)"
    # DKMS 2 and DKMS 3 word "the installed module is not the one built for this version" differently.
    if [[ "$status" == *": installed (Differences between built and installed modules)" ||
          "$status" == *": installed (WARNING! Diff between built and installed module!)" ]]; then
        backup_conflicting_module "$target"
        dkms install --force -m tarakernel -v "$version" -k "$target"
    elif [[ "$status" == *": installed" || "$status" == *": installed (Original modules exist)" ]]; then
        echo "tarakernel $version is already installed for $target."
    else
        previous="$(installed_version_for "$target")"
        if [[ -n "$previous" ]]; then
            echo "Replacing tarakernel $previous with $version for $target (the loaded module is not touched)."
            dkms uninstall -m tarakernel -v "$previous" -k "$target"
        fi
        if ! install_output="$(dkms install -m tarakernel -v "$version" -k "$target" 2>&1)"; then
            if [[ "$install_output" == *"already installed (unversioned module)"* ]]; then
                backup_conflicting_module "$target"
                dkms install --force -m tarakernel -v "$version" -k "$target"
            else
                printf '%s\n' "$install_output" >&2
                if [[ -n "$previous" ]]; then
                    echo "Restoring tarakernel $previous for $target." >&2
                    dkms install -m tarakernel -v "$previous" -k "$target" >&2 || true
                fi
                exit 1
            fi
        fi
    fi
    depmod -a "$target"
done

for target in "${targets[@]}"; do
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

# 3. Unregister older versions. With AUTOINSTALL=yes, two registered versions would
#    both build at the next kernel update and the last one would win. Their source
#    is kept as a backup for rollback.
while IFS= read -r old; do
    [[ -n "$old" ]] || continue
    echo "Unregistering previous tarakernel DKMS version $old."
    dkms remove -m tarakernel -v "$old" --all
    if test -d "$root/usr/src/tarakernel-${old}"; then
        install -d "$backup_root/source"
        mv "$root/usr/src/tarakernel-${old}" "$backup_root/source/"
        echo "Kept its source in $backup_root/source/tarakernel-${old}."
    fi
done < <(other_versions)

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
echo "DKMS module tarakernel/$version verified for $kernel and selected next kernel $next_kernel."
echo "Current running module was not replaced. Verify: dkms status -m tarakernel; modinfo -n tarakernel"
