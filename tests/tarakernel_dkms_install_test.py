"""install_tarakernel_dkms.sh against fake dkms/modinfo/make/depmod in a scratch tree."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]

# State: $ROOT/dkms-state/<version>/added, $ROOT/dkms-state/<version>/<kernel> = built|installed
FAKE_DKMS = r'''#!/usr/bin/env bash
set -eu
state="$TARASEC_DKMS_ROOT/dkms-state"; mkdir -p "$state"
cmd="$1"; shift
m= v= k= all= force=
while (( $# )); do case "$1" in
  -m) m="$2"; shift 2;; -v) v="$2"; shift 2;; -k) k="$2"; shift 2;;
  --all) all=1; shift;; --force) force=1; shift;; *) shift;; esac; done
echo "$cmd $v ${k:-} ${force:+force}" >> "$TARASEC_DKMS_ROOT/dkms.log"
ko() { echo "$TARASEC_DKMS_ROOT/lib/modules/$1/updates/dkms/tarakernel.ko"; }
case "$cmd" in
  status)
    for dir in "$state"/*/; do
      [[ -d "$dir" ]] || continue; ver="$(basename "$dir")"
      [[ -z "$v" || "$v" == "$ver" ]] || continue
      found=0
      for f in "$dir"*; do
        name="$(basename "$f")"; [[ "$name" == added ]] && continue
        [[ -z "$k" || "$k" == "$name" ]] || continue
        echo "tarakernel/$ver, $name, x86_64: $(cat "$f")"; found=1
      done
      [[ -n "$k" || $found == 1 ]] || echo "tarakernel/$ver: added"
    done;;
  add) test -d "$TARASEC_DKMS_ROOT/usr/src/tarakernel-$v"
       grep -qx "PACKAGE_VERSION=\"$v\"" "$TARASEC_DKMS_ROOT/usr/src/tarakernel-$v/dkms.conf"
       mkdir -p "$state/$v"; touch "$state/$v/added";;
  build) test -f "$state/$v/added"
         [[ "${FAIL_BUILD:-}" != "$v" ]] || { echo "build failed" >&2; exit 10; }
         echo built > "$state/$v/$k";;
  install) [[ "$(cat "$state/$v/$k" 2>/dev/null)" == built || -n "$force" ]] || { echo "not built" >&2; exit 5; }
           [[ "${FAIL_INSTALL:-}" != "$v" ]] || { echo "install failed" >&2; exit 6; }
           if [[ -f "$(ko "$k")" && -z "$force" ]]; then echo "Module version is not newer than what is already found" >&2; exit 6; fi
           mkdir -p "$(dirname "$(ko "$k")")"; echo "$v" > "$(ko "$k")"; echo installed > "$state/$v/$k";;
  uninstall) [[ "$(cat "$state/$v/$k")" == installed ]]; rm -f "$(ko "$k")"; echo built > "$state/$v/$k";;
  remove) for f in "$state/$v"/*; do [[ "$(basename "$f")" == added ]] && continue
            [[ "$(cat "$f")" == installed ]] && rm -f "$(ko "$(basename "$f")")"; done
          rm -rf "${state:?}/$v";;
esac
'''
FAKE_MODINFO = r'''#!/usr/bin/env bash
k= field=
while (( $# )); do case "$1" in -k) k="$2"; shift 2;; -F) field="$2"; shift 2;; *) shift;; esac; done
ko="$TARASEC_DKMS_ROOT/lib/modules/$k/updates/dkms/tarakernel.ko"
[[ -f "$ko" ]] || exit 1
case "$field" in vermagic) echo "$k SMP preempt mod_unload modversions";; filename) echo "$ko";; esac
'''


class DkmsInstallTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.root = base/'root'; self.bin = base/'bin'; self.repo = base/'repo'
        for path in (self.bin, self.repo/'misc', self.root/'boot'):
            path.mkdir(parents=True)
        shutil.copy(REPO/'misc/install_tarakernel_dkms.sh', self.repo/'misc/')
        shutil.copytree(REPO/'tarakernel', self.repo/'tarakernel',
                        ignore=shutil.ignore_patterns('*.o', '*.ko', '*.mod*', '.*.cmd'))
        scripts = {'dkms': FAKE_DKMS, 'modinfo': FAKE_MODINFO,
                   'make': '#!/bin/sh\nexit 0\n', 'depmod': '#!/bin/sh\nexit 0\n',
                   'uname': '#!/bin/sh\necho "$FAKE_KERNEL"\n'}
        for name, text in scripts.items():
            (self.bin/name).write_text(text); (self.bin/name).chmod(0o755)
        self.kernels('6.8.0-151-generic')

    def kernels(self, *names):
        for name in names:
            (self.root/'boot'/('vmlinuz-'+name)).write_text('')
            build = self.root/'lib/modules'/name/'build'; build.mkdir(parents=True, exist_ok=True)
            (build/'Makefile').write_text('')

    def install(self, kernel='6.8.0-151-generic', **env):
        environment = dict(os.environ, PATH=str(self.bin)+':'+os.environ['PATH'],
                           TARASEC_DKMS_ROOT=str(self.root), FAKE_KERNEL=kernel, **env)
        return subprocess.run(['bash', str(self.repo/'misc/install_tarakernel_dkms.sh'), '--managed-upgrade'],
                              env=environment, capture_output=True, text=True)

    def status(self):
        out = subprocess.run([str(self.bin/'dkms'), 'status', '-m', 'tarakernel'], capture_output=True, text=True,
                             env=dict(os.environ, TARASEC_DKMS_ROOT=str(self.root))).stdout
        return sorted(out.splitlines())

    def installed_ko(self, kernel='6.8.0-151-generic'):
        return (self.root/'lib/modules'/kernel/'updates/dkms/tarakernel.ko').read_text().strip()

    def edit_source(self, text='/* changed */\n'):
        with (self.repo/'tarakernel/tarakernel.c').open('a') as handle: handle.write(text)

    def test_version_follows_source_and_is_stable(self):
        first = self.install(); self.assertEqual(first.returncode, 0, first.stderr)
        version = self.installed_ko()
        self.assertRegex(version, r'^1\.0\+[0-9a-f]{12}$')
        conf = (self.root/'usr/src'/('tarakernel-'+version)/'dkms.conf').read_text()
        self.assertIn('PACKAGE_VERSION="%s"' % version, conf)
        again = self.install(); self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual(self.installed_ko(), version)
        self.assertIn('already installed', again.stdout)

    def test_changed_source_replaces_the_installed_version_and_unregisters_the_old(self):
        self.kernels('6.8.0-155-generic')
        self.assertEqual(self.install().returncode, 0)
        old = self.installed_ko()
        self.edit_source()
        result = self.install(); self.assertEqual(result.returncode, 0, result.stderr)
        new = self.installed_ko()
        self.assertNotEqual(new, old)
        self.assertEqual(self.installed_ko('6.8.0-155-generic'), new)
        self.assertEqual(self.status(), ['tarakernel/%s, 6.8.0-151-generic, x86_64: installed' % new,
                                         'tarakernel/%s, 6.8.0-155-generic, x86_64: installed' % new])
        self.assertFalse((self.root/'usr/src'/('tarakernel-'+old)).exists())
        kept = list((self.root/'var/lib/tarasec/upgrade/backups').glob('dkms-*/source/tarakernel-'+old))
        self.assertEqual(len(kept), 1, 'previous source is kept for rollback')

    def test_legacy_1_0_registration_migrates(self):
        legacy = self.root/'usr/src/tarakernel-1.0'
        shutil.copytree(self.repo/'tarakernel', legacy)
        (legacy/'module_store_configuration.c').write_text('/* older */\n')
        subprocess.run([str(self.bin/'dkms'), 'add', '-m', 'tarakernel', '-v', '1.0'], check=True,
                       env=dict(os.environ, TARASEC_DKMS_ROOT=str(self.root)))
        for command in ('build', 'install'):
            subprocess.run([str(self.bin/'dkms'), command, '-m', 'tarakernel', '-v', '1.0', '-k', '6.8.0-151-generic'],
                           check=True, env=dict(os.environ, TARASEC_DKMS_ROOT=str(self.root)))
        result = self.install(); self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotEqual(self.installed_ko(), '1.0')
        self.assertEqual(len(self.status()), 1)
        self.assertIn('Replacing tarakernel 1.0', result.stdout)

    def test_source_that_does_not_build_changes_nothing(self):
        self.kernels('6.8.0-155-generic')
        self.assertEqual(self.install().returncode, 0)
        old = self.installed_ko(); before = self.status()
        self.edit_source()
        new = self.version_for_current_source()
        failed = self.install(FAIL_BUILD=new)
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual(self.installed_ko(), old)
        self.assertEqual(self.installed_ko('6.8.0-155-generic'), old)
        # Old version still installed for both kernels; the new one is only registered.
        self.assertTrue(set(before) <= set(self.status()))
        self.assertNotIn('uninstall', (self.root/'dkms.log').read_text())

    def test_failed_install_restores_the_previous_version(self):
        self.assertEqual(self.install().returncode, 0)
        old = self.installed_ko()
        self.edit_source()
        version = self.version_for_current_source()
        failed = self.install(FAIL_INSTALL=version)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('Restoring tarakernel '+old, failed.stderr)
        self.assertEqual(self.installed_ko(), old)

    def test_tampered_registered_source_is_refused(self):
        self.assertEqual(self.install().returncode, 0)
        version = self.installed_ko()
        (self.root/'usr/src'/('tarakernel-'+version)/'tarakernel.c').write_text('/* tampered */\n')
        (self.root/'dkms-state'/version).rename(self.root/'dkms-state'/'moved')
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('differs from the source it is named after', result.stderr)

    def version_for_current_source(self):
        digest = subprocess.run("find . -type f ! -name '*.o' ! -name '*.ko' ! -name '*.mod*' ! -name '.*.cmd' "
                                "! -name Module.symvers ! -name modules.order -print0 | LC_ALL=C sort -z | "
                                "xargs -0 sha256sum | sha256sum", shell=True, cwd=self.repo/'tarakernel',
                                capture_output=True, text=True, check=True).stdout
        return '1.0+' + digest[:12]


if __name__ == '__main__':
    unittest.main()
