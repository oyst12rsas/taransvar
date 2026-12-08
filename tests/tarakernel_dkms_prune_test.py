"""prune_old_versions in install_tarakernel_dkms.sh, against a fake dkms."""
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'misc/install_tarakernel_dkms.sh'
FAKE_DKMS = '''#!/usr/bin/env bash
# Many lines, so a reader that stops early would make this die of SIGPIPE.
state="$FAKE_DIR/status"
if [[ "$1" == status ]]; then
    if [[ "$4" == -v ]]; then
        # Matching lines first, then more output: like dkms listing several kernels.
        lines="$(grep "^tarakernel/$5," "$state" || true)"
        [[ -n "$lines" ]] && { echo "$lines"; for i in $(seq 1 5000); do echo "tarakernel/$5, filler-$i, x86_64: built"; done; }
    else cat "$state"; fi
    exit 0
fi
if [[ "$1" == remove ]]; then echo "$5" >> "$FAKE_DIR/removed"; grep -v "^tarakernel/$5," "$state" > "$state.new"; mv "$state.new" "$state"; exit 0; fi
exit 1
'''


class PruneTests(unittest.TestCase):
    def prune(self, status, *args, remembered=None):
        tmp = Path(tempfile.mkdtemp())
        (tmp / 'bin').mkdir()
        dkms = tmp / 'bin/dkms'
        dkms.write_text(FAKE_DKMS); dkms.chmod(0o755)
        (tmp / 'status').write_text(''.join(line + '\n' for line in status))
        if remembered: (tmp / 'previous').write_text(remembered + '\n')
        function = subprocess.run(['sed', '-n', '/^prune_old_versions() {/,/^}/p', str(SCRIPT)],
                                  capture_output=True, text=True, check=True).stdout
        self.assertIn('prune_old_versions', function)
        script = 'set -euo pipefail\n' + function + '\nprune_old_versions "$@"\n'
        subprocess.run(['bash', '-c', script, 'prune', *args], check=True, capture_output=True, text=True,
                       env={'PATH': str(tmp / 'bin') + ':/usr/bin:/bin', 'FAKE_DIR': str(tmp),
                            'TARAKERNEL_PREVIOUS_FILE': str(tmp / 'previous')})
        removed = (tmp / 'removed').read_text().split() if (tmp / 'removed').exists() else []
        previous = (tmp / 'previous').read_text().strip() if (tmp / 'previous').exists() else None
        return removed, previous

    def test_version_installed_for_another_kernel_is_kept(self):
        removed, _ = self.prune(['tarakernel/1.0, 6.8.0-149-generic, x86_64: installed',
                                 'tarakernel/1.0, 6.8.0-151-generic, x86_64: built',
                                 'tarakernel/src-aaaaaaaaaaaa, 6.8.0-151-generic, x86_64: installed'],
                                'src-aaaaaaaaaaaa')
        self.assertEqual(removed, [])

    def test_replaced_version_is_remembered_and_kept_on_later_runs(self):
        status = ['tarakernel/1.0, 6.8.0-151-generic, x86_64: built',
                  'tarakernel/src-aaaaaaaaaaaa, 6.8.0-151-generic, x86_64: installed']
        removed, previous = self.prune(status, 'src-aaaaaaaaaaaa', '1.0')
        self.assertEqual((removed, previous), ([], '1.0'))
        removed, _ = self.prune(status, 'src-aaaaaaaaaaaa', remembered='1.0')
        self.assertEqual(removed, [])

    def test_older_unused_versions_are_removed(self):
        removed, _ = self.prune(['tarakernel/0.9, 6.8.0-140-generic, x86_64: built',
                                 'tarakernel/1.0, 6.8.0-151-generic, x86_64: built',
                                 'tarakernel/src-aaaaaaaaaaaa, 6.8.0-151-generic, x86_64: installed'],
                                'src-aaaaaaaaaaaa', remembered='1.0')
        self.assertEqual(removed, ['0.9'])


if __name__ == '__main__':
    unittest.main()
