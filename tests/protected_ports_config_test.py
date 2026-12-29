"""taralink reads SSH_PORT and PROTECTED_PORTS from tarasecfw.conf and resends them on change."""
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / 'taralink/module_send_configuration.c'
MAIN = r'''
int main(int argc, char **argv) {
    char text[500];
    (void)argc;
    describeProtectedPorts(argv[1], text, sizeof(text));
    puts(text);
    return strcmp(text, cLastSentPorts) == 0;
}
'''


class ProtectedPortsConfigTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which('gcc'):
            raise unittest.SkipTest('gcc not installed')
        text = SOURCE.read_text()
        start, end = text.index('#define TARASEC_FW_CONFIG'), text.index('bool getSetupStringNewOk(')
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        cls.root = Path(cls.directory.name)
        source = cls.root / 'test.c'
        source.write_text('#include <stdio.h>\n#include <string.h>\n' + text[start:end] + MAIN)
        subprocess.run(['gcc', '-D_GNU_SOURCE', '-Wall', '-Werror', '-fsanitize=address,undefined',
                        '-o', str(cls.root / 'test'), str(source)], check=True)

    def read(self, config):
        path = self.root / 'tarasecfw.conf'
        path.write_text(config)
        run = subprocess.run([str(self.root / 'test'), str(path)], capture_output=True, text=True, check=True)
        return run.stdout.strip()

    def test_ssh_port(self):
        for config, expected in (
                ('SSH_PORT=5822\n', '5822^'), ('SSH_PORT="5822"\n', '5822^'), ("SSH_PORT='5822'\n", '5822^'),
                ('SSH_PORT=5822 # admin\n', '5822^'), ('SSH_PORT="5822" # admin\n', '5822^'),
                ('export SSH_PORT=5822\n', '5822^'), ('SSH_PORT=22\nSSH_PORT=5822\n', '5822^'),
                ('SSH_PORT=5822', '5822^'), ('SSH_PORT=5822\r\n', '5822^'),
                ('', '22^'), ('#SSH_PORT=5822\n', '22^'), ('SSH_PORT_OLD=5822\n', '22^'),
                ('SSH_PORT=\n', '22^'), ('SSH_PORT=abc\n', '22^'), ('SSH_PORT=70000\n', '22^'),
                ('SSH_PORT=0\n', '22^'), ('SSH_PORT=22-25\n', '22^')):
            with self.subTest(config=config):
                self.assertEqual(self.read(config), expected)

    def test_missing_file_uses_the_firewall_default(self):
        run = subprocess.run([str(self.root / 'test'), str(self.root / 'absent')], capture_output=True, text=True)
        self.assertEqual(run.stdout.strip(), '22^')
        firewall = (SOURCE.parents[1] / 'misc/firewall.sh').read_text()
        self.assertIn('SSH_PORT="${SSH_PORT:-22}"', firewall)

    def test_protected_ports(self):
        for value, expected in (
                ('22', '22-22'), ('"22,8000-8010"', '22-22,8000-8010'), ('"22 80, 443"', '22-22,80-80,443-443'),
                ('""', ''), ('"22,x,70000,9-5,0,1-2-3,-5,80"', '22-22,80-80')):
            with self.subTest(value=value):
                self.assertEqual(self.read('SSH_PORT=5822\nPROTECTED_PORTS=%s\n' % value), '5822^' + expected)

    def test_protected_ports_are_limited(self):
        ports = self.read('PROTECTED_PORTS="%s"\n' % ','.join(str(p) for p in range(60001, 60041)))
        self.assertEqual(len(ports.split('^')[1].split(',')), 32)

    def test_limit_matches_tarakernel(self):
        header = (SOURCE.parents[1] / 'tarakernel/tarakernel.h').read_text()
        self.assertEqual(re.search(r'MAX_PROTECTED_PORT_RANGES (\d+)', SOURCE.read_text()).group(1),
                         re.search(r'N_MAX_PROTECTED_PORT_RANGES (\d+)', header).group(1))

    def test_setup_is_resent_when_ports_change(self):
        text = SOURCE.read_text()
        self.assertIn('!nSetupHandled || strcmp(cCurrentPorts, cLastSentPorts) != 0', text)
        self.assertIn('snprintf(cLastSentPorts, sizeof(cLastSentPorts), "%u^%s", nAdminSshPort, szProtectedPorts)', text)


if __name__ == '__main__':
    unittest.main()
