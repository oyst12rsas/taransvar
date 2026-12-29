"""taralink must not resend unchanged static partner lists to the kernel every second."""
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / 'taralink/module_send_configuration.c'

HARNESS = r'''
#include <stdio.h>
#include <string.h>
#include <time.h>
%s
int main(void) {
    char big[5000];
    int ok = 1;
    ok &= staticPartnersDue("PARTNER|64447E00:FFFFFFFF^|", 1000) == 1;   /* first send */
    ok &= staticPartnersDue("PARTNER|64447E00:FFFFFFFF^|", 1001) == 0;   /* unchanged next tick */
    ok &= staticPartnersDue("PARTNER|64447E00:FFFFFFFF^|", 1599) == 0;   /* still inside refresh */
    ok &= staticPartnersDue("PARTNER|64447E00:FFFFFFFF^|", 1600) == 1;   /* refresh for a reloaded module */
    ok &= staticPartnersDue("PARTNER|64447E00:FFFFFFFF^6444A5BE:FFFFFFFF^|", 1601) == 1; /* changed */
    ok &= staticPartnersDue("PARTNER|64447E00:FFFFFFFF^6444A5BE:FFFFFFFF^|", 1602) == 0;
    memset(big, 'A', sizeof(big) - 1); big[sizeof(big) - 1] = 0;
    ok &= staticPartnersDue(big, 1603) == 1;                               /* oversized: never suppressed */
    ok &= staticPartnersDue(big, 1604) == 1;
    printf(ok ? "ok\n" : "FAILED\n");
    return ok ? 0 : 1;
}
'''


class StaticPartnersTest(unittest.TestCase):
    def test_static_partners_sent_on_change_and_refresh_only(self):
        if not shutil.which('gcc'):
            self.skipTest('gcc not installed')
        text = SOURCE.read_text()
        refresh = re.search(r'#define STATIC_PARTNER_REFRESH_SECONDS \d+\n', text).group(0)
        function = re.search(r'static int staticPartnersDue\(.*?\n}\n', text, re.S).group(0)
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'test.c'
            source.write_text(HARNESS % (refresh + function))
            subprocess.run(['gcc', '-Wall', '-Werror', '-o', str(Path(directory) / 'test'), str(source)], check=True)
            result = subprocess.run([str(Path(directory) / 'test')], capture_output=True, text=True)
        self.assertEqual(result.stdout.strip(), 'ok')

    def test_every_static_list_is_gated_together(self):
        text = SOURCE.read_text()
        for name in ('appendRegisteredDbPartners', 'appendDemoPartnersFromConfig', 'appendDemo4DestinationFromConfig'):
            self.assertIn('nStaticPartners += ' + name, text)
            self.assertNotRegex(text, r'if \(%s\([^)]*\) > 0\)\s*bFoundData = 1;' % name)
        self.assertIn('staticPartnersDue(cReply + nStaticStart, time(NULL))', text)


if __name__ == '__main__':
    unittest.main()
