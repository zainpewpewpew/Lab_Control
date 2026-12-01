"""Static regression tests for the CadenceSec Windows agent installer.

The NSIS installer and PowerShell scripts cannot run on the Linux/macOS CI
runners, so these tests pin down their security-relevant behaviour as text.
They complement, and do not replace, an install/uninstall run in a disposable
Windows VM.

Run: python -m unittest discover -s tests -v
"""
import hashlib
import re
import ssl
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AGENT_DIR = ROOT / 'labcontrol' / 'agent'
INSTALLER_NSI = AGENT_DIR / 'installer.nsi'
INSTALL_PS1 = AGENT_DIR / 'install_service.ps1'
EMERGENCY_PS1 = AGENT_DIR / 'admin_emergency_uninstall.ps1'
SHIPPED_CERT = AGENT_DIR / 'console-cert.pem'
AGENT_PY = AGENT_DIR / 'agent.py'
RUN_MD = ROOT / 'labcontrol' / 'RUN.md'

# SHA-1 thumbprint of the self-signed CA:TRUE console certificate that
# Setup.exe builds from commit b51eb37 imported into Cert:\LocalMachine\Root.
LEGACY_ROOT_THUMBPRINT = '352EE75ADBB40FC40F71F03551CC20976EA03FAA'

# Every way these scripts could add a certificate to a Windows trust store.
TRUST_STORE_WRITES = [
    re.compile(r'Import-Certificate', re.I),
    re.compile(r'Import-PfxCertificate', re.I),
    re.compile(r'certutil(\.exe)?\s[^\n]*-addstore', re.I),
    re.compile(r'X509Store', re.I),
]


def read(path: Path) -> str:
    return path.read_text(encoding='utf-8')


class TextAssertions:
    """Short failure messages: never dump a whole script into the test log."""

    def assertContains(self, text: str, needle: str, where: str) -> None:
        if needle not in text:
            self.fail(f'{where}: missing {needle!r}')

    def assertMatches(self, text: str, pattern: str, where: str) -> None:
        if not re.search(pattern, text):
            self.fail(f'{where}: no match for /{pattern}/')

    def assertNoTrustStoreWrite(self, text: str, where: str) -> None:
        for pattern in TRUST_STORE_WRITES:
            with self.subTest(file=where, pattern=pattern.pattern):
                found = pattern.search(text)
                if found:
                    line = text.count('\n', 0, found.start()) + 1
                    self.fail(f'{where}:{line} adds a certificate to a Windows trust store')


class InstallerTrustStoreTests(TextAssertions, unittest.TestCase):
    """Negative path: the installer must never make Windows trust the console key."""

    def test_installer_scripts_never_write_to_a_windows_trust_store(self):
        scripts = sorted(AGENT_DIR.glob('*.nsi')) + sorted(AGENT_DIR.glob('*.ps1'))
        self.assertTrue(scripts, 'no installer scripts found')
        for path in scripts:
            self.assertNoTrustStoreWrite(read(path), path.name)

    def test_operator_guide_does_not_tell_admins_to_trust_the_console_cert(self):
        self.assertNoTrustStoreWrite(read(RUN_MD), RUN_MD.name)

    def test_install_removes_the_legacy_root_by_exact_thumbprint(self):
        text = read(INSTALL_PS1)
        self.assertContains(text, f"$LegacyRootThumbprint = '{LEGACY_ROOT_THUMBPRINT}'", INSTALL_PS1.name)
        self.assertMatches(text, r'Get-ChildItem Cert:\\LocalMachine\\Root', INSTALL_PS1.name)
        self.assertMatches(text, r'\.Thumbprint -eq \$LegacyRootThumbprint', INSTALL_PS1.name)
        self.assertContains(text, 'Remove-Item -ErrorAction Stop', INSTALL_PS1.name)
        # Clean up before enrollment, so a failed enroll still leaves the machine clean.
        self.assertLess(text.index('$LegacyRootThumbprint ='), text.index('enroll --server-url'))

    def test_emergency_uninstall_removes_the_legacy_root_only_after_confirmation(self):
        text = read(EMERGENCY_PS1)
        self.assertContains(text, f"$LegacyRootThumbprint = '{LEGACY_ROOT_THUMBPRINT}'", EMERGENCY_PS1.name)
        self.assertMatches(text, r'\.Thumbprint -eq \$LegacyRootThumbprint', EMERGENCY_PS1.name)
        confirmed = text.index("if ($ans -ne 'UNINSTALL')")
        removal = text.index('Get-ChildItem Cert:\\LocalMachine\\Root')
        self.assertLess(confirmed, removal, 'certificate removal must wait for the UNINSTALL confirmation')
        # Runs before the service/file removal, which can stop the script on error.
        self.assertLess(removal, text.index('schtasks.exe /Delete'))

    def test_legacy_thumbprint_matches_the_shipped_console_cert(self):
        if not SHIPPED_CERT.exists():
            self.skipTest('console-cert.pem is not shipped in this checkout')
        der = ssl.PEM_cert_to_DER_cert(read(SHIPPED_CERT))
        self.assertEqual(hashlib.sha1(der).hexdigest().upper(), LEGACY_ROOT_THUMBPRINT)


class AgentCertificatePinningTests(TextAssertions, unittest.TestCase):
    """Permitted path: the agent still reaches the console through its own pinned copy."""

    def test_installer_still_passes_the_bundled_cert_to_install_service(self):
        text = read(INSTALLER_NSI)
        self.assertContains(text, 'File /nonfatal "console-cert.pem"', INSTALLER_NSI.name)
        self.assertContains(text, '-CaCert "$TEMP\\CadenceSecSetup\\console-cert.pem"', INSTALLER_NSI.name)

    def test_install_service_copies_the_cert_into_the_agent_data_dir(self):
        self.assertContains(
            read(INSTALL_PS1), 'Copy-Item -Force $CaCert "$DataDir\\console-cert.pem"', INSTALL_PS1.name
        )

    def test_agent_verifies_console_tls_against_the_pinned_copy(self):
        text = read(AGENT_PY)
        self.assertContains(text, "CA_CERT_FILE = DATA_DIR / 'console-cert.pem'", AGENT_PY.name)
        self.assertContains(text, 'return str(CA_CERT_FILE) if CA_CERT_FILE.exists() else True', AGENT_PY.name)
        self.assertGreaterEqual(text.count('verify=_httpx_verify()'), 2, 'enroll and heartbeat must both pin')


if __name__ == '__main__':
    unittest.main()
