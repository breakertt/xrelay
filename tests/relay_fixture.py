"""Private authenticated relay helper; never a production configuration bypass."""
import os
from pathlib import Path
import subprocess
import tempfile

KEY = bytes(range(32))

class AuthenticatedRelay:
    def __init__(self, remote):
        self.temp = tempfile.TemporaryDirectory(prefix='xrelay-auth-fixture-')
        self.key = Path(self.temp.name) / 'relay-key'
        self.key.write_bytes(KEY)
        binary = Path(os.environ.get('XRELAY_RELAY_FIXTURE', Path(__file__).resolve().parents[1] / 'target/debug/examples/relay_fixture'))
        self.process = subprocess.Popen([str(binary), remote, str(self.key)], stdout=subprocess.PIPE, text=True)
        self.address = self.process.stdout.readline().strip()
        if not self.address:
            raise RuntimeError('authenticated relay fixture failed')

    def close(self):
        self.process.terminate()
        self.process.wait(timeout=3)
        self.process.stdout.close()
        self.temp.cleanup()
