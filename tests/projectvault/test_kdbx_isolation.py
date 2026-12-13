"""Exercise independent KDBX files using the stock KeePassXC CLI."""

import argparse
import secrets
import subprocess
import tempfile
import unittest
from pathlib import Path


class KdbxIsolationTest(unittest.TestCase):
    def run_cli(self, command, path, *arguments, passwords):
        return subprocess.run(
            [str(self.cli), command, str(path), *arguments],
            input="\n".join((*passwords, "")),
            capture_output=True,
            text=True,
            timeout=25,
            check=False,
            cwd=self.cli.parent,
        )

    def create_fixture(self, root, name):
        path = root / f"{name}.kdbx"
        unlock = secrets.token_hex(24)
        value = f"dummy-{name}-{secrets.token_hex(12)}"
        created = self.run_cli("db-create", path, "-p", passwords=(unlock, unlock))
        self.assertEqual(created.returncode, 0, f"Could not create {name} fixture")
        added = self.run_cli("add", path, name, "-p", "-q", passwords=(unlock, value))
        self.assertEqual(added.returncode, 0, f"Could not populate {name} fixture")
        self.assertNotIn(value.encode(), path.read_bytes())
        return path, unlock, value

    def test_each_fixture_requires_independent_unlock_material(self):
        with tempfile.TemporaryDirectory(prefix="vault-isolation-") as directory:
            names = ("Claude", "ElevenLabs", "VPS-sudo", "SSH-key")
            fixtures = {
                name: self.create_fixture(Path(directory), name)
                for name in names
            }
            for name, (path, unlock, value) in fixtures.items():
                other_name = "ElevenLabs" if name == "Claude" else "Claude"
                other_unlock = fixtures[other_name][1]
                with self.subTest(target=name):
                    args = ("-q", "-a", "Password", name)
                    rejected = self.run_cli("show", path, *args, passwords=(other_unlock,))
                    self.assertNotEqual(rejected.returncode, 0)
                    self.assertEqual(rejected.stdout.strip(), "")
                    accepted = self.run_cli("show", path, *args, passwords=(unlock,))
                    self.assertEqual(accepted.returncode, 0)
                    self.assertTrue(
                        secrets.compare_digest(accepted.stdout.strip(), value),
                        "Selected field did not round-trip",
                    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    args = parser.parse_args()
    KdbxIsolationTest.cli = args.cli.resolve(strict=True)
    unittest.main(argv=[__file__], verbosity=2)
