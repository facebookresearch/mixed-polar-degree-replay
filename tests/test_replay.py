"""Portable positive and negative controls for the frozen certificate."""

from __future__ import annotations

import hashlib
import json
import runpy
import sys
import tempfile
import unittest
from pathlib import Path


class ReplayTest(unittest.TestCase):
    def setUp(self) -> None:
        self.source = Path(__file__).parent.parent
        self.api = runpy.run_path(str(self.source / "replay.py"))
        self.pin = self.trusted_pin
        self.payload = self.api["verify"](self.source, self.pin)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.root.chmod(0o755)
        for name in self.api["DIRECTORIES"]:
            path = self.root / name
            path.mkdir()
            path.chmod(0o755)
        for name, data in self.payload.items():
            self.write(name, data)
        self.write("MANIFEST.tsv", (self.source / "MANIFEST.tsv").read_bytes())

    trusted_pin: str = ""

    def write(self, name: str, data: bytes) -> None:
        path = self.root / name
        path.write_bytes(data)
        path.chmod(0o644)

    def repin(self) -> str:
        lines = []
        for name in sorted(self.payload):
            data = (self.root / name).read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            lines.append(f"{name}\tfile\t0644\t{len(data)}\t{digest}\n")
        manifest = "".join(lines).encode("ascii")
        self.write("MANIFEST.tsv", manifest)
        return hashlib.sha256(manifest).hexdigest()

    def test_clean_exact_replay(self) -> None:
        expected = (
            "a=3/4, B=6: (3, 9) < (19,) < (5, 5) < (3, 3, 3) < (1,)\n"
            "Certified fixed/mixed error ratio >= 2.95880113623"
        )
        self.assertEqual(self.api["run"](self.root, self.pin), expected)
        self.assertEqual(self.api["verify"](self.root, self.pin), self.payload)

    def test_bad_pin(self) -> None:
        with self.assertRaisesRegex(ValueError, "manifest pin"):
            self.api["verify"](self.root, "0" * 64)

    def test_manifest_noncanonical_even_when_repinned(self) -> None:
        path = self.root / "MANIFEST.tsv"
        manifest = path.read_bytes()
        for changed in (b"", manifest + manifest.splitlines(keepends=True)[0], manifest.replace(b"README.md", b"../README.md")):
            with self.subTest(changed=changed):
                self.write(path.name, changed)
                with self.assertRaisesRegex(ValueError, "manifest canonical"):
                    self.api["verify"](self.root, hashlib.sha256(changed).hexdigest())

    def test_member_bytes(self) -> None:
        for name in ("gate_certificates.json", "LICENSE"):
            with self.subTest(tampered=name):
                self.write(name, self.payload[name] + b" ")
                with self.assertRaisesRegex(ValueError, "member digest"):
                    self.api["verify"](self.root, self.pin)
                self.write(name, self.payload[name])

    def test_inventory(self) -> None:
        for name, error in (
            ("tests/__pycache__", "tests inventory"),
            (".github/workflows/other.yml", r"[.]github/workflows inventory"),
        ):
            with self.subTest(extra=name):
                extra = self.root / name
                extra.mkdir()
                with self.assertRaisesRegex(ValueError, error):
                    self.api["verify"](self.root, self.pin)
                extra.rmdir()
        for name, error in (
            ("gate_certificates.json", "member inventory"),
            ("CODE_OF_CONDUCT.md", "member inventory"),
            ("CONTRIBUTING.md", "member inventory"),
            ("LICENSE", "member inventory"),
            (".github/workflows/replay.yml", r"[.]github/workflows inventory"),
        ):
            with self.subTest(missing=name):
                (self.root / name).unlink()
                with self.assertRaisesRegex(ValueError, error):
                    self.api["verify"](self.root, self.pin)
                self.write(name, self.payload[name])

    def test_type_mode_links(self) -> None:
        manifest = self.root / "MANIFEST.tsv"
        manifest.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "file type/mode: MANIFEST"):
            self.api["verify"](self.root, self.pin)
        manifest.chmod(0o644)
        reference = self.root / "method_b_summary.txt"
        reference.unlink()
        reference.symlink_to(self.source / reference.name)
        with self.assertRaisesRegex(ValueError, "file type/mode: method_b"):
            self.api["verify"](self.root, self.pin)
        reference.unlink()
        reference.hardlink_to(self.root / "README.md")
        with self.assertRaisesRegex(ValueError, "file type/mode: README"):
            self.api["verify"](self.root, self.pin)

    def test_bad_certificate_even_when_repinned(self) -> None:
        name = "gate_certificates.json"
        cert = json.loads(self.payload[name])
        step = cert["schedules"]["(3, 9)"][-1]
        step["upper_candidate"] = ["0"] * 5
        self.write(name, json.dumps(cert).encode("ascii"))
        pin = self.repin()
        self.api["verify"](self.root, pin)
        with self.assertRaisesRegex(ValueError, "upper bound violated"):
            self.api["run"](self.root, pin)

    def test_bad_propagation(self) -> None:
        cert = json.loads(self.payload["gate_certificates.json"])
        cert["schedules"]["(3, 9)"][-1]["r_lo"] = cert["schedules"]["(3, 9)"][-1]["r_hi"]
        with self.assertRaisesRegex(ValueError, "ratio propagation"):
            self.api["replay"](json.dumps(cert).encode("ascii"))

    def test_reference_disagreement_even_when_repinned(self) -> None:
        name = "method_b_summary.txt"
        changed = self.payload[name].replace(b"1.25872025316e-9, 1.25872025317e-9", b"1.25872026327e-9, 1.25872026328e-9")
        self.assertNotEqual(changed, self.payload[name])
        self.write(name, changed)
        pin = self.repin()
        self.api["verify"](self.root, pin)
        with self.assertRaisesRegex(ValueError, "independent reference mismatch"):
            self.api["run"](self.root, pin)

    def test_touching_intervals_do_not_break_ties(self) -> None:
        bounds = self.api["replay"](self.payload["gate_certificates.json"])
        bounds[(19,)] = (bounds[(3, 9)][1], bounds[(19,)][1])
        with self.assertRaisesRegex(ValueError, "unresolved strict schedule order"):
            self.api["strict_order"](bounds)


def suite(pin: str) -> unittest.TestSuite:
    ReplayTest.trusted_pin = pin
    return unittest.defaultTestLoader.loadTestsFromTestCase(ReplayTest)


if __name__ == "__main__":
    result = unittest.TextTestRunner(verbosity=2).run(suite(sys.argv[1]))
    sys.exit(not result.wasSuccessful() or bool(result.skipped))
