import tempfile
import unittest
from pathlib import Path

from decompai.static_analysis.entropy import analysis_profile


class EntropyProfileTests(unittest.TestCase):
    def test_low_entropy_entry_stub_in_high_entropy_section_is_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "stub.exe"
            stub = b"\x90" * 1024
            packed = bytes(range(256)) * 64
            sample.write_bytes(stub + packed)
            report = dict(
                pe=dict(entry_rva=0x1000),
                properties=dict(pe=dict(sections=[
                    dict(name=".text", rva=0x1000, offset=0, raw_size=len(stub) + len(packed),
                         virtual_size=len(stub) + len(packed), rights="RX", entropy=7.8),
                ])),
            )
            profile = analysis_profile(report, sample)
        self.assertTrue(profile["detected"])
        self.assertFalse(profile["entry_in_high_entropy"])
        self.assertFalse(profile["skip_ghidra"])
        self.assertEqual(profile["opaque_ranges"], [dict(rva=0x1000 + 1024, size=len(packed))])

    def test_tiny_low_entropy_section_does_not_prevent_uniform_skip(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "packed.exe"
            stub = b"\x90" * 512
            packed = bytes(range(256)) * 32
            sample.write_bytes(stub + packed)
            report = dict(
                pe=dict(entry_rva=0x2000),
                properties=dict(pe=dict(sections=[
                    dict(name=".text", rva=0x1000, offset=0, raw_size=len(stub),
                         virtual_size=len(stub), rights="RX", entropy=0.0),
                    dict(name=".pack", rva=0x2000, offset=len(stub), raw_size=len(packed),
                         virtual_size=len(packed), rights="RX", entropy=8.0),
                ])),
            )
            profile = analysis_profile(report, sample)
        self.assertTrue(profile["skip_ghidra"])
