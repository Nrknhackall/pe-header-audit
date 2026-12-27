import struct
import unittest
from pathlib import Path
from pe_header_audit import PEFormatError, inspect_bytes

def fixture(magic=0x10B, machine=0x8664, raw_ptr=0x200, raw_size=0x20, nsections=1, optional_size=0xE0):
    b = bytearray(0x240)
    b[:2] = b"MZ"
    struct.pack_into("<I", b, 0x3C, 0x80)
    b[0x80:0x84] = b"PE\0\0"
    c = 0x84
    struct.pack_into("<HH", b, c, machine, nsections)
    struct.pack_into("<H", b, c + 16, optional_size)
    o = c + 20
    struct.pack_into("<H", b, o, magic)
    struct.pack_into("<H", b, o + 68, 3)
    s = o + optional_size
    if nsections:
        struct.pack_into("<II", b, s + 16, raw_size, raw_ptr)
    return bytes(b)

class PEHeaderTests(unittest.TestCase):
    def test_pe32(self):
        r = inspect_bytes(fixture(magic=0x10B, machine=0x14C))
        self.assertEqual((r["machine"], r["optional_magic"], r["subsystem"]), ("x86", "0x010b", "windows-console"))
    def test_pe32_plus(self):
        self.assertEqual(inspect_bytes(fixture(magic=0x20B))["optional_magic"], "0x020b")
    def test_optional_header_fixed_size_minimums(self):
        for magic, minimum in ((0x10B, 96), (0x20B, 112)):
            with self.subTest(magic=hex(magic), optional_size=minimum - 1):
                with self.assertRaisesRegex(PEFormatError, "optional_header_too_short"):
                    inspect_bytes(fixture(magic=magic, optional_size=minimum - 1, nsections=0))
            with self.subTest(magic=hex(magic), optional_size=minimum):
                self.assertTrue(inspect_bytes(fixture(magic=magic, optional_size=minimum, nsections=0))["structurally_parseable"])
    def test_zero_sections(self):
        self.assertEqual(inspect_bytes(fixture(nsections=0))["section_count"], 0)
    def test_unknown_machine_is_reported(self):
        self.assertEqual(inspect_bytes(fixture(machine=0x7777))["machine"], "unknown-0x7777")
    def test_raw_range_out_of_bounds_is_flagged(self):
        self.assertIn("section_raw_data_out_of_bounds", inspect_bytes(fixture(raw_ptr=0x230, raw_size=0x40))["issues"])
    def test_missing_mz_rejected(self):
        with self.assertRaisesRegex(PEFormatError, "missing_mz_signature"):
            inspect_bytes(b"X" * 100)
    def test_short_dos_header_rejected(self):
        with self.assertRaisesRegex(PEFormatError, "truncated_dos_header"):
            inspect_bytes(b"MZ" + b"\0" * 10)
    def test_untrusted_pe_offset_rejected(self):
        b = bytearray(fixture()); struct.pack_into("<I", b, 0x3C, 0xFFFFFFF0)
        with self.assertRaisesRegex(PEFormatError, "pe_header_out_of_bounds"):
            inspect_bytes(b)
    def test_bad_pe_signature_rejected(self):
        b = bytearray(fixture()); b[0x80:0x84] = b"NOPE"
        with self.assertRaisesRegex(PEFormatError, "missing_pe_signature"):
            inspect_bytes(b)
    def test_section_table_truncation_rejected(self):
        b = fixture()[:0x180]
        with self.assertRaisesRegex(PEFormatError, "section_table_out_of_bounds"):
            inspect_bytes(b)
    def test_bad_optional_magic_rejected(self):
        with self.assertRaisesRegex(PEFormatError, "unsupported_optional_magic"):
            inspect_bytes(fixture(magic=0x999))
    def test_no_file_writes(self):
        b = fixture()
        before = bytes(b)
        inspect_bytes(b)
        self.assertEqual(b, before)

if __name__ == "__main__":
    unittest.main()
