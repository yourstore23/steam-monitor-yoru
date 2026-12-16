import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import resolve_patterns as R  # noqa: E402


class FakeImage:
    def __init__(self):
        self.buf = bytearray(0x400)
        self.exc_rva = 0x40
        self.exc_sz = 3 * 12
        self.buf[self.exc_rva:self.exc_rva + self.exc_sz] = b"".join(
            struct.pack("<III", b, e, u)
            for b, e, u in ((0x100, 0x109, 0x200),
                            (0x109, 0x120, 0x300),
                            (0x120, 0x180, 0x330))
        )
        # primary 0x100: no chain flag
        self.buf[0x200] = 1
        self.buf[0x201] = 9
        self.buf[0x202] = 2
        # fragment 0x109 chains to the primary entry
        struct.pack_into("<4B", self.buf, 0x300, 0x21, 8, 2, 0)
        struct.pack_into("<III", self.buf, 0x308, 0x100, 0x109, 0x200)
        # fragment 0x120 chains to the intermediate fragment
        struct.pack_into("<4B", self.buf, 0x330, 0x21, 8, 1, 0)
        struct.pack_into("<III", self.buf, 0x338, 0x109, 0x120, 0x300)

    def rva2off(self, rva):
        return rva


class PrimaryEntryTests(unittest.TestCase):
    def test_primary_returns_itself(self):
        self.assertEqual(R.primary_entry(FakeImage(), 0x100), 0x100)

    def test_single_chain_step(self):
        self.assertEqual(R.primary_entry(FakeImage(), 0x109), 0x100)

    def test_multi_chain_step(self):
        self.assertEqual(R.primary_entry(FakeImage(), 0x120), 0x100)

    def test_unknown_rva_is_unchanged(self):
        self.assertEqual(R.primary_entry(FakeImage(), 0xDEAD), 0xDEAD)


if __name__ == "__main__":
    unittest.main()
