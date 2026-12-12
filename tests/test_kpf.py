"""Patch records: original-byte validation and overlap refusal."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'lib'))

import kpf  # noqa: E402


def rec(name, off, orig, new):
    return {'id': name, 'offset': off,
            'originalBytes': orig.hex(), 'replacementBytes': new.hex()}


class RecordsToWords(unittest.TestCase):
    def test_two_records_on_one_byte_are_refused(self):
        # the word dict used to merge these silently; the later record won
        recs = [rec('a', 4, b'\x00\x00', b'\x01\x00'),
                rec('b', 5, b'\x00\x00', b'\x00\x02')]
        with self.assertRaises(SystemExit) as e:
            kpf.records_to_words(bytes(16), recs)
        self.assertIn('overlaps a', str(e.exception))

    def test_adjacent_bytes_in_one_word_combine(self):
        recs = [rec('a', 4, b'\x00', b'\x01'),
                rec('b', 5, b'\x00', b'\x02')]
        self.assertEqual(kpf.records_to_words(bytes(16), recs), [(4, 0, 0x0201)])

    def test_mismatched_original_bytes_are_refused(self):
        with self.assertRaises(SystemExit) as e:
            kpf.records_to_words(b'\xaa' * 16, [rec('a', 4, b'\x00' * 4, b'\x01' * 4)])
        self.assertIn('do not match', str(e.exception))


if __name__ == '__main__':
    unittest.main()
