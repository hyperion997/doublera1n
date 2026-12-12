"""LZFSE decoder, a Python port of Apple's lzfse_decode_base.c (the lzfse project).

Copyright (c) 2015-2016, Apple Inc. All rights reserved.
Redistribution and use in source and binary forms, with or without modification, are permitted provided that
the following conditions are met:
  1. Redistributions of source code must retain the above copyright notice, this list of conditions and the
     following disclaimer.
  2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the
     following disclaimer in the documentation and/or other materials provided with the distribution.
  3. Neither the name of the copyright holder(s) nor the names of any contributors may be used to endorse or
     promote products derived from this software without specific prior written permission.
THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED
WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
DAMAGE.

The stream is a sequence of blocks, each introduced by a 4-byte little-endian magic:
`bvx-` raw, `bvxn` LZVN, `bvx1` LZFSE with uncompressed frequency tables, `bvx2` LZFSE with compressed
tables, `bvx$` end of stream. Every APFS decmpfs LZFSE chunk and every UDIF chunk of type 0x80000007 is one
such stream.
"""
import struct

from . import lzvn
from .errors import APFSError

MAGIC_END = 0x24787662      # bvx$
MAGIC_RAW = 0x2d787662      # bvx-
MAGIC_V1 = 0x31787662       # bvx1
MAGIC_V2 = 0x32787662       # bvx2
MAGIC_LZVN = 0x6e787662     # bvxn

L_SYMBOLS, M_SYMBOLS, D_SYMBOLS, LITERAL_SYMBOLS = 20, 20, 64, 256
L_STATES, M_STATES, D_STATES, LITERAL_STATES = 64, 64, 256, 1024
MATCHES_PER_BLOCK = 10000
LITERALS_PER_BLOCK = 4 * MATCHES_PER_BLOCK

V1_HEADER_SIZE = 772        # sizeof(lzfse_compressed_block_header_v1), padded to its 4-byte alignment

L_EXTRA_BITS = (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8)
L_BASE_VALUE = (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 28, 60)
M_EXTRA_BITS = (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11)
M_BASE_VALUE = (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 24, 56, 312)
D_EXTRA_BITS = (0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3,
                4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7,
                8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 11, 11, 11, 11,
                12, 12, 12, 12, 13, 13, 13, 13, 14, 14, 14, 14, 15, 15, 15, 15)
D_BASE_VALUE = (0, 1, 2, 3, 4, 6, 8, 10, 12, 16,
                20, 24, 28, 36, 44, 52, 60, 76, 92, 108,
                124, 156, 188, 220, 252, 316, 380, 444, 508, 636,
                764, 892, 1020, 1276, 1532, 1788, 2044, 2556, 3068, 3580,
                4092, 5116, 6140, 7164, 8188, 10236, 12284, 14332, 16380, 20476,
                24572, 28668, 32764, 40956, 49148, 57340, 65532, 81916, 98300, 114684,
                131068, 163836, 196604, 229372)

_FREQ_NBITS = (2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14,
               2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14)
_FREQ_VALUE = (0, 2, 1, 4, 0, 3, 1, -1, 0, 2, 1, 5, 0, 3, 1, -1,
               0, 2, 1, 6, 0, 3, 1, -1, 0, 2, 1, 7, 0, 3, 1, -1)

_MASK64 = (1 << 64) - 1


class LZFSEError(APFSError):
    pass


def _le32(data, offset):
    return struct.unpack_from('<I', data, offset)[0]


def _le64(data, offset):
    # Reads are allowed to run a few bytes past the end: Apple's decoder does exactly that, and the encoder
    # guarantees those bits are never consumed.
    chunk = bytes(data[offset:offset + 8])
    if len(chunk) < 8:
        chunk += b'\0' * (8 - len(chunk))
    return struct.unpack('<Q', chunk)[0]


def _clz32(value):
    return 32 - value.bit_length()


def _mask_lsb(x, nbits):
    return x & ((1 << nbits) - 1)


class _InStream:
    """The 64-bit FSE input stream: bits are read backwards from the end of a buffer."""

    __slots__ = ('accum', 'nbits', 'pos')

    def __init__(self, data, pos_end, start, nbits):
        if nbits:
            if pos_end - start < 8:
                raise LZFSEError("truncated stream")
            self.pos = pos_end - 8
            self.accum = _le64(data, self.pos)
            self.nbits = nbits + 64
        else:
            if pos_end - start < 7:
                raise LZFSEError("truncated stream")
            self.pos = pos_end - 7
            self.accum = _le64(data, self.pos) & 0xFFFFFFFFFFFFFF
            self.nbits = 56
        if not 56 <= self.nbits < 64 or (self.accum >> self.nbits):
            raise LZFSEError("bad FSE stream initial state")

    def flush(self, data, start):
        nbits = (63 - self.nbits) & -8
        pos = self.pos - (nbits >> 3)
        if pos < start:
            raise LZFSEError("FSE stream underrun")
        incoming = _le64(data, pos)
        self.accum = ((self.accum << nbits) | _mask_lsb(incoming, nbits)) & _MASK64
        self.nbits += nbits
        self.pos = pos

    def pull(self, nbits):
        if nbits > self.nbits:
            raise LZFSEError("FSE stream underrun")
        self.nbits -= nbits
        value = self.accum >> self.nbits
        self.accum &= (1 << self.nbits) - 1
        return value


def _init_literal_table(freq):
    table = [(0, 0, 0)] * LITERAL_STATES     # (k, symbol, delta)
    index = 0
    n_clz = _clz32(LITERAL_STATES)
    total = 0
    for symbol in range(LITERAL_SYMBOLS):
        f = freq[symbol]
        if not f:
            continue
        total += f
        if total > LITERAL_STATES:
            raise LZFSEError("literal frequency table overflows its states")
        k = _clz32(f) - n_clz
        j0 = ((2 * LITERAL_STATES) >> k) - f
        for j in range(f):
            if j < j0:
                table[index] = (k, symbol, (((f + j) << k) - LITERAL_STATES) & 0xFFFF)
            else:
                table[index] = (k - 1, symbol, ((j - j0) << (k - 1)) & 0xFFFF)
            index += 1
    return table


def _init_value_table(nstates, nsymbols, freq, vbits, vbase):
    table = [None] * nstates                 # (total_bits, value_bits, delta, vbase)
    index = 0
    n_clz = _clz32(nstates)
    total = 0
    for symbol in range(nsymbols):
        f = freq[symbol]
        if not f:
            continue
        total += f
        if total > nstates:
            raise LZFSEError("frequency table overflows its states")
        k = _clz32(f) - n_clz
        j0 = ((2 * nstates) >> k) - f
        for j in range(f):
            if j < j0:
                table[index] = (k + vbits[symbol], vbits[symbol],
                                (((f + j) << k) - nstates) & 0xFFFF, vbase[symbol])
            else:
                table[index] = (k - 1 + vbits[symbol], vbits[symbol],
                                ((j - j0) << (k - 1)) & 0xFFFF, vbase[symbol])
            index += 1
    for i in range(index, nstates):          # unused states decode as symbol 0 with no extra bits
        table[i] = (0, 0, 0, vbase[0])
    return table


def _literal_decode(state, table, stream):
    k, symbol, delta = table[state]
    return (delta + stream.pull(k)) & 0xFFFF, symbol


def _value_decode(state, table, stream):
    total_bits, value_bits, delta, vbase = table[state]
    bits = stream.pull(total_bits)
    return (delta + (bits >> value_bits)) & 0xFFFF, vbase + (bits & ((1 << value_bits) - 1))


def _freq_value(bits):
    b = bits & 31
    nbits = _FREQ_NBITS[b]
    if nbits == 8:
        return 8 + ((bits >> 4) & 0xF), nbits
    if nbits == 14:
        return 24 + ((bits >> 4) & 0x3FF), nbits
    return _FREQ_VALUE[b] & 0xFFFF, nbits


def _decode_freq_tables(data, freq_start, freq_end, header):
    """Decode the four Huffman-coded frequency tables of a bvx2 block into the v1 header dict."""
    accum = 0
    accum_nbits = 0
    cur = freq_start
    tables = (('l_freq', L_SYMBOLS), ('m_freq', M_SYMBOLS),
              ('d_freq', D_SYMBOLS), ('literal_freq', LITERAL_SYMBOLS))
    for name, count in tables:
        out = header[name]
        for i in range(count):
            while cur < freq_end and accum_nbits + 8 <= 32:
                accum |= data[cur] << accum_nbits
                accum_nbits += 8
                cur += 1
            value, nbits = _freq_value(accum)
            if nbits > accum_nbits:
                raise LZFSEError("truncated frequency table")
            out[i] = value
            accum >>= nbits
            accum_nbits -= nbits
    if accum_nbits >= 8 or cur != freq_end:
        raise LZFSEError("frequency table does not end on a byte boundary")


def _check_header(header):
    if header['n_literals'] > LITERALS_PER_BLOCK or header['n_matches'] > MATCHES_PER_BLOCK:
        raise LZFSEError("block counts out of range")
    for state in header['literal_state']:
        if state >= LITERAL_STATES:
            raise LZFSEError("literal state out of range")
    if header['l_state'] >= L_STATES or header['m_state'] >= M_STATES or header['d_state'] >= D_STATES:
        raise LZFSEError("L/M/D state out of range")


def _new_header(n_raw_bytes):
    return {
        'n_raw_bytes': n_raw_bytes,
        'n_literals': 0,
        'n_literal_payload_bytes': 0,
        'n_matches': 0,
        'n_lmd_payload_bytes': 0,
        'literal_bits': 0,
        'literal_state': [0, 0, 0, 0],
        'lmd_bits': 0,
        'l_state': 0, 'm_state': 0, 'd_state': 0,
        'l_freq': [0] * L_SYMBOLS,
        'm_freq': [0] * M_SYMBOLS,
        'd_freq': [0] * D_SYMBOLS,
        'literal_freq': [0] * LITERAL_SYMBOLS,
    }


def _parse_v2(data, block):
    """Parse the packed bvx2 header of the block that starts at `block`; returns (header, header_size)."""
    header = _new_header(_le32(data, block + 4))
    p0 = _le64(data, block + 8)
    p1 = _le64(data, block + 16)
    p2 = _le64(data, block + 24)
    header_size = p2 & 0xFFFFFFFF
    if header_size < 32 or block + header_size > len(data):
        raise LZFSEError("bad bvx2 header size")
    header['n_literals'] = p0 & 0xFFFFF
    header['n_literal_payload_bytes'] = (p0 >> 20) & 0xFFFFF
    header['n_matches'] = (p0 >> 40) & 0xFFFFF
    header['literal_bits'] = ((p0 >> 60) & 7) - 7
    header['literal_state'] = [(p1 >> (10 * i)) & 0x3FF for i in range(4)]
    header['n_lmd_payload_bytes'] = (p1 >> 40) & 0xFFFFF
    header['lmd_bits'] = ((p1 >> 60) & 7) - 7
    header['l_state'] = (p2 >> 32) & 0x3FF
    header['m_state'] = (p2 >> 42) & 0x3FF
    header['d_state'] = (p2 >> 52) & 0x3FF
    _decode_freq_tables(data, block + 32, block + header_size, header)
    return header, header_size


def _parse_v1(data, block):
    """Parse a bvx1 header (uncompressed frequency tables); returns (header, header_size)."""
    if block + V1_HEADER_SIZE > len(data):
        raise LZFSEError("truncated bvx1 header")
    raw = struct.unpack_from('<7Ii4Hi3H', data, block)
    header = _new_header(raw[1])
    header['n_literals'] = raw[3]
    header['n_matches'] = raw[4]
    header['n_literal_payload_bytes'] = raw[5]
    header['n_lmd_payload_bytes'] = raw[6]
    header['literal_bits'] = raw[7]
    header['literal_state'] = list(raw[8:12])
    header['lmd_bits'] = raw[12]
    header['l_state'], header['m_state'], header['d_state'] = raw[13], raw[14], raw[15]
    freqs = struct.unpack_from('<%dH' % (L_SYMBOLS + M_SYMBOLS + D_SYMBOLS + LITERAL_SYMBOLS),
                               data, block + 50)
    offset = 0
    for name, count in (('l_freq', L_SYMBOLS), ('m_freq', M_SYMBOLS),
                        ('d_freq', D_SYMBOLS), ('literal_freq', LITERAL_SYMBOLS)):
        header[name] = list(freqs[offset:offset + count])
        offset += count
    return header, V1_HEADER_SIZE


def _decode_literals(data, start, header):
    """Decode the literal payload that starts at `start` into one byte per literal (four interleaved states)."""
    n_literals = header['n_literals']
    if n_literals % 4:
        raise LZFSEError("literal count is not a multiple of four")
    table = _init_literal_table(header['literal_freq'])
    pos_end = start + header['n_literal_payload_bytes']
    stream = _InStream(data, pos_end, 0, header['literal_bits'])
    states = list(header['literal_state'])
    literals = bytearray(n_literals)
    for i in range(0, n_literals, 4):
        stream.flush(data, 0)
        for j in range(4):
            states[j], literals[i + j] = _literal_decode(states[j], table, stream)
    return literals


def _decode_lmd(data, lmd_start, header, literals, out):
    """Decode the L/M/D triplets and append their literal and match bytes to `out`."""
    l_table = _init_value_table(L_STATES, L_SYMBOLS, header['l_freq'], L_EXTRA_BITS, L_BASE_VALUE)
    m_table = _init_value_table(M_STATES, M_SYMBOLS, header['m_freq'], M_EXTRA_BITS, M_BASE_VALUE)
    d_table = _init_value_table(D_STATES, D_SYMBOLS, header['d_freq'], D_EXTRA_BITS, D_BASE_VALUE)

    pos_end = lmd_start + header['n_lmd_payload_bytes']
    stream = _InStream(data, pos_end, 0, header['lmd_bits'])
    l_state, m_state, d_state = header['l_state'], header['m_state'], header['d_state']
    distance = -1
    literal_pos = 0

    for _ in range(header['n_matches']):
        stream.flush(data, 0)
        l_state, length = _value_decode(l_state, l_table, stream)
        m_state, match = _value_decode(m_state, m_table, stream)
        d_state, new_distance = _value_decode(d_state, d_table, stream)
        if new_distance:
            distance = new_distance

        if literal_pos + length > len(literals):
            raise LZFSEError("literal overrun")
        out += literals[literal_pos:literal_pos + length]
        literal_pos += length

        if distance <= 0 or distance > len(out):
            raise LZFSEError("match distance out of range")
        start = len(out) - distance
        if distance >= match:
            out += out[start:start + match]
        else:
            # Overlapping match: the source keeps producing the bytes it just wrote.
            out += (out[start:] * (match // distance + 1))[:match]


def decompress(src, size=None):
    """Decode one LZFSE stream. `size` (expected output length) is enforced when given."""
    data = bytes(src)
    n = len(data)
    pos = 0
    out = bytearray()
    seen_block = False

    while True:
        if pos + 4 > n:
            if seen_block:
                break                    # tolerate a stream that ends without the bvx$ terminator
            raise LZFSEError("truncated stream (no block)")
        magic = _le32(data, pos)
        pos += 4
        seen_block = True

        if magic == MAGIC_END:
            break

        if magic == MAGIC_RAW:
            if pos + 4 > n:
                raise LZFSEError("truncated raw block")
            n_raw = _le32(data, pos)
            pos += 4
            if pos + n_raw > n:
                raise LZFSEError("truncated raw block")
            out += data[pos:pos + n_raw]
            pos += n_raw
            continue

        if magic == MAGIC_LZVN:
            if pos + 8 > n:
                raise LZFSEError("truncated LZVN block")
            n_raw, n_payload = struct.unpack_from('<II', data, pos)
            pos += 8
            if pos + n_payload > n:
                raise LZFSEError("truncated LZVN block")
            out += lzvn.decompress(data[pos:pos + n_payload], n_raw)
            pos += n_payload
            continue

        if magic == MAGIC_V2:
            header, header_size = _parse_v2(data, pos - 4)
        elif magic == MAGIC_V1:
            header, header_size = _parse_v1(data, pos - 4)
        else:
            raise LZFSEError("bad block magic 0x%08x at %d" % (magic, pos - 4))

        _check_header(header)
        block = pos - 4
        literal_start = block + header_size
        lmd_start = literal_start + header['n_literal_payload_bytes']
        if lmd_start + header['n_lmd_payload_bytes'] > n:
            raise LZFSEError("truncated LZFSE block")

        literals = _decode_literals(data, literal_start, header)
        _decode_lmd(data, lmd_start, header, literals, out)
        pos = lmd_start + header['n_lmd_payload_bytes']

    if size is not None and len(out) != size:
        raise LZFSEError("decoded %d bytes, expected %d" % (len(out), size))
    return bytes(out)
