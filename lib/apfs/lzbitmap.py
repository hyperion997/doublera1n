"""LZBITMAP decompression, the codec behind decmpfs types 13 and 14.

LZBITMAP (magic ``ZBM\\x09``) is a bitmap LZ format: most of a chunk is
described by 8-byte bitmaps; a set bit means a literal byte follows, a clear
bit means "copy the byte `period` positions back".  A stream holds one or more
chunks; each chunk is either stored verbatim (after its 6-byte header) or
compressed with three metadata areas (period bytes, extra bitmap bytes, and a
nibble stream of bitmap numbers/repetition counts) plus 12 trailing bitmaps.

This is a Python port of the decompressor in libzbitmap by Ernesto A.
Fernández (MIT, Copyright (c) 2022 Corellium LLC).  The encoder is not ported;
we only need to read Apple's images.
"""

MAGIC = b'ZBM\x09'
MAGIC_SIZE = 4
MAX_DECMP_CHUNK = 0x8000       # one LZBITMAP chunk decompresses to at most 32 KiB
CHUNK_HEADER = 6               # len (u24) + decompressed length (u24)
COMPRESSED_HEADER = 15         # CHUNK_HEADER + three u24 metadata offsets
BITMAP_COUNT = 12              # indexes 3..14; 0..2 are "bitmap from meta area 2"
BITMAP_BASE = 3
BITMAP_BYTE_COUNT = 17         # 12 * (8 bitmap bits + 2 period-byte-count bits), padded


from .errors import APFSError


class LzBitmapError(APFSError):
    pass


def _u24(data, offset):
    return data[offset] | data[offset + 1] << 8 | data[offset + 2] << 16


def _read_bitmaps(data, start, end):
    """The 12 trailing bitmaps: 8 bitmap bits then 2 period-byte-count bits each, LSB first."""
    if end - start < BITMAP_BYTE_COUNT:
        raise LzBitmapError("chunk is too short for its trailing bitmaps")
    addr = end - BITMAP_BYTE_COUNT
    offset = 0

    def bit():
        nonlocal addr, offset
        if addr >= end:
            raise LzBitmapError("bitmap data runs past the chunk")
        value = (data[addr] >> offset) & 1
        offset += 1
        if offset == 8:
            offset = 0
            addr += 1
        return value

    bitmaps = []
    for _ in range(BITMAP_COUNT):
        bitmap = 0
        for i in range(8):
            bitmap |= bit() << i
        period_bytes = 0
        for i in range(2):
            period_bytes |= bit() << i
        if period_bytes > 2:
            raise LzBitmapError("bitmap asks for a %d-byte period" % period_bytes)
        bitmaps.append((bitmap, period_bytes))
    return bitmaps


def _decompress_chunk(data, start, end, out):
    """Decode one compressed chunk (data[start:end]) into `out`."""
    if end - start < COMPRESSED_HEADER:
        raise LzBitmapError("compressed chunk is shorter than its header")
    offset_1 = _u24(data, start + 6)
    offset_2 = _u24(data, start + 9)
    offset_3 = _u24(data, start + 12)
    length = end - start
    if offset_1 >= length or offset_2 >= length or offset_3 >= length:
        raise LzBitmapError("compressed chunk metadata offset is outside the chunk")
    meta_1 = start + offset_1
    meta_2 = start + offset_2
    meta_3 = start + offset_3
    meta_3_nibble = 0

    expected = _u24(data, start + 3)
    bitmaps = _read_bitmaps(data, start, end)
    base = len(out)            # bytes from earlier chunks, visible to back-references
    period = 8
    data_pos = start + COMPRESSED_HEADER
    written = 0

    def read_nibble():
        nonlocal meta_3, meta_3_nibble
        if meta_3 >= end:
            raise LzBitmapError("bitmap-number stream runs past the chunk")
        if meta_3_nibble == 0:
            value = data[meta_3] & 0x0F
            meta_3_nibble = 1
        else:
            value = (data[meta_3] >> 4) & 0x0F
            meta_3_nibble = 0
            meta_3 += 1
        return value

    def rewind_nibble():
        nonlocal meta_3, meta_3_nibble
        if meta_3_nibble == 0:
            meta_3_nibble = 1
            meta_3 -= 1
        else:
            meta_3_nibble = 0

    def apply(bitmap, period_bytes):
        nonlocal meta_1, data_pos, written, period
        if period_bytes:
            if meta_1 + period_bytes > end:
                raise LzBitmapError("period data runs past the chunk")
            period = 0
            for i in range(period_bytes):
                period |= data[meta_1 + i] << (8 * i)
            meta_1 += period_bytes
        if period == 0:
            raise LzBitmapError("zero repetition period")
        for i in range(8):
            if written == expected:
                break
            if bitmap & (1 << i):
                if data_pos >= end:
                    raise LzBitmapError("literal data runs past the chunk")
                out.append(data[data_pos])
                data_pos += 1
            else:
                if base + written < period:
                    raise LzBitmapError("repetition reaches before the output")
                out.append(out[base + written - period])
            written += 1

    def apply_number(number):
        nonlocal meta_2
        if number == 0x0F:
            raise LzBitmapError("invalid bitmap number 0xf")
        if number > 2:
            apply(*bitmaps[number - BITMAP_BASE])
        else:
            if meta_2 >= end:
                raise LzBitmapError("bitmap data runs past the chunk")
            apply(data[meta_2], number)
            meta_2 += 1

    while written < expected:
        number = read_nibble()
        if expected - written <= 8:
            repeat = 1
        else:
            nibble = read_nibble()
            if nibble != 0x0F:
                rewind_nibble()
                repeat = 1
            else:
                repeat = 4
                while nibble == 0x0F:
                    nibble = read_nibble()
                    repeat += nibble
                    if repeat > 0xFFFF:
                        raise LzBitmapError("repetition count overflows 16 bits")
        for _ in range(repeat):
            apply_number(number)


def decompress(data, expected=None):
    """Decompress a whole LZBITMAP buffer (magic included) and return the bytes.

    ``expected`` bounds the output while decoding (the C decoder's ``dest_left``); a chunk that
    would exceed it is rejected before it is expanded.
    """
    if len(data) < MAGIC_SIZE + CHUNK_HEADER or bytes(data[:MAGIC_SIZE]) != MAGIC:
        raise LzBitmapError("not an LZBITMAP buffer")
    out = bytearray()
    pos = MAGIC_SIZE
    while True:
        if pos + CHUNK_HEADER > len(data):
            raise LzBitmapError("truncated LZBITMAP chunk header")
        length = _u24(data, pos)
        decmp_length = _u24(data, pos + 3)
        if length < CHUNK_HEADER or pos + length > len(data):
            raise LzBitmapError("LZBITMAP chunk length %d is outside the buffer" % length)
        if decmp_length > MAX_DECMP_CHUNK:
            raise LzBitmapError("LZBITMAP chunk claims %d bytes" % decmp_length)
        if expected is not None and len(out) + decmp_length > expected:
            raise LzBitmapError("LZBITMAP output exceeds the expected %d bytes" % expected)
        end = pos + length
        if decmp_length == 0:
            if expected is not None and len(out) != expected:
                raise LzBitmapError("LZBITMAP decoded to %d bytes, expected %d" % (len(out), expected))
            return bytes(out)
        if decmp_length + CHUNK_HEADER == length:
            out += data[pos + CHUNK_HEADER:end]
        else:
            _decompress_chunk(data, pos, end, out)
        pos = end
