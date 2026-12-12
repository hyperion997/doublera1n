"""LZVN decoder, a Python port of Apple's lzvn_decode_base.c from the lzfse project.

Copyright (c) 2015-2016, Apple Inc. All rights reserved.
Redistribution and use in source and binary forms, with or without modification, are permitted provided that
the following conditions are met:
  1. Redistributions of source code must retain the above copyright notice, this list of conditions and the
     following disclaimer.
  2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and
     the following disclaimer in the documentation and/or other materials provided with the distribution.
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

Streams produced by macOS carry padding after the end-of-stream opcode; the decoder stops at EOS and ignores
whatever follows, matching lzvn_decode_buffer with a larger input length."""
from .errors import APFSError

EOS = 0x06
NOP = (0x0E, 0x16)
LRG_L = 0xE0
SML_L = 0xE1
LRG_M = 0xF0
SML_M = 0xF1


def _build_opcode_sets():
    sml_d = set()
    for base in (0x00, 0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38,
                 0x40, 0x48, 0x50, 0x58, 0x60, 0x68,
                 0x80, 0x88, 0x90, 0x98, 0xC0, 0xC8):
        sml_d.update(range(base, base + 6))
    lrg_d = {0x07, 0x0F, 0x17, 0x1F, 0x27, 0x2F, 0x37, 0x3F, 0x47, 0x4F,
             0x57, 0x5F, 0x67, 0x6F, 0x87, 0x8F, 0x97, 0x9F, 0xC7, 0xCF}
    pre_d = {0x46, 0x4E, 0x56, 0x5E, 0x66, 0x6E, 0x86, 0x8E, 0x96, 0x9E, 0xC6, 0xCE}
    med_d = set(range(0xA0, 0xC0))
    udef = frozenset(range(256)) - (sml_d | lrg_d | pre_d | med_d |
                                    {EOS, *NOP, LRG_L, LRG_M} | set(range(0xE1, 0xF0)) | set(range(0xF1, 0x100)))
    expected_udef = frozenset({30, 38, 46, 54, 62} | set(range(112, 128)) | set(range(208, 224)))
    assert udef == expected_udef, "LZVN opcode table does not match lzvn_decode_base.c"
    return frozenset(sml_d), frozenset(lrg_d), frozenset(pre_d), frozenset(med_d)


SML_D, LRG_D, PRE_D, MED_D = _build_opcode_sets()


class LZVNError(APFSError):
    pass


def decompress(src, size=None):
    """Decode one LZVN stream. `size` (the expected output length, e.g. a decmpfs chunk) is enforced when given."""
    src = memoryview(bytes(src))
    n = len(src)
    out = bytearray()
    i = 0
    distance = 0

    def copy_match(d, m):
        start = len(out) - d
        if start < 0:
            raise LZVNError("match distance %d precedes the output start" % d)
        if d >= m:
            out.extend(out[start:start + m])
        else:
            # Overlapping match: byte-by-byte semantics, i.e. repeat the last d bytes.
            tail = bytes(out[start:])
            out.extend((tail * (m // d + 1))[:m])

    while True:
        if i >= n:
            raise LZVNError("truncated stream (no end-of-stream opcode)")
        opc = src[i]

        if opc in SML_D:
            L = opc >> 6
            M = ((opc >> 3) & 7) + 3
            if n - i <= 2 + L:
                raise LZVNError("truncated small-distance opcode at %d" % i)
            distance = ((opc & 7) << 8) | src[i + 1]
            if distance == 0:
                raise LZVNError("zero match distance at %d" % i)
            out += src[i + 2:i + 2 + L]
            copy_match(distance, M)
            i += 2 + L

        elif opc in MED_D:
            L = (opc >> 3) & 3
            if n - i <= 3 + L:
                raise LZVNError("truncated medium-distance opcode at %d" % i)
            opc23 = src[i + 1] | (src[i + 2] << 8)
            M = (((opc & 7) << 2) | (opc23 & 3)) + 3
            distance = opc23 >> 2
            if distance == 0:
                raise LZVNError("zero match distance at %d" % i)
            out += src[i + 3:i + 3 + L]
            copy_match(distance, M)
            i += 3 + L

        elif opc in LRG_D:
            L = opc >> 6
            M = ((opc >> 3) & 7) + 3
            if n - i <= 3 + L:
                raise LZVNError("truncated large-distance opcode at %d" % i)
            distance = src[i + 1] | (src[i + 2] << 8)
            if distance == 0:
                raise LZVNError("zero match distance at %d" % i)
            out += src[i + 3:i + 3 + L]
            copy_match(distance, M)
            i += 3 + L

        elif opc in PRE_D:
            L = opc >> 6
            M = ((opc >> 3) & 7) + 3
            if n - i <= 1 + L:
                raise LZVNError("truncated previous-distance opcode at %d" % i)
            out += src[i + 1:i + 1 + L]
            copy_match(distance, M)
            i += 1 + L

        elif opc == LRG_L:
            if n - i <= 2:
                raise LZVNError("truncated large-literal opcode at %d" % i)
            L = src[i + 1] + 16
            if n - i <= 2 + L:
                raise LZVNError("truncated large literal at %d" % i)
            out += src[i + 2:i + 2 + L]
            i += 2 + L

        elif SML_L <= opc <= 0xEF:
            L = opc & 0x0F
            if n - i <= 1 + L:
                raise LZVNError("truncated small-literal opcode at %d" % i)
            out += src[i + 1:i + 1 + L]
            i += 1 + L

        elif opc == LRG_M:
            if n - i <= 2:
                raise LZVNError("truncated large-match opcode at %d" % i)
            M = src[i + 1] + 16
            copy_match(distance, M)
            i += 2

        elif opc >= SML_M:
            M = opc & 0x0F
            copy_match(distance, M)
            i += 1

        elif opc in NOP:
            i += 1

        elif opc == EOS:
            if n - i < 8:
                raise LZVNError("truncated end-of-stream opcode at %d" % i)
            i += 8
            break

        else:
            raise LZVNError("undefined opcode 0x%02x at %d" % (opc, i))

    if size is not None and len(out) != size:
        raise LZVNError("decoded %d bytes, expected %d" % (len(out), size))
    return bytes(out)
