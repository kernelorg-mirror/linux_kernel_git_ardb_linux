#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Independent reference implementation of FGK_PRNG_CHACHA20_FY_V1 (§8.1).

    fgk_ref.py perm SEEDHEX N        print perm[k], one per line
    fgk_ref.py keystream SEEDHEX N   print N keystream words (hex)
    fgk_ref.py selftest              RFC 8439 vectors

Written from the design text and RFC 8439, sharing no code with libfgk.
"""
import struct
import sys

M32 = 0xffffffff
NONCE = b"FGKASLR\x00v1\x00\x00"


def rotl(v, n):
    return ((v << n) & M32) | (v >> (32 - n))


def quarter(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & M32; x[d] = rotl(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & M32; x[b] = rotl(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & M32; x[d] = rotl(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & M32; x[b] = rotl(x[b] ^ x[c], 7)


def block(key, counter, nonce):
    st = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]
    st += list(struct.unpack('<8I', key))
    st += [counter & M32]
    st += list(struct.unpack('<3I', nonce))
    x = st[:]
    for _ in range(10):
        quarter(x, 0, 4, 8, 12); quarter(x, 1, 5, 9, 13)
        quarter(x, 2, 6, 10, 14); quarter(x, 3, 7, 11, 15)
        quarter(x, 0, 5, 10, 15); quarter(x, 1, 6, 11, 12)
        quarter(x, 2, 7, 8, 13); quarter(x, 3, 4, 9, 14)
    return struct.pack('<16I', *[(x[i] + st[i]) & M32 for i in range(16)])


def words(seed):
    counter = 0
    while True:
        b = block(seed, counter, NONCE)
        counter += 1
        for w in struct.unpack('<16I', b):
            yield w


def permute(seed, n):
    w = words(seed)
    perm = list(range(n))
    for i in range(n - 1, 0, -1):
        bound = i + 1
        limit = 2**32 - (2**32 % bound)
        while True:
            u = next(w)
            if u < limit:
                break
        j = u % bound
        perm[i], perm[j] = perm[j], perm[i]
    return perm


def selftest():
    key = bytes(range(32))
    nonce = bytes([0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0])
    out = block(key, 1, nonce)
    assert out.hex() == ('10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e'
                         'd2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e'), out.hex()
    z = block(bytes(32), 0, bytes(12))
    assert z.hex().startswith('76b8e0ada0f13d90405d6ae55386bd28'), z.hex()
    print('fgk_ref: RFC 8439 vectors ok')


def main():
    if sys.argv[1] == 'selftest':
        selftest()
        return
    seed = bytes.fromhex(sys.argv[2])
    assert len(seed) == 32
    n = int(sys.argv[3], 0)
    if sys.argv[1] == 'perm':
        print('\n'.join(str(x) for x in permute(seed, n)))
    elif sys.argv[1] == 'keystream':
        w = words(seed)
        print('\n'.join('%08x' % next(w) for _ in range(n)))


if __name__ == '__main__':
    main()
