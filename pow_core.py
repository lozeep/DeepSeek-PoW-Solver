"""
DeepSeek PoW ("DeepSeekHashV1") solver
usage: python pow_core.py <challenge_hex> <prefix> <difficulty>

note: better use a C version 
"""

import struct
import sys

RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a,
    0x8000000080008000, 0x000000000000808b, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008a,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800a, 0x800000008000000a, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

ROTC = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
]

PILN = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
]

MASK = (1 << 64) - 1

def _rotl64(x, n):
    return ((x << n) | (x >> (64 - n))) & MASK
def _keccakf(st, skip_first):
    bc = [0, 0, 0, 0, 0]
    for r in range(skip_first, 24):
        # theta
        for i in range(5):
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20]
        for i in range(5):
            t = bc[(i + 4) % 5] ^ _rotl64(bc[(i + 1) % 5], 1)
            for j in range(0, 25, 5):
                st[j + i] ^= t

        # rho + pi
        t = st[1]
        for i in range(24):
            j = PILN[i]
            bc[0] = st[j]
            st[j] = _rotl64(t, ROTC[i])
            t = bc[0]

        # chi   (Python's ~x on non-negatives = x ^ MASK, matching 64-bit C)
        for j in range(0, 25, 5):
            for i in range(5):
                bc[i] = st[j + i]
            for i in range(5):
                st[j + i] ^= (bc[(i + 1) % 5] ^ MASK) & bc[(i + 2) % 5]

        # iota
        st[0] ^= RC[r]
def ds_hash(msg):
    if isinstance(msg, str):
        msg = msg.encode()
    st = [0] * 25
    off = 0
    while True:
        remaining = len(msg) - off
        chunk = min(remaining, 136) if remaining > 0 else 0
        blk = bytearray(136)
        if chunk > 0:
            blk[:chunk] = msg[off:off + chunk]
        if remaining < 136:
            blk[chunk] = 0x06
            blk[135] |= 0x80
        lanes = struct.unpack('<17Q', blk)
        for i in range(17):
            st[i] ^= lanes[i]
        _keccakf(st, 1)
        if remaining < 136:
            break
        off += 136
    return struct.pack('<4Q', st[0], st[1], st[2], st[3])


def ds_hash_hex(msg):
    return ds_hash(msg).hex()
def _hexval(c):
    if '0' <= c <= '9':
        return ord(c) - ord('0')
    if 'a' <= c <= 'f':
        return ord(c) - ord('a') + 10
    if 'A' <= c <= 'F':
        return ord(c) - ord('A') + 10
    return -1


def _parse_hex32(s):
    """Parse at least 32 bytes of hex; return bytes or None."""
    if not isinstance(s, str) or len(s) < 64:
        return None
    out = bytearray(32)
    for i in range(32):
        hi = _hexval(s[i * 2])
        lo = _hexval(s[i * 2 + 1])
        if hi < 0 or lo < 0:
            return None
        out[i] = (hi << 4) | lo
    return bytes(out)


def ds_solve(challenge_hex, prefix, difficulty):
    if difficulty <= 0:
        difficulty = 144000

    target = _parse_hex32(challenge_hex)
    if target is None:
        return None
    want = struct.unpack('<4Q', target)

    if isinstance(prefix, str):
        prefix = prefix.encode()
    plen = len(prefix)
    if plen <= 0 or plen >= 128:
        return None
    if plen + len(str(difficulty - 1)) >= 135:
        return None

    blk = bytearray(136)
    blk[:plen] = prefix
    blk[135] |= 0x80
    zero8 = b'\x00' * 8

    for n in range(difficulty):
        blk[plen:plen + 8] = zero8
        dstr = str(n).encode()
        dlen = len(dstr)
        blk[plen:plen + dlen] = dstr
        tail = plen + dlen
        blk[tail] = 0x06

        st = list(struct.unpack('<17Q', blk)) + [0] * 8
        _keccakf(st, 1)

        if (st[0] == want[0] and st[1] == want[1] and
                st[2] == want[2] and st[3] == want[3]):
            return n
        blk[tail] = 0

    return None

if __name__ == '__main__':
    if len(sys.argv) < 4:
        print(f"usage: {sys.argv[0]} <challenge_hex> <prefix> <difficulty>",
              file=sys.stderr)
        sys.exit(2)
    diff = int(sys.argv[3])
    ans = ds_solve(sys.argv[1], sys.argv[2], diff)
    if ans is None:
        print(f"no solution in [0,{diff})", file=sys.stderr)
        sys.exit(1)
    print(ans)
