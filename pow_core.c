/*
 * DeepSeek PoW ("DeepSeekHashV1") solver.
 * usage: pow_solve <challenge_hex> <prefix> <difficulty>
 */

#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif

#define ROTL64(x, n) (((x) << (n)) | ((x) >> (64 - (n))))

static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

static const int ROTC[24] = {
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
};

static const int PILN[24] = {
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
};

static inline void keccakf(uint64_t st[25], int skip_first)
{
    uint64_t bc[5], t;
    int i, j, r;
    for (r = skip_first; r < 24; r++) {
        for (i = 0; i < 5; i++)
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (i = 0; i < 5; i++) {
            t = bc[(i + 4) % 5] ^ ROTL64(bc[(i + 1) % 5], 1);
            for (j = 0; j < 25; j += 5)
                st[j + i] ^= t;
        }
        t = st[1];
        for (i = 0; i < 24; i++) {
            j = PILN[i];
            bc[0] = st[j];
            st[j] = ROTL64(t, ROTC[i]);
            t = bc[0];
        }
        for (j = 0; j < 25; j += 5) {
            for (i = 0; i < 5; i++)
                bc[i] = st[j + i];
            for (i = 0; i < 5; i++)
                st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        st[0] ^= RC[r];
    }
}

static inline uint64_t load64le(const uint8_t *p)
{
    uint64_t v = 0;
    int i;
    for (i = 7; i >= 0; i--)
        v = (v << 8) | p[i];
    return v;
}
EXPORT void ds_hash(const uint8_t *msg, int len, uint8_t out[32])
{
    uint64_t st[25];
    uint8_t blk[136];
    int off, i;

    memset(st, 0, sizeof(st));
    for (off = 0; ; off += 136) {
        int remaining = len - off;
        int chunk = remaining > 0 ? (remaining > 136 ? 136 : remaining) : 0;
        memset(blk, 0, sizeof(blk));
        if (chunk > 0)
            memcpy(blk, msg + off, (size_t)chunk);
        if (remaining < 136) {           /* last block */
            blk[chunk] = 0x06;
            blk[135] |= 0x80;
        }
        for (i = 0; i < 17; i++)
            st[i] ^= load64le(blk + i * 8);
        keccakf(st, 1);
        if (remaining < 136)
            break;
    }
    for (i = 0; i < 4; i++) {
        uint64_t lane = st[i];
        int b;
        for (b = 0; b < 8; b++)
            out[i * 8 + b] = (uint8_t)(lane >> (8 * b));
    }
}

EXPORT void ds_hash_hex(const uint8_t *msg, int len, char *out65)
{
    uint8_t d[32];
    static const char *hx = "0123456789abcdef";
    int i;
    ds_hash(msg, len, d);
    for (i = 0; i < 32; i++) {
        out65[i * 2] = hx[d[i] >> 4];
        out65[i * 2 + 1] = hx[d[i] & 15];
    }
    out65[64] = '\0';
}

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static inline int put_dec(uint8_t *dst, uint64_t v)
{
    uint8_t tmp[20];
    int n = 0, i;
    do {
        tmp[n++] = (uint8_t)('0' + v % 10);
        v /= 10;
    } while (v);
    for (i = 0; i < n; i++)
        dst[i] = tmp[n - 1 - i];
    return n;
}

EXPORT int ds_solve(const char *challenge_hex, const char *prefix,
                    int64_t difficulty, int64_t *answer)
{
    uint64_t st[25], want[4];
    uint8_t blk[136];
    int plen, i, plen_ok = 1;
    int64_t n;

    if (!challenge_hex || !prefix || !answer) return 0;
    if (difficulty <= 0) difficulty = 144000;

    {
        uint8_t target[32];
        for (i = 0; i < 32; i++) {
            int hi = hexval((unsigned char)challenge_hex[i * 2]);
            int lo = hexval((unsigned char)challenge_hex[i * 2 + 1]);
            if (hi < 0 || lo < 0) { plen_ok = 0; break; }
            target[i] = (uint8_t)((hi << 4) | lo);
        }
        if (!plen_ok) return 0;
        for (i = 0; i < 4; i++)
            want[i] = load64le(target + i * 8);
    }

    plen = (int)strlen(prefix);
    if (plen <= 0 || plen >= 128) return 0;

    memset(blk, 0, sizeof(blk));
    memcpy(blk, prefix, (size_t)plen);
    blk[135] |= 0x80;
    for (n = 0; n < difficulty; n++) {
        int dlen, tail;
        memset(blk + plen, 0, 8);
        dlen = put_dec(blk + plen, (uint64_t)n);
        tail = plen + dlen;
        blk[tail] = 0x06;

        for (i = 0; i < 17; i++)
            st[i] = load64le(blk + i * 8);
        for (i = 17; i < 25; i++)
            st[i] = 0;

        keccakf(st, 1);

        if (st[0] == want[0] && st[1] == want[1] &&
            st[2] == want[2] && st[3] == want[3]) {
            *answer = n;
            return 1;
        }
        blk[tail] = 0;
    }
    return 0;
}
#ifdef DS_MAIN
int main(int argc, char **argv)
{
    int64_t ans = 0, diff;
    if (argc < 4) {
        fprintf(stderr, "usage: %s <challenge_hex> <prefix> <difficulty>\n", argv[0]);
        return 2;
    }
    diff = (int64_t)strtoll(argv[3], NULL, 10);
    if (!ds_solve(argv[1], argv[2], diff, &ans)) {
        fprintf(stderr, "no solution in [0,%lld)\n", (long long)diff);
        return 1;
    }
    printf("%lld\n", (long long)ans);
    return 0;
}
#endif
