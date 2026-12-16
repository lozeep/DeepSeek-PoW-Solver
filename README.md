# DeepSeek-PoW-Solver (deepseekhashv1)

standalone solver for deepseek's proof-of-work puzzle. c implementation + python port.
client version (x-client-version): `2.10.2` (16.12.2026)

## what it does
server gives you: a 32-byte `challenge`, a `prefix` (salt_expiry_), and `difficulty` (usually 144000). find `n` in `[0, difficulty)` such that:

```
DeepSeekHashV1(prefix + str(n)) == challenge
```

## algorithm

keccak-f[1600] sponge, sha3-256 params, but the permutation **starts at round 1** (round 0 is skipped). verified against the site's `sha3_wasm_bg.*.wasm`.

| param | value |
|---|---|
| state | 1600 bits (25 × 64-bit lanes) |
| rate | 136 bytes |
| padding | `0x06 ... 0x80` |
| digest | 32 bytes |
| rounds | 1..23 (round 0 dropped) |

if you forget the round skip, you get plain sha3-256 and the hashes won't match.

## files

- `pow_core.c` — c solver, dll exports, `DS_MAIN` cli
- `pow_core.py` — python port (reference / verification)
- `README.md` — this file

## build

windows (zig, no msvc):

```sh
zig cc -O3 -shared -o pow_core.dll pow_core.c
zig cc -O3 -DDS_MAIN -o pow_solve.exe pow_core.c
```

linux/macos:

```sh
gcc -O3 -shared -fPIC -o pow_core.so pow_core.c
gcc -O3 -DDS_MAIN -o pow_solve pow_core.c
```

exported symbols: `ds_hash`, `ds_hash_hex`, `ds_solve`.

## usage

cli:

```sh
./pow_solve <challenge_hex> <prefix> <difficulty>
```

python:

```sh
python pow_core.py <challenge_hex> <prefix> <difficulty>
```

as a library:

```python
import pow_core
print(pow_core.ds_hash(b"abc_123_42").hex())
nonce = pow_core.ds_solve(challenge_hex, "abc_123_", 144000)
```

from another language (ctypes):

```python
import ctypes
lib = ctypes.CDLL("./pow_core.so")
lib.ds_solve.argtypes = [ctypes.c_char_p, ctypes.c_char_p,
                         ctypes.c_int64, ctypes.POINTER(ctypes.c_int64)]
lib.ds_solve.restype = ctypes.c_int
ans = ctypes.c_int64()
ok = lib.ds_solve(b"c0ffee...", b"abc_123_", 144000, ctypes.byref(ans))
print(ans.value if ok else "no solution")
```

## speed

single core, x86-64:

| impl | per keccakf | difficulty=144000 |
|---|---|---|
| c (-O3) | ~250 ns | ~35 ms |
| python | ~500 µs | ~70 s |

c is ~2000x faster. use the c build for real solving; python is only for reading / verification.

## verifying

hash the same message in both, compare:

```python
import pow_core
print(pow_core.ds_hash_hex("test_message"))
```

```c
char hex[65];
ds_hash_hex((const uint8_t *)"test_message", 12, hex);
printf("%s\n", hex);
```

if they differ, check:
1. round skip — `skip_first` must be 1, not 0
2. endianness — lanes load little-endian
3. padding — `0x06` after message, `0x80` at last byte of final block

## notes

- single-block fast path assumes `len(prefix) + len(str(difficulty-1)) < 135`. true for all realistic inputs.
- digit window reuse: block is allocated once, only the digit region is rewritten each iteration (`str(n)` overwritten, `0x06` placed at tail, reset after hash). avoids re-zeroing 136 bytes per loop.
- python `~x` on 64-bit: uses `x ^ 0xFFFFFFFFFFFFFFFF` to get the same bits as c.
- no multithreading, no progress output, difficulty ≤ 0 defaults to 144000.
- if deepseek changes the wasm, re-verify — the round-skip assumption could silently break.

for educational / interoperability use. respect the service's terms and rate limits.
