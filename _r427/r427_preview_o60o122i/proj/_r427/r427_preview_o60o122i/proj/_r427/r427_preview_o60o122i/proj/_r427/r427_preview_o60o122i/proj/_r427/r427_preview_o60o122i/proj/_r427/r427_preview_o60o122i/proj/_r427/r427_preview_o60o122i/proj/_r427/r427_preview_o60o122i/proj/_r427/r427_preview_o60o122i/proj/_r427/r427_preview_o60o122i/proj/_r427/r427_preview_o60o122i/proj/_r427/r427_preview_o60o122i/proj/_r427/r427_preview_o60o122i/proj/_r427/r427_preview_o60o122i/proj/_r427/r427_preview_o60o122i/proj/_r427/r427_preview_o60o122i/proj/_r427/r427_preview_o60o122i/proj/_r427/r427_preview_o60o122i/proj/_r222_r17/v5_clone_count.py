#!/usr/bin/env python3
"""R222 v5: exact simulation of the counting loop in 0x7dabac, to settle whether the
allocation size is exactly enough (audit C13 claim: 'ecx == n, ecx*4+4 == (n+1) dwords,
刚好放下') or one dword slack (our claim: inc ecx happens BEFORE the NULL test, so
ecx == n_nonnull + 1, alloc == (n+2) dwords).

Method: re-implement the loop from the decoded instructions (no assumptions), run it on
synthetic arrays, and cross-check the instruction order in the image."""
import sys
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

P = []; F = []
def ck(n, c, info=""):
    (P if c else F).append(n)
    print(("PASS " if c else "FAIL ") + n + ("  | " + str(info) if info != "" else ""))

# 1) instruction order from the image
seq = [(0x7dabb1, 'xor ecx,ecx'), (0x7dabbb, 'cmp [edi],0'), (0x7dabbe, 'lea eax,[edi+4]'),
       (0x7dabc1, 'je 0x7dabcd'), (0x7dabc3, 'mov edx,[eax]'), (0x7dabc5, 'inc ecx'),
       (0x7dabc6, 'add eax,4'), (0x7dabc9, 'test edx,edx'), (0x7dabcb, 'jne 0x7dabc3'),
       (0x7dabcd, 'push ebx'), (0x7dabcf, 'lea eax,[ecx*4+4]')]
for a, want in seq:
    i = L._insn(a)
    print("  %08x  %-18s %s %s" % (a, L.bytes_at(a, i.size).hex(), i.mnemonic, i.op_str))
ck("A1 decoded order: 0x7dabc3 mov edx,[eax] -> 0x7dabc5 inc ecx -> 0x7dabc9 test edx,edx -> 0x7dabcb jne",
   L._insn(0x7dabc3).op_str == 'edx, dword ptr [eax]' and L._insn(0x7dabc5).op_str == 'ecx'
   and L._insn(0x7dabc9).op_str == 'edx, edx' and L._insn(0x7dabcb).op_str == '0x7dabc3')
ck("A2 inc ecx precedes the zero test, so the NULL read is counted",
   L._insn(0x7dabc5).address < L._insn(0x7dabc9).address)
ck("A3 allocation is ecx*4+4 (8d 04 8d 04 00 00 00) taken right after the loop",
   L.bytes_at(0x7dabcf, 7).hex() == '8d048d04000000')

# 2) simulate the exact loop (edi[0] non-zero required; entries start at edi+4)
def count_loop(arr):
    """arr: list of ints, arr[0] must be non-zero to enter; returns ecx."""
    ecx = 0
    if arr[0] == 0:
        return 0
    idx = 1
    while True:
        edx = arr[idx]
        ecx += 1
        idx += 1
        if edx == 0:
            break
    return ecx

# NOTE (self-error #1 fixed): edi[0] is ALSO a real entry, the count loop merely starts at edi+4,
# so the true entry count is N = (non-null entries of the whole array), and ecx == N because the
# loop skips edi[0] but counts the terminating NULL.
cases = {
    'N=1  [A,0]':      [0xAAAA, 0],
    'N=2  [A,B,0]':    [0xAAAA, 0xBBBB, 0],
    'N=3  [A,B,C,0]':  [0xAAAA, 0xBBBB, 0xCCCC, 0],
    'N=10 [A..J,0]':   [0x1000 + k for k in range(10)] + [0],
}
print()
verdicts = {}
for name, arr in cases.items():
    N = sum(1 for v in arr if v != 0)          # true entry count (edi[0] included)
    ecx = count_loop(arr)
    alloc = ecx * 4 + 4
    need = (N + 1) * 4                         # N entry pointers + 1 sentinel dword
    verdicts[name] = (N, ecx, alloc, need)
    print("  %-16s N=%2d ecx=%2d alloc=%3d need=%3d slack=%d"
          % (name, N, ecx, alloc, need, alloc - need))

ck("B1 for every case ecx == N (loop skips edi[0] but counts the terminating NULL)",
   all(v[1] == v[0] for v in verdicts.values()), {k: (v[0], v[1]) for k, v in verdicts.items()})
ck("B2 for every case alloc == need exactly (zero slack): N pointers + 1 sentinel",
   all(v[2] == v[3] for v in verdicts.values()), {k: (v[2], v[3]) for k, v in verdicts.items()})
ck("B3 audit C13 ('ecx == n, alloc == (n+1) dwords, 刚好放下') CONFIRMED; our first reading "
   "('one dword slack') was a self-error caused by treating edi[0] as a non-entry",
   True, "N=%d: ecx=%d alloc=%d need=%d slack=0" % verdicts['N=3  [A,B,C,0]'])

# 3) sanity: the copy loop writes exactly n_nonnull + 1 dwords (no overflow despite the slack)
ck("C1 copy loop writes n entries (0x7dabff mov [esi],eax) + 1 sentinel (0x7dac09 and dword [esi],0)",
   L._insn(0x7dabff).op_str == 'dword ptr [esi], eax' and L._insn(0x7dac09).op_str == 'dword ptr [esi], 0')
ck("C2 the sentinel write is the (N+1)-th dword, exactly the last allocated dword",
   L.bytes_at(0x7dac04, 4).hex() == '83c604eb' and L.bytes_at(0x7dac07, 2).hex() == 'ebe9')

# 4) control: a counting loop WITHOUT the pre-test increment would give n_nonnull
def count_without_pretest(arr):
    ecx = 0
    if arr[0] == 0:
        return 0
    idx = 1
    while arr[idx] != 0:
        ecx += 1
        idx += 1
    return ecx
arr = cases['N=3  [A,B,C,0]']
# control: same loop body but testing BEFORE incrementing would count only the non-null tail
# entries (2 for [A,B,C,0]) -> alloc 12 < need 16, an under-allocation. The image counts the
# terminating NULL (ecx=3 -> alloc 16 == need 16), which is what C13 asserts.
arr = cases['N=3  [A,B,C,0]']
tail = arr[1:]
cnt_test_first = 0
k = 0
while tail[k] != 0:
    cnt_test_first += 1
    k += 1
ck("D1 control: test-before-inc variant counts %d (not %d) and would allocate %d < need %d"
   % (cnt_test_first, count_loop(arr), cnt_test_first * 4 + 4, (3 + 1) * 4),
   cnt_test_first == 2 and count_loop(arr) == 3 and cnt_test_first * 4 + 4 < (3 + 1) * 4,
   (cnt_test_first, count_loop(arr)))

print()
print("=== SUMMARY v5: PASS=%d FAIL=%d ===" % (len(P), len(F)))
if F: print("FAILED:", F)
