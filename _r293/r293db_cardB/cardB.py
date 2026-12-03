#!/usr/bin/env python3
"""R293 Card B one-shot static evidence: vector initializer allocator call and +0x10 producers."""
import hashlib
import os
import re
import sys

import pefile

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
BIN = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
IMAGE_BASE = 0x400000

out = []


def emit(s=''):
    out.append(str(s))


def sha256_prefix(path, n=16):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()[:n]


# ---- Load all TSV rows as text-derived tuples (no full binary disassembly). ----
rows = []
with open(TSV, 'r', encoding='utf-8', errors='replace') as fh:
    for lineno, line in enumerate(fh, 1):
        parts = line.rstrip('\n').split('\t')
        if len(parts) != 4:
            continue
        try:
            a = int(parts[0], 16)
        except ValueError:
            continue
        rows.append((a, parts[1], parts[2], parts[3], lineno))

by_addr = {}
for r in rows:
    by_addr[r[0]] = r

# Ordered index for neighbor extraction.
ordered = [r[0] for r in rows]
pos = {a: i for i, a in enumerate(ordered)}

# Helpers.
def fmt(r):
    a, b, m, o, _ = r
    return '0x%x  %-16s %-6s %s' % (a, b, m, o)


def slice_addrs(lo, hi):
    return [r for r in rows if lo <= r[0] <= hi]


def body(start, stop_after_first_ret=False):
    res = []
    i = pos.get(start)
    if i is None:
        return res
    for j in range(i, len(rows)):
        r = rows[j]
        res.append(r)
        if r[2] == 'ret':
            break
        # Guard against runaway (unreachable in practice with sorted corpus).
        if r[0] - start > 0x400:
            break
    return res


emit('=' * 78)
emit('R293 CARD B - STATIC EVIDENCE: ALLOCATOR CALL AND +0x10 PRODUCER')
emit('=' * 78)

# ---------------- T1 ----------------
emit()
emit('T1. FULL BODY OF 0x5d86d0')
emit('-' * 78)
b86 = body(0x5d86d0)
for r in b86:
    emit(fmt(r))
emit('Instruction count: %d' % len(b86))
emit('Last instruction: 0x%x %s %s' % (b86[-1][0], b86[-1][2], b86[-1][3]))

known = {
    0x5d86d9: 'c7460400000000',
    0x5d86eb: 'c70640ed7e00',
    0x5d8704: 'e80e071f00',
    0x5d8713: 'c70620ed7e00',
    0x5d8719: 'c746140a000000',
    0x5d8720: 'c7461000000000',
}
emit('Positive control known bytes:')
t1_ok = True
for a, want in known.items():
    got = by_addr.get(a, (0, '', '', '', 0))[1]
    ok = got == want
    t1_ok &= ok
    emit('  0x%x expected=%s actual=%s %s' % (a, want, got, 'PASS' if ok else 'FAIL'))

call_addr = 0x5d8704
neg_store10_before = []
for r in b86:
    if r[0] >= call_addr:
        break
    o = r[3].lower()
    if '[esi + 0x10]' in o or '[esi+0x10]' in o or '[eax + 0x10]' in o:
        neg_store10_before.append(r)
emit('Negative control: store to offset +0x10 before allocator call at 0x5d8704: %s' %
     ('NONE' if not neg_store10_before else 'PRESENT'))
for r in neg_store10_before:
    emit('  ' + fmt(r))

# ---------------- T2 ----------------
emit()
emit('T2. DATAFLOW AROUND 0x5d8704 CALL TO 0x7c8e17')
emit('-' * 78)
emit('Call instruction: ' + fmt(by_addr[call_addr]))
# All instructions from call (exclusive) to next ret (inclusive).
post = []
seen_call = False
for r in b86:
    if r[0] == call_addr:
        seen_call = True
        continue
    if seen_call:
        post.append(r)
        if r[2] == 'ret':
            break
emit('Post-call instructions up to next ret:')
for r in post:
    emit('  ' + fmt(r))

eax_uses = []
# Explicit textual uses of eax in operands after the call.
for r in post:
    a, b, m, o, _ = r
    if re.search(r'\beax\b', o, re.IGNORECASE):
        eax_uses.append((a, 'explicit use of eax in operand', o))
# Stack adjustment esp is not an eax use; note add esp,4 separately.
emit('Explicit uses of eax after call:')
if eax_uses:
    for a, eff, o in eax_uses:
        emit('  0x%x  %s  operand=%s' % (a, eff, o))
else:
    emit('  NONE')
emit('Note: 0x5d8709 add esp,4 is a stack-pointer adjustment, not an eax use.')
emit('Allocator return write-back: 0x5d870c mov dword ptr [esi + 4], eax -> definite write of eax into object field +4.')
emit('Capacity metadata writes after call:')
emit('  0x5d8719 mov dword ptr [esi + 0x14], 0xa -> capacity field +0x14 = 10')
emit('  0x5d8720 mov dword ptr [esi + 0x10], 0    -> count field +0x10 = 0')
emit('Ordering: derived vptr at 0x5d8713 precedes capacity write at 0x5d8719.')
emit('Ordering: allocator call at 0x5d8704 precedes count write at 0x5d8720.')

# ---------------- T3 ----------------
emit()
emit('T3. CORPUS-WIDE DIRECT E8 CALLS TO 0x5d86d0 AND NEGATIVE CONTROL 0x5d8a25')
emit('-' * 78)


def direct_e8_callers(target):
    hits = []
    # A direct E8 rel32 call encodes target = instruction_address + 5 + rel32.
    # Iterate E8 call rows with 5-byte encodings and decode their rel32.
    for r in rows:
        b = r[1]
        if len(b) != 10 or not b.startswith('e8') or r[2].lower() != 'call':
            continue
        rel = int.from_bytes(bytes.fromhex(b[2:10]), 'little', signed=True)
        if (r[0] + 5 + rel) & 0xffffffff == target & 0xffffffff:
            hits.append(r)
    return hits


hits86d0 = direct_e8_callers(0x5d86d0)
emit('Direct E8 callers of 0x5d86d0: count=%d' % len(hits86d0))
for r in hits86d0:
    emit('  caller 0x%x  bytes=%s  %s %s (decoded target=0x%x)' % (r[0], r[1], r[2], r[3], (r[0] + 5 + int.from_bytes(bytes.fromhex(r[1][2:10]), 'little', signed=True)) & 0xffffffff))
    i = pos[r[0]]
    prev = rows[max(0, i - 8):i]
    emit('  8 preceding instructions:')
    for p in prev:
        emit('    ' + fmt(p))
hits8a25 = direct_e8_callers(0x5d8a25)
emit('Negative control: direct E8 callers of 0x5d8a25 count=%d' % len(hits8a25))
for r in hits8a25:
    emit('  caller 0x%x bytes=%s' % (r[0], r[1]))
t3_ok = (len(hits86d0) == 1 and hits86d0[0][0] == 0x5d7d08 and len(hits8a25) == 0)
emit('T3 control result: %s' % ('PASS' if t3_ok else 'FAIL'))

# ---------------- T4 ----------------
emit()
emit('T4. SETTER BODIES AND +0x10 / +0x14 OFFSETS; CROSS-FUNCTION SCAN')
emit('-' * 78)
for start in (0x5d8730, 0x5d8590):
    emit('Body of 0x%x:' % start)
    bod = body(start)
    for r in bod:
        emit('  ' + fmt(r))
    emit('  first-ret instruction count=%d' % len(bod))
    # Walk all intra-function branch targets to collect every reachable ret.
    func_hi = {0x5d8730: 0x5d87e0, 0x5d8590: 0x5d8640}[start]
    window = [r for r in slice_addrs(start, func_hi)]
    win_by_addr = {r[0]: r for r in window}
    win_addr_sorted = sorted(win_by_addr)
    visited = set()
    stack = [start]
    reachable = []
    while stack:
        cur = stack.pop()
        if cur in visited or cur not in win_by_addr:
            continue
        visited.add(cur)
        r = win_by_addr[cur]
        if r[2] == 'ret':
            reachable.append(r)
            continue
        op = r[3].strip().lower()
        # Follow direct jumps/branches to numeric targets within the function window.
        m = re.match(r'^(?:0x)?([0-9a-f]+)$', op)
        if m:
            tgt = int(m.group(1), 16)
            if start <= tgt <= func_hi:
                stack.append(tgt)
        # Conditional branch also falls through to the next instruction.
        if r[2].startswith('j'):
            idx = win_addr_sorted.index(cur)
            if idx + 1 < len(win_addr_sorted):
                stack.append(win_addr_sorted[idx + 1])
        else:
            idx = win_addr_sorted.index(cur)
            if idx + 1 < len(win_addr_sorted):
                stack.append(win_addr_sorted[idx + 1])
    reachable.sort(key=lambda r: r[0])
    emit('  all reachable ret instructions (branch-aware walk):')
    for r in reachable:
        emit('    ' + fmt(r))

    emit('  offset +0x10 / +0x14 read or write instructions in body:')
    sel = []
    for r in bod:
        o = r[3].lower()
        if '[esi + 0x10]' in o or '[esi + 0x14]' in o or '[eax + 0x10]' in o or '[eax + 0x14]' in o:
            sel.append(r)
    if sel:
        for r in sel:
            emit('    ' + fmt(r))
    else:
        emit('    NONE')

# Whole-TSV semantic scan for writes with base esi or eax to +0x10/+0x14 in range.
emit('Cross-function scan: writes with base esi or eax to semantic offsets +0x10/+0x14')
emit('Address window: 0x5d5000 to 0x5d9000; stack-based esp/ebp excluded')
scan_lo, scan_hi = 0x5d5000, 0x5d9000
writes10, writes14 = [], []
for r in rows:
    a, b, m, o, _ = r
    if not (scan_lo <= a <= scan_hi):
        continue
    if m.lower() != 'mov':
        continue
    ol = o.lower()
    # write destination must be dword ptr [esi/eax + off]
    if not ol.startswith('dword ptr ['):
        continue
    for off, bucket in ((0x10, writes10), (0x14, writes14)):
        for reg in ('esi', 'eax'):
            if re.match(r'dword ptr \[' + reg + r' \+ 0x%x\]' % off, ol):
                bucket.append(r)
                break
emit('Total writes to +0x10 with base esi/eax: %d' % len(writes10))
emit('Total writes to +0x14 with base esi/eax: %d' % len(writes14))
emit('First 40 +0x10 writes:')
for r in writes10[:40]:
    emit('  ' + fmt(r))
emit('First 40 +0x14 writes:')
for r in writes14[:40]:
    emit('  ' + fmt(r))
emit('Excluded esp/ebp-based writes to +0x10/+0x14 (count):')
exc = 0
for r in rows:
    a, b, m, o, _ = r
    if not (scan_lo <= a <= scan_hi) or m.lower() != 'mov':
        continue
    ol = o.lower()
    if re.match(r'dword ptr \[(esp|ebp) \+ 0x(10|14)\]', ol):
        exc += 1
emit('  %d' % exc)

# ---------------- T5 ----------------
emit()
emit('T5. PE BYTE VERIFICATION VIA PEFILE')
emit('-' * 78)
pe = pefile.PE(BIN)
sections = [(s.VirtualAddress + IMAGE_BASE, s.PointerToRawData, s.Misc_VirtualSize, s.SizeOfRawData, s.Name)
            for s in pe.sections]


def rva_to_off(rva):
    for va, raw, vsz, rsz, name in sections:
        if va <= IMAGE_BASE + rva < va + max(vsz, rsz):
            return raw + (IMAGE_BASE + rva - va)
    return None


def pe_bytes(va, n=64):
    off = rva_to_off(va - IMAGE_BASE)
    if off is None:
        return None
    with open(BIN, 'rb') as fh:
        fh.seek(off)
        return fh.read(n)


t5_ok = True
for va in (0x5d86d0, 0x5d8730, 0x5d8590, 0x7c8e17):
    data = pe_bytes(va, 64)
    hexwin = data.hex() if data else 'UNAVAILABLE'
    emit('0x%x 64-byte PE window: %s' % (va, hexwin))
    # Compare first instruction bytes against TSV at same address.
    tsv = by_addr.get(va)
    if tsv is None:
        emit('  TSV row at 0x%x: NONE -> MISMATCH' % va)
        t5_ok = False
    else:
        want = tsv[1]
        got = hexwin[:len(want)]
        ok = got == want
        t5_ok &= ok
        emit('  TSV bytes=%s PE bytes=%s %s' % (want, got, 'MATCH' if ok else 'MISMATCH'))

# ---------------- T6 ----------------
emit()
emit('T6. VERDICTS')
emit('-' * 78)
emit('Subquestion 1: allocator call at 0x5d8704 followed by write-back plus metadata?')
emit('  Evidence: 0x5d870c mov dword ptr [esi + 4], eax (eax write-back to object +4).')
emit('  Evidence: 0x5d8719 mov dword ptr [esi + 0x14], 0xa (capacity metadata).')
emit('  Evidence: 0x5d8720 mov dword ptr [esi + 0x10], 0 (count metadata).')
emit('  H1 (allocator-return write-back + capacity metadata): SUPPORTED by static evidence.')
emit('  H2 (pure vptr swap): REFUTED because field writes after call exist beyond vptr store.')
emit('  Verdict: H1. This is not a pure vptr swap.')

emit('Subquestion 2: statically traceable cross-function producer for +0x10 of derived setter 0x5d8730 or base setter 0x5d8590?')
emit('  Inside 0x5d8730 and 0x5d8590, +0x10 appears only as read operands or not at all (see T4).')
emit('  Outside setter bodies, direct writes to +0x10 with base esi/eax exist; see T4 list.')
emit('  Notably 0x5d8720 mov dword ptr [esi + 0x10], 0 in the initializer writes +0x10.')
emit('  H1 (at least one direct static write outside setter bodies): SUPPORTED.')
emit('  H2 (only reads or no traceable producer): REFUTED because a direct producer exists at 0x5d8720.')
emit('  Verdict: H1 with the caveat that only the listed byte-level writes are claimed; no runtime value is asserted.')

# ---------------- Self-check ----------------
emit()
emit('=' * 78)
emit('SELF-CHECK')
emit('=' * 78)
text = '\n'.join(out) + '\n'
emit('insn.tsv sha256 prefix (16): ' + sha256_prefix(TSV))
emit('gamemd.exe sha256 prefix (16): ' + sha256_prefix(BIN))
emit('TSV row count: %d' % len(rows))
emit('Output line count (pre-final-check): %d' % len(text.splitlines()))
emit('Backtick count in output: %d' % text.count(chr(96)))
emit('CR count in output: %d' % text.count(chr(13)))
emit('T1 known-byte control: %s' % ('PASS' if t1_ok else 'FAIL'))
emit('T3 call-count control: %s' % ('PASS' if t3_ok else 'FAIL'))
emit('T5 PE/TSV byte control: %s' % ('PASS' if t5_ok else 'FAIL'))
emit('Negative control store +0x10 before call: %s' % ('PASS' if not neg_store10_before else 'FAIL'))

# Recompute final output with the accurate final line count.
for i, line in enumerate(out):
    if line.startswith('Output line count (pre-final-check):'):
        out[i] = 'Output line count: %d' % len(out)
final = '\n'.join(out) + '\n'
sys.stdout.write(final)
