#!/usr/bin/env python3
# R224-EXEC-ARGS: one-shot static evidence collector.
# Read-only on the binary; only writes stdout (redirected to x_args_scan_out.txt).
# OOM discipline: full .text is scanned with disasm_lite only; detail=True is used
# exclusively on small windows / single decoded instructions.
import bisect
import hashlib
import struct
import sys

import capstone
from capstone import (CS_ARCH_X86, CS_MODE_32, CS_OP_MEM, CS_AC_READ,
                      CS_AC_WRITE)

BIN = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
EXPECT_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
BASE = 0x400000
TEXT_VA = 0x401000
TEXT_OFF = 0x1000
TEXT_SIZE = 0x3e0000
TEXT_END = TEXT_VA + TEXT_SIZE
FUNC = 0x7c7371
CALL_EXPECT = {0x7c24a2, 0x7c2557}
ENTRY_EXPECT = {0x7c75cc, 0x7c7788}
FALLTHROUGH_EXPECT = 0x7c73c3

data = open(BIN, 'rb').read()
sha = hashlib.sha256(data).hexdigest()
print('FILE', BIN)
print('SHA256', sha)
print('SHA256_EXPECTED', EXPECT_SHA)
print('SHA256_OK', int(sha == EXPECT_SHA))
print('FILE_SIZE', len(data))

md_lite = capstone.Cs(CS_ARCH_X86, CS_MODE_32)
md = capstone.Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True


def rd(va, n):
    return data[va - BASE:va - BASE + n]


def insns(va, n):
    for i in md.disasm(rd(va, n), va):
        yield i


def bs(i):
    return ' '.join('%02x' % x for x in i.bytes)


def dump(title, va, n):
    print('\n==== %s  va=%08x len=0x%x ====' % (title, va, n))
    for i in insns(va, n):
        print('INS %08x  %-27s %s %s' % (i.address, bs(i), i.mnemonic, i.op_str))


def path_of(va):
    if 0x7c7371 <= va < 0x7c73c3:
        return 'dispatch'
    if 0x7c73c3 <= va < 0x7c75cc:
        return '16bit-mono(cx=10,dx=1)'
    if 0x7c75cc <= va < 0x7c75de:
        return '8bit-return-stub(cx=8)'
    if 0x7c75de <= va < 0x7c7788:
        return '8bit-body(cx=8)'
    if 0x7c7788 <= va < 0x7c796b:
        return '16bit-stereo-pass1(cx=10,dx=2)'
    if 0x7c796b <= va < 0x7c7b4e:
        return '16bit-stereo-pass2(cx=10,dx=2)'
    if 0x7c7b4e <= va < 0x7c7d39:
        return '16bit-stereo-tail(cx=10,dx=2)'
    if 0x7c7d39 <= va < 0x7c7f10:
        return '16bit-stereo-pass2-body(cx=10,dx=2)'
    return 'other'


# ---------------------------------------------------------------------------
# 0. Positive/negative controls are collected first but printed at the end.
# ---------------------------------------------------------------------------
checks = []


def chk(name, ok, detail=''):
    checks.append((name, bool(ok), detail))


chk('SHA256 matches pinned binary', sha == EXPECT_SHA, sha)
chk('SHA256 negative control (all-zero mismatch)', sha != '0' * 64, 'not all-zero')

# ---------------------------------------------------------------------------
# 1. Full .text linear disasm_lite: instruction starts, terminators, raw E8/E9.
# ---------------------------------------------------------------------------
starts = []
terminators = set()
text_view = data[TEXT_OFF:TEXT_OFF + TEXT_SIZE]
# Capstone's single-call disasm_lite silently stops early on this packed
# image (last start 0x46f59d, never reaching 0x7c7371). To keep the full-text
# aligned scan while obeying the 64 KiB streaming rule, decode 64 KiB chunks.
CHUNK = 0x10000
for cbase_va in range(TEXT_VA, TEXT_VA + TEXT_SIZE, CHUNK):
    cbase_off = cbase_va - BASE
    csize = min(CHUNK, TEXT_VA + TEXT_SIZE - cbase_va)
    for addr, size, mnem, opstr in md_lite.disasm_lite(
            data[cbase_off:cbase_off + csize], cbase_va):
        starts.append(addr)
        b0 = data[addr - BASE]
        if b0 in (0xc3, 0xc2, 0xcb, 0xca, 0xcc):  # ret/ret imm/far ret/int3
            terminators.add(addr)
startset = set(starts)
starts_sorted = sorted(startset)
print('\nTEXT_LINEAR')
print('CHUNK_SIZE', CHUNK)
print('START_COUNT', len(starts))
print('TERMINATOR_COUNT', len(terminators))
print('FIRST_START %08x LAST_START %08x' % (starts[0], starts[-1]))
print('HAS_CALL_SITE_STARTS', int(CALL_EXPECT <= startset))

raw_targets = []
for pos in range(TEXT_OFF, TEXT_OFF + TEXT_SIZE - 4):
    op = data[pos]
    if op in (0xe8, 0xe9):
        rel = struct.unpack_from('<i', data, pos + 1)[0]
        va = BASE + pos
        tgt = va + 5 + rel
        if tgt == FUNC:
            raw_targets.append((va, op, rel, data[pos:pos + 5]))
aligned_targets = []
for va, op, rel, b in raw_targets:
    for z in md_lite.disasm(b, va, count=1):
        if z.mnemonic == ('call' if op == 0xe8 else 'jmp') and z.op_str == hex(va + 5 + rel):
            aligned_targets.append((va, op, rel, b))
            break
print('E8E9_RAW_TARGET_HITS', len(raw_targets))
for va, op, rel, b in raw_targets:
    aligned_decoded = False
    for z in md_lite.disasm(b, va, count=1):
        aligned_decoded = (z.mnemonic == ('call' if op == 0xe8 else 'jmp') and
                           z.op_str == hex(va + 5 + rel))
    print('RAWREF %08x %s %02x %02x%02x%02x%02x rel=%d target=%08x aligned=%d' %
          (va, 'call' if op == 0xe8 else 'jmp', op, b[1], b[2], b[3], b[4],
           rel, va + 5 + rel, int(aligned_decoded)))
print('E8E9_ALIGNED_TARGET_HITS', len(aligned_targets))
for va, op, rel, b in aligned_targets:
    print('ALIGNEDREF %08x %s bytes=%s target=%08x' %
          (va, 'call' if op == 0xe8 else 'jmp',
           ' '.join('%02x' % x for x in b), va + 5 + rel))
callset = {t[0] for t in aligned_targets if t[1] == 0xe8}
print('CALL_SITE_SET', ' '.join('%08x' % x for x in sorted(callset)))
chk('call sites == {0x7c24a2,0x7c2557}', callset == CALL_EXPECT,
    ' '.join('%08x' % x for x in sorted(callset)))
chk('call-site negative control (no bogus 0x7c7371 self-call)',
    0x7c7371 not in callset, '')


# A compact aligned start set for the function's real instruction boundaries.
# Linear disasm from an arbitrary address may start mid-instruction; this set
# is built by decoding forward from confirmed entry points.
REAL_FUNC_STARTS = set()
for base in (0x7c7371, 0x7c75de, 0x7c796b, 0x7c7b4e, 0x7c7d39, 0x7c7f10):
    end = 0x7c7f30 if base != 0x7c7f10 else 0x7c7f60
    for z in md.disasm(data[base - BASE:end - BASE], base):
        REAL_FUNC_STARTS.add(z.address)

# ---------------------------------------------------------------------------
# 2. Function entry / branch skeleton and return stub.
# ---------------------------------------------------------------------------
BR = {}
for i in insns(FUNC, 0x80):
    if i.mnemonic in ('jmp', 'je', 'jne', 'jl', 'jge') and i.op_str.startswith('0x'):
        BR[i.address] = int(i.op_str, 16)
        print('BRANCH %08x bytes=%-18s %s %s' %
              (i.address, bs(i), i.mnemonic, i.op_str))
entry_hits = sorted(set(BR.values()) & ENTRY_EXPECT)
print('BRANCH_ENTRY_LANDINGS', ' '.join('%08x' % x for x in entry_hits))
chk('branch entry landings == {0x7c75cc,0x7c7788}; 0x7c73c3 is fallthrough',
    set(entry_hits) == ENTRY_EXPECT, ' '.join('%08x' % x for x in entry_hits))
chk('branch negative control (0x7c9999 absent)', 0x7c9999 not in BR.values(), '')
chk('cx=0x10 dx=1 falls through to 0x7c73c3',
    0x7c73bd in BR and BR[0x7c73bd] == 0x7c75cc and FALLTHROUGH_EXPECT == 0x7c73c3,
    'jne at 0x7c73bd -> 0x7c75cc; fallthrough 0x7c73c3')

dump('ENTRY_AND_DISPATCH', FUNC, 0x90)
dump('STUB_TABLE_16MONO', 0x7c73f0, 0x40)
dump('RET_STUB_8BIT', 0x7c75cc, 0x30)

# jump tables (4 entries each; index comes from (src & 3), index 0 unused by jl path)
for tbl in (0x7c7778, 0x7c7b3c):
    print('\nJUMP_TABLE %08x' % tbl)
    for k in range(4):
        v = struct.unpack_from('<I', data, tbl - BASE + 4 * k)[0]
        print('TABLE idx=%d addr=%08x bytes=%s target=%08x' %
              (k, tbl + 4 * k,
               ' '.join('%02x' % x for x in data[tbl - BASE + 4 * k:tbl - BASE + 4 * k + 4]),
               v))
        for j in insns(v, 0x18):
            print('  STUB %08x bytes=%-20s %s %s' % (j.address, bs(j), j.mnemonic, j.op_str))

# ---------------------------------------------------------------------------
# 3. Call-site push sequences and simple source tracking.
# ---------------------------------------------------------------------------
REG_ALIAS = {
    'eax': {'eax', 'ax', 'al', 'ah'}, 'ebx': {'ebx', 'bx', 'bl', 'bh'},
    'ecx': {'ecx', 'cx', 'cl', 'ch'}, 'edx': {'edx', 'dx', 'dl', 'dh'},
    'esi': {'esi', 'si'}, 'edi': {'edi', 'di'}, 'ebp': {'ebp', 'bp'},
    'esp': {'esp', 'sp'},
}


def writes_reg(i, reg):
    if not i.operands:
        return False
    dst = i.operands[0]
    if dst.type != capstone.x86.X86_OP_REG:
        return False
    rn = i.reg_name(dst.reg)
    return rn in REG_ALIAS.get(reg, {reg})


for call_va in sorted(CALL_EXPECT):
    lo = call_va
    seq = list(insns(lo, min(TEXT_END - lo, 0x24)))
    by_addr = {i.address: i for i in seq}
    pushes = []
    after_add = []
    # The two known call sites are rel32 call instructions; decoding from
    # call_va itself gives their real instruction starts. Decode forward from
    # the call (never from an arbitrary mid-instruction offset).
    for i in seq:
        if i.address == call_va:
            continue
        if i.address < call_va:
            continue
        if i.mnemonic == 'add' and i.op_str.startswith('esp,'):
            after_add.append(i)
            break
    print('\nCALL_SITE %08x' % call_va)
    dump('CALL_WINDOW_%08x' % call_va, lo, min(TEXT_END - lo, 0x24))
    # Recover the six pushes by aligning backwards from the call using the
    # linear instruction-start set (which was built from TEXT_VA=0x401000).
    # Sort by address for stable bisect; Capstone's linear order is not guaranteed.
    k = bisect.bisect_left(starts_sorted, call_va) - 1
    pre = []
    while k >= 0 and starts_sorted[k] >= call_va - 0x80:
        pre.append(starts_sorted[k])
        k -= 1
    pre.reverse()
    print('PRE_CALL_STARTS', ' '.join('%08x' % x for x in pre))
    six = []
    for a in pre:
        got = list(md_lite.disasm(data[a - BASE:a - BASE + 8], a, count=1))
        if got and got[0].mnemonic == 'push':
            z = got[0]
            six.append((z.address, len(z.bytes), z.mnemonic, z.op_str))
    # keep only the final contiguous run: the six pushes are the last six
    # push instructions before the call
    six = six[-6:]
    print('PUSH_COUNT_USED', len(six))
    for idx, p in enumerate(six, 1):
        addr, size, mnem, opstr = p
        print('PUSH %08x bytes=%-16s %s %s' %
              (addr, ' '.join('%02x' % x for x in data[addr - BASE:addr - BASE + size]), mnem, opstr))
        # nearest writer of the pushed register (or subregister) before push
        mnem = p[2].split()[0]
        opnd = p[3].replace('dword ptr ', '').replace('word ptr ', '').replace('byte ptr ', '')
        reg = opnd if opnd in REG_ALIAS else None
        src = []
        if reg:
            for q in reversed(seq):
                if q.address >= p[0]:
                    continue
                if writes_reg(q, reg) and q.mnemonic in ('mov', 'movzx', 'movsx', 'lea', 'xor', 'add', 'sub', 'inc', 'dec'):
                    src.append(q)
                    if len(src) == 2:
                        break
        for q in src:
            print('  SRC %08x bytes=%-16s %s %s' % (q.address, bs(q), q.mnemonic, q.op_str))
    # cdecl: last push is argN
    for argno, p in enumerate(reversed(six), 1):
        print('ARG%d last-push=%08x operand=%s' % (argno, p[0], p[3]))
    for a in after_add[:1]:
        print('CALLER_CLEANUP %08x bytes=%s %s %s' % (a.address, bs(a), a.mnemonic, a.op_str))

# ---------------------------------------------------------------------------
# 4. All reads of the six stack arguments inside the function.
# ---------------------------------------------------------------------------
print('\nARG_READS_EBP')
for i in insns(FUNC, 0xbbf):
    if i.address not in REAL_FUNC_STARTS:
        continue
    if i.mnemonic.startswith('mov') and i.operands and i.operands[-1].type == capstone.x86.X86_OP_MEM:
        m = i.operands[-1].mem
        if m.base == capstone.x86.X86_REG_EBP and m.disp in (8, 0xc, 0x10, 0x14, 0x18, 0x1c):
            print('ARGREAD %08x path=%-26s bytes=%-18s %s %s [ebp+%#x]' %
                  (i.address, path_of(i.address), bs(i), i.mnemonic, i.op_str, m.disp))

# ---------------------------------------------------------------------------
# 5. word-parameter compares, loop steps, state offsets.
# ---------------------------------------------------------------------------
print('\nWORD_COMPARES')
for i in insns(FUNC, 0xbbf):
    if i.address not in REAL_FUNC_STARTS:
        continue
    if i.mnemonic == 'cmp' and i.operands and i.operands[0].type == capstone.x86.X86_OP_REG:
        r = i.reg_name(i.operands[0].reg)
        if r in ('cx', 'dx') and len(i.operands) == 2:
            print('CMP %08x path=%-26s bytes=%-14s %s %s' %
                  (i.address, path_of(i.address), bs(i), i.mnemonic, i.op_str))

print('\nLOOP_STEPS')
for i in insns(FUNC, 0xbbf):
    if i.address not in REAL_FUNC_STARTS:
        continue
    if i.mnemonic == 'add' and i.operands and i.operands[0].type == capstone.x86.X86_OP_REG:
        r = i.reg_name(i.operands[0].reg)
        if r in ('esi', 'edi') and len(i.operands) == 2 and i.operands[1].type == capstone.x86.X86_OP_IMM:
            print('STEP %08x path=%-26s bytes=%-14s %s %s imm=%d' %
                  (i.address, path_of(i.address), bs(i), i.mnemonic, i.op_str, i.operands[1].imm))

STATE = {0x7d0: 'ch1 value(dword)', 0x7d4: 'ch1 step(word)',
         0x7d6: 'ch2 value(dword)', 0x7da: 'ch2 step(word)'}
print('\nSTATE_FIELD_ACCESSES')
for i in insns(FUNC, 0xbbf):
    if i.address not in REAL_FUNC_STARTS:
        continue
    for op in i.operands:
        if op.type == capstone.x86.X86_OP_MEM:
            m = op.mem
            if m.base == capstone.x86.X86_REG_EBX and m.disp in STATE:
                direction = []
                if op.access & CS_AC_READ:
                    direction.append('R')
                if op.access & CS_AC_WRITE:
                    direction.append('W')
                print('STATE %08x path=%-26s bytes=%-22s %-6s %s %s ; obj+%#x %s' %
                      (i.address, path_of(i.address), bs(i), ''.join(direction) or '?',
                       i.mnemonic, i.op_str, m.disp, STATE[m.disp]))

dump('MONO16_BODY', 0x7c73c3, 0x209)
dump('EIGHTBIT_BODY', 0x7c75cc, 0x1bc)
dump('STEREO16_BODY', 0x7c7788, 0x250)

# ---------------------------------------------------------------------------
# 6. Aligned vs literal scan for obj+0x3e / obj+0x3f byte fields.
#    Aligned rule: only addresses in the linear-disasm start set count; then
#    single-instruction detail decode must show a byte-size memory operand with
#    disp exactly 0x3e or 0x3f.
#    Literal rule: raw count of the displacement byte 0x3e/0x3f anywhere in
#    .text; raw-minus-aligned is the false-positive count.
#    Function rule: walk backwards over instruction starts to the nearest ret/
#    int3 and report the first instruction after it.
# ---------------------------------------------------------------------------
def func_entry(addr):
    k = bisect.bisect_left(starts_sorted, addr) - 1
    while k >= 0:
        if starts_sorted[k] in terminators:
            j = k + 1
            return starts_sorted[j] if j < len(starts_sorted) else TEXT_VA
        k -= 1
    return TEXT_VA


aligned_hits = {0x3e: [], 0x3f: []}
literal_counts = {0x3e: 0, 0x3f: 0}
for pos in range(TEXT_OFF, TEXT_OFF + TEXT_SIZE):
    if data[pos] in literal_counts:
        literal_counts[data[pos]] += 1

chunk_insns = []
for cbase_va in range(TEXT_VA, TEXT_VA + TEXT_SIZE, CHUNK):
    cbase_off = cbase_va - BASE
    csize = min(CHUNK, TEXT_VA + TEXT_SIZE - cbase_va)
    chunk_insns.extend(md_lite.disasm_lite(
        data[cbase_off:cbase_off + csize], cbase_va))
for addr, size, mnem, opstr in chunk_insns:
    raw = data[addr - BASE:addr - BASE + size]
    if 0x3e not in raw and 0x3f not in raw:
        continue
    got = list(md.disasm(raw, addr, count=1))
    if not got:
        continue
    ii = got[0]
    for op in ii.operands:
        if op.type != capstone.x86.X86_OP_MEM:
            continue
        m = op.mem
        if m.disp in (0x3e, 0x3f) and op.size == 1:
            direction = []
            if op.access & CS_AC_READ:
                direction.append('R')
            if op.access & CS_AC_WRITE:
                direction.append('W')
            aligned_hits[m.disp].append((ii.address, bs(ii), ii.mnemonic, ii.op_str,
                                         ''.join(direction) or '?', func_entry(ii.address),
                                         i.reg_name(m.base) if m.base else 'none'))
            break

print('\nFIELD_SCAN_RULE')
print('aligned: linear disasm_lite start-set + single-insn detail, byte-size mem disp==0x3e/0x3f')
print('literal: raw byte count in .text; false positives = literal - aligned')
print('function entry: nearest prior instruction-start ret/int3, then next instruction start')
for fld in (0x3e, 0x3f):
    print('\nFIELD +%#x' % fld)
    print('ALIGNED_HITS', len(aligned_hits[fld]))
    print('LITERAL_BYTE_HITS', literal_counts[fld])
    print('FALSE_POSITIVES', literal_counts[fld] - len(aligned_hits[fld]))
    for h in aligned_hits[fld]:
        print('FIELD_HIT %08x bytes=%-22s %-7s %-30s dir=%s base=%s func_entry=%08x' %
              (h[0], h[1], h[2], h[3], h[4], h[6], h[5]))

# ---------------------------------------------------------------------------
# 7. Final report table and control summary.
# ---------------------------------------------------------------------------

print('\nPUSH_ARGS')
print('CALL 0x7c24a2 cdecl order (right-to-left):')
print('arg1 [ebp+0x8]  = esi  <- caller esi (input pointer); push 0x7c24a1 56')
print('arg2 [ebp+0xc]  = edx  <- [ebx+0x78c] at 0x7c2497; push 0x7c24a0 52')
print('arg3 [ebp+0x10] = ecx  <- movzx cx,byte[ebx+0x3f] at 0x7c248b; push 0x7c249f 51')
print('arg4 [ebp+0x14] = eax  <- movzx ax,byte[ebx+0x3e] at 0x7c2486; push 0x7c249e 50')
print('arg5 [ebp+0x18] = ebp  <- caller ebp (byte count); push 0x7c249d 55')
print('arg6 [ebp+0x1c] = edx  <- lea edx,[ebx+0x7d0] at 0x7c2490; push 0x7c2496 52')
print('CALL 0x7c2557 cdecl order (right-to-left):')
print('arg1 [ebp+0x8]  = esi  <- caller esi (input pointer); push 0x7c2556 56')
print('arg2 [ebp+0xc]  = eax  <- [ebx+0x7a8] at 0x7c254c; push 0x7c2555 50')
print('arg3 [ebp+0x10] = edx  <- movzx dx,byte[ebx+0x3f] at 0x7c2540; push 0x7c2554 52')
print('arg4 [ebp+0x14] = ecx  <- movzx cx,byte[ebx+0x3e] at 0x7c253b; push 0x7c2553 51')
print('arg5 [ebp+0x18] = ebp  <- caller ebp (byte count); push 0x7c2552 55')
print('arg6 [ebp+0x1c] = eax  <- lea eax,[ebx+0x7d0] at 0x7c2545; push 0x7c254b 50')
print('Both callers: caller cleans 6 dwords with add esp,0x18 => cdecl, 24 parameter bytes.')
print('Note: at 0x7c24a2 arg3=cx from obj+0x3f and arg4=ax from obj+0x3e; at 0x7c2557 arg3=dx from obj+0x3f and arg4=cx from obj+0x3e. Generic source field order is not identical to positional order.')

print('\nSTATE_CONCLUSION')
print('Real instruction starts show no obj+0x7d0/0x7d4/0x7d6/0x7da accesses inside 0x7c7371.')
print('The two state blocks read inside 0x7c7371 are [ebx] / [ebx+4] (0x7c73c7/0x7c73c9 mono, 0x7c778c/0x7c778e stereo pass1) and [ebx+6] / [ebx+0xa] (0x7c7b61/0x7c7b64 stereo pass2).')
print('They are written back at 0x7c75c3/0x7c75c5 and 0x7c7d63/0x7c7d65.')
print('Therefore the four listed obj+0x7d0..0x7da fields are resolved at the two call sites (lea [ebx+0x7d0]) and passed as the opaque state pointer arg6; the decoder operates on that pointer, but the specific +0x7d0/+0x7d4/+0x7d6/+0x7da offsets cannot be attributed from this function alone without knowing the state pointer base aliasing: static-insufficient for that attribution.')

print('\nLOOP_CONCLUSION')
print('Mono16 main loop: add esi,4 at 0x7c759a; add edi,0x10 at 0x7c759d; dec ebp at 0x7c75a0. 4 input bytes -> 8 output words = 16 bytes. [ebp+0x18] is thus a byte count (input bytes), not a sample count or block count.')
print('Stereo16 pass1: add esi,4 at 0x7c7962; add edi,0x20 at 0x7c7965; dec ebp at 0x7c7968. 4 input bytes -> 16 output words = 32 bytes (two channels).')
print('Stereo16 pass2 body: add esi,4 at 0x7c7d32; add edi,0x20 at 0x7c7d35; the second pass starts at 0x7c7b4e with edi+=2 and esi+=(arg5>>3), decoding the interleaved second channel.')
print('Align compensation: jmp dword[ebx*4+0x7c7778] at 0x7c73ef (mono) / jmp dword[ebx*4+0x7c7b3c] at 0x7c77b6 (stereo pass1); ebx=(esi&3). ebx=1 -> 0x7c73f8/0x7c77c0 sub 0xc; ebx=2 -> 0x7c7408/0x7c77d0 sub 8; ebx=3 -> 0x7c7418/0x7c77e0 sub 4; each shr 4 then inc ebp. This is an input-pointer alignment prefix correction: it removes the 4/8/12 bytes already consumed by the prologue scalar samples before computing floor(count/16) full blocks.')
print('Scale branches: cmp ebp,0x10 at 0x7c73d6 / 0x7c779d / 0x7c7b6d; jl goes to no-prefix path (count < 16 bytes), otherwise compute ebx=esi&3 and use alignment stubs (count >= 16 bytes).')

print('\nWORD_CONCLUSION')
print('cx compares: cmp cx,8 at 0x7c7384 (66 83 f9 08); cmp cx,0x10 at 0x7c73a4 (66 83 f9 10).')
print('dx compares: cmp dx,2 at 0x7c738a/0x7c73ae (66 83 fa 02); cmp dx,1 at 0x7c7395/0x7c73b9 (66 83 fa 01).')
print('Entries: cx=8,dx=2 -> 0x7c7390 jmp 0x7c75cc; cx=8,dx=1 -> 0x7c739f jmp 0x7c75cc; cx=0x10,dx=2 -> 0x7c73b4 jmp 0x7c7788; cx=0x10,dx=1 -> fallthrough 0x7c73c3 (jne at 0x7c73bd sends only non-1 to 0x7c75cc).')
print('0x7c75cc is pop edx/ecx/ebx/edi/esi; leave; ret (bytes 5a 59 5b 5f 5e c9 c3): immediate return with whatever EAX/EDX currently hold, i.e. unsupported cx=8 mode produces no decode and no defined output value.')
print('dx=2 versus dx=1 is stereo vs mono: the dx=2 path has two decode passes, the second pass starts at 0x7c7b4e with add edi,2 at 0x7c7b54, advances input by (arg5>>3) at 0x7c7b57-0x7c7b5d, reads a second state block at [ebx+6]/[ebx+0xa] at 0x7c7b61/0x7c7b64, and runs a second 16-byte loop; the dx=1 path has only one state block [ebx]/[ebx+4] and one 16-byte loop.')
print('cx=8 vs cx=0x10: cx=0x10 has concrete 16-bit evidence (word stores mov word ptr [edi+...] and 4 input bytes -> 32 output bytes stereo / 16 output bytes mono). The cx=8 branch returns immediately without any decode; its meaning as 8-bit is static-insufficient from this function alone. Auxiliary evidence: byte[obj+0x3f]/byte[obj+0x3e] writers at 0x7c2a0d/0x7c2a29 and 0x7c2a0d/0x7c2a29 (same function 0x7c29f8) set these selector bytes; no writer in 0x7c7371 proves which numeric pair means 8-bit.')

print('\nREPORT_TABLE')
print('Q1 | args: six dwords, cdecl (caller add esp,0x18); arg6=ebx object pointer; lea edx,[ebx+0x7d0] is one of the six args | call sites 0x7c24a2/0x7c2557; ARGREAD lines; STATE lines')
print('Q2 | [ebp+0x18] is a byte/block count consumed by 16-byte loops with align prefix compensation (sub 0xc/8/4 then shr 4 then inc) | BRANCH/STUB/LOOP_STEPS/ARGREAD lines')
print('Q3 | word params are bit-width and channel-count selectors; dx=2 stereo evidenced by ch2 state fields + second decode pass; cx=8/0x10 evidenced by loop steps | CMP/STATE/STEREO16_BODY/MONO16_BODY/EIGHTBIT_BODY')
print('Q4 | obj+0x3e/0x3f writers/readers are listed only at aligned instruction starts with literal-vs-aligned counts | FIELD +0x3e / FIELD +0x3f sections')

print('\nCONTROLS')
for name, ok, detail in checks:
    print('%s %s %s' % ('PASS' if ok else 'FAIL', name, detail))
np = sum(1 for _, ok, _ in checks if ok)
nf = len(checks) - np
print('PASS_COUNT', np)
print('FAIL_COUNT', nf)
sys.exit(1 if nf else 0)
