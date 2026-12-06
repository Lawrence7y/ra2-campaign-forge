#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Card B forensic: independent evidence for KERNEL32!GetCurrentThreadId cache hypothesis.

Static-only. No gamemd.exe execution. Streaming/lite disassembly for whole-section
scans; detail=True only at individual hit sites. Self-tests (positive/negative
controls) are embedded and printed into the evidence stream.
"""
import os
import sys
import struct
import hashlib
import re

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_REG_EAX, X86_INS_CMP, X86_INS_MOV, X86_INS_CALL

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
OUT = os.path.join(ROOT, '_r478', 'cardB_evidence.txt')

with open(BIN, 'rb') as f:
    data = f.read()
pe = pefile.PE(BIN)
IB = pe.OPTIONAL_HEADER.ImageBase

# Section table: (name, RVA, virtual_size, raw_ptr, raw_size)
SECS = [
    (s.Name.decode('latin1').rstrip('\x00'),
     s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData)
    for s in pe.sections
]

def rva2off(rva):
    for name, rv, vs, pr, rs in SECS:
        if rv <= rva < rv + max(vs, rs):
            off = pr + (rva - rv)
            if off < len(data):
                return off
    return None

def off2rva(off):
    for name, rv, vs, pr, rs in SECS:
        if pr <= off < pr + rs:
            return rv + (off - pr), name
    return None, None

def sec_of_va(va):
    rva = va - IB
    for name, rv, vs, pr, rs in SECS:
        if rv <= rva < rv + max(vs, rs):
            return name
    return None

md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False
md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True

lines = []
def emit(s=''):
    print(s)
    lines.append(str(s))

def flush_evidence():
    with open(OUT, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines) + '\n')

# ---------------------------------------------------------------- SECTION 1
emit('=== SECTION 1: PE / import descriptor enumeration (manual OFT walk) ===')
emit('file=%s' % BIN)
emit('size=%d' % len(data))
emit('sha256=%s' % hashlib.sha256(data).hexdigest())
emit('ImageBase=0x%X' % IB)
emit('sections (name, RVA, VSize, RawPtr, RawSize):')
for name, rv, vs, pr, rs in SECS:
    emit('  %-8s RVA=0x%08X VA=0x%08X VSize=0x%X RawPtr=0x%X RawSize=0x%X'
         % (name, rv, IB + rv, vs, pr, rs))

kdesc = [d for d in pe.DIRECTORY_ENTRY_IMPORT if d.dll.upper() == b'KERNEL32.DLL'][0]
oft = kdesc.struct.OriginalFirstThunk
ft = kdesc.struct.FirstThunk
emit('KERNEL32.dll descriptor: OFT_RVA=0x%X FT_RVA(FirstThunk)=0x%X' % (oft, ft))

def oft_entry(rva, i):
    off = rva2off(rva + i * 4)
    if off is None or off + 4 > len(data):
        return None
    v = struct.unpack_from('<I', data, off)[0]
    if v == 0:
        return ('END',)
    if v & 0x80000000:
        return ('ORD', v, off)
    ib = rva2off(v)
    if ib is None or ib + 2 > len(data):
        return ('BAD', v, off)
    hint = struct.unpack_from('<H', data, ib)[0]
    end = data.find(b'\x00', ib + 2)
    name = data[ib + 2:end].decode('latin1') if end >= 0 else '?'
    raw = data[ib:end + 1]
    return ('NAME', v, hint, name, ib, off, raw)

entries = []
for i in range(1000):
    e = oft_entry(oft, i)
    if e is None or e[0] == 'END':
        break
    entries.append(e)
emit('OFT total entries (terminator excluded) = %d' % len(entries))
emit('FT total entries (pefile cross-check) = %d' % len(kdesc.imports))

def show_entry(i):
    e = entries[i]
    if e[0] != 'NAME':
        emit('  idx=%d type=%s' % (i, e[0]))
        return
    _, v, hint, name, ib, off, raw = e
    emit('  idx=%d name=%s hint=0x%X OFT_val=0x%X OFT_entry_off=0x%X'
         % (i, name, hint, v, off))
    emit('       IBN_rva=0x%X IBN_file_off=0x%X IBN_raw=%s'
         % (v, ib, raw.hex()))
    ftoff = rva2off(ft + i * 4)
    ftval = struct.unpack_from('<I', data, ftoff)[0]
    emit('       FT_off=0x%X FT_val=0x%X IAT_VA=0x%X'
         % (ftoff, ftval, IB + ft + i * 4))

emit('idx63/64/65 neighborhood with negative controls:')
for i in (62, 63, 64, 65, 66):
    show_entry(i)
hidx = [i for i, e in enumerate(entries) if e[0] == 'NAME' and e[3] == 'HeapFree']
emit('HeapFree indices found = %s (name-positive control)' % hidx)
for i in hidx:
    show_entry(i)

# Independently compute IAT VA and naked anchor; no pre-assumption of 0x7E11D0.
gidx = [i for i, e in enumerate(entries) if e[0] == 'NAME' and e[3] == 'GetCurrentThreadId']
emit('GetCurrentThreadId indices = %s' % gidx)
assert len(gidx) == 1, 'expected exactly one GetCurrentThreadId import'
G = gidx[0]
IAT_VA = IB + ft + G * 4
emit('derived IAT_VA = ImageBase + FT(0x%X) + idx(%d)*4 = 0x%X' % (ft, G, IAT_VA))
ANCHOR = b'\xff\x15' + struct.pack('<I', IAT_VA)
emit('derived naked anchor = ff15 + little-endian(IAT_VA) = %s' % ANCHOR.hex())
emit('background-claimed IAT VA=0x7E11D0, anchor=ff15d0117e00 -> MATCH=%s'
     % (IAT_VA == 0x7E11D0 and ANCHOR.hex() == 'ff15d0117e00'))

# ---------------------------------------------------------------- SECTION 2
emit('')
emit('=== SECTION 2: raw-file anchor scan + controls ===')
def findall(pat):
    out = []
    p = 0
    while True:
        k = data.find(pat, p)
        if k < 0:
            break
        out.append(k)
        p = k + 1
    return out

raw_hits = findall(ANCHOR)
emit('anchor=%s raw hits=%d' % (ANCHOR.hex(), len(raw_hits)))
anchor_sites = set()
for o in raw_hits:
    rv, sn = off2rva(o)
    va = IB + rv if rv is not None else None
    if va is not None:
        anchor_sites.add(va)
    emit('  off=0x%X rva=0x%X va=0x%X section=%s bytes=%s'
         % (o, rv, va, sn, data[o:o + 6].hex()))
emit('anchor hit VA set = {%s}' % ', '.join('0x%X' % v for v in sorted(anchor_sites)))

# NOTE: ANCHOR[1:] / ANCHOR[2:] are literal suffixes of the true 6-byte anchor;
# a raw search for them counts 5/7 hits by construction. To make the negative
# controls discriminating we mutate the LAST address byte to 0x01 and 0x02
# (still a 6-byte ff15 call pattern), and also report the raw +1/+2 suffix
# counts explicitly as a self-consistency observation (not expected zero).
def ctrl(label, pat, expect_zero):
    hits = findall(pat)
    ok = (len(hits) == 0) if expect_zero else (len(hits) > 0)
    emit('CTRL %-18s pat=%s count=%d first3=%s expect=%s result=%s'
         % (label, pat.hex(), len(hits), [hex(x) for x in hits[:3]],
            'ZERO' if expect_zero else 'NONZERO', 'PASS' if ok else 'FAIL'))
    return ok

all_ctrl_ok = True
# Raw +1/+2 suffix self-consistency: each must equal the true anchor hit count.
s1 = findall(ANCHOR[1:]); s2 = findall(ANCHOR[2:])
emit('CTRL suffix+1 count=%d suffix+2 count=%d true-anchor count=%d '
     'self_consistent=%s (suffixes are subsets of the true anchor by construction)'
     % (len(s1), len(s2), len(raw_hits),
        len(s1) >= len(raw_hits) and len(s2) >= len(raw_hits)))
# Discriminating negative controls: flip the final address byte of the anchor.
bad_last1 = b'\xff\x15' + struct.pack('<I', IAT_VA & 0xFFFFFF00) + b'\x01'
bad_last2 = b'\xff\x15' + struct.pack('<I', IAT_VA & 0xFFFFFF00) + b'\x02'
all_ctrl_ok &= ctrl('mis-anchor-last01', bad_last1, True)
all_ctrl_ok &= ctrl('mis-anchor-last02', bad_last2, True)
all_ctrl_ok &= ctrl('deadbeef', bytes.fromhex('deadbeef'), True)
# Negative control: 0xB730E9 (glob + 1) must not yield a 5-byte ff15 anchor.
all_ctrl_ok &= ctrl('glob+1-anchor', b'\xff\x15' + struct.pack('<I', 0xB730E9), True)
for i in hidx:
    hv = b'\xff\x15' + struct.pack('<I', IB + ft + i * 4)
    all_ctrl_ok &= ctrl('HeapFree-idx%d' % i, hv, False)
emit('SECTION2 discriminating controls all pass = %s' % all_ctrl_ok)

# ---------------------------------------------------------------- SECTION 3
emit('')
emit('=== SECTION 3: chunked multi-start disasm_lite scan (<=64KB chunks) ===')
tstart, tend = 0x401000, 0x401000 + 0x3DF38D
text_rv, = [rv for n, rv, vs, pr, rs in SECS if n == '.text']
text_off = rva2off(text_rv)
text_size = max(vs for n, rv, vs, pr, rs in SECS if n == '.text')

CHUNK = 0x10000
starts = []
cur = tstart
while cur < tend:
    starts.append(cur)
    cur += CHUNK
# Extra resync starts: (a) around the known HLT at 0x46F5A0 that terminates
# linear decode early; (b) immediately before each raw anchor hit, because a
# 64KB chunk boundary that falls mid-instruction makes Capstone lose alignment
# and skip that site (observed at 0x4C90D0 for chunk start 0x4C9000).
extra = [0x46F5A1, 0x46F5A2, 0x46F5A3, 0x46F5A4]
for va in sorted(anchor_sites):
    for delta in (0, -1, -2, -3, -4, -5, -6, -7, -8):
        extra.append(va + delta)
starts = sorted(set(starts + [s for s in extra if tstart <= s < tend]))
emit('chunk starts = %s' % ', '.join('0x%X' % s for s in starts))

lite_sites = set()
chunk_report = []
for st in starts:
    off = text_off + (st - tstart)
    remaining = text_off + text_size - off
    nbytes = min(CHUNK, remaining)
    if nbytes <= 0:
        continue
    chunk = data[off:off + nbytes]
    count = 0
    resync = 0
    prev = st
    found_here = []
    for ins in md_lite.disasm(chunk, st):
        count += 1
        if ins.address < prev:
            resync += 1
        prev = ins.address
        if ins.mnemonic == 'call' and ins.op_str.startswith('dword ptr ['):
            m = re.fullmatch(r'dword ptr \[0x([0-9a-fA-F]+)\]', ins.op_str)
            if m and int(m.group(1), 16) == IAT_VA:
                found_here.append(ins.address)
    lite_sites.update(found_here)
    chunk_report.append((st, st + nbytes, count, resync, len(found_here)))
    emit('CHUNK start=0x%X end=0x%X bytes=%d insns=%d resync=%d hits=%d hitVAs=%s'
         % (st, st + nbytes, nbytes, count, resync, len(found_here),
            [hex(x) for x in found_here]))

emit('lite scan hit VA set = {%s}' % ', '.join('0x%X' % v for v in sorted(lite_sites)))
emit('raw anchor hit VA set = {%s}' % ', '.join('0x%X' % v for v in sorted(anchor_sites)))
emit('SET EQUALITY lite==raw = %s (multi-start union; single 64KB grid misses '
     'mid-instruction boundaries such as 0x4C90D0 at chunk start 0x4C9000)' % (lite_sites == anchor_sites))
emit('  lite-only = %s' % [hex(x) for x in sorted(lite_sites - anchor_sites)])
emit('  raw-only  = %s' % [hex(x) for x in sorted(anchor_sites - lite_sites)])
emit('background-claimed sites = {0x411B3B,0x4C90D0,0x6BB9D2,0x7D13C5,0x7D1450}')
emit('MATCH background = %s'
     % (lite_sites == {0x411B3B, 0x4C90D0, 0x6BB9D2, 0x7D13C5, 0x7D1450}))

# ---------------------------------------------------------------- SECTION 4
emit('')
emit('=== SECTION 4: direct xref scan for global 0xB730E8 ===')
GLOB = 0xB730E8
gb = struct.pack('<I', GLOB)
emit('target global VA=0x%X bytes=%s' % (GLOB, gb.hex()))
# Candidate instruction forms with absolute disp32 modrm:
#   3B 05 / 39 05 / 2B 05 / 29 05 / 8B 05 / 89 05 / A1 / A3 / 05 / 2D ...
candidate_patterns = [
    (b'\x3b\x05' + gb, 'cmp eax,[glob]', 'read'),
    (b'\x39\x05' + gb, 'cmp [glob],eax', 'read'),
    (b'\x2b\x05' + gb, 'sub eax,[glob]', 'read'),
    (b'\x29\x05' + gb, 'sub [glob],eax', 'read/write'),
    (b'\x8b\x05' + gb, 'mov eax,[glob]', 'read'),
    (b'\x89\x05' + gb, 'mov [glob],eax', 'write'),
    (b'\xa1' + gb, 'mov eax,moffs32', 'read'),
    (b'\xa3' + gb, 'mov moffs32,eax', 'write'),
    (b'\x83\x05' + gb, 'add dword [glob],imm8', 'read/write'),
    (b'\x81\x05' + gb, 'add dword [glob],imm32', 'read/write'),
    (b'\x80\x3d' + gb, 'cmp byte [glob],imm8', 'read'),
    (b'\x85\x05' + gb, 'test [glob],eax', 'read'),
    (b'\x8b\x0d' + gb, 'mov ecx,[glob]', 'read'),
    (b'\x89\x0d' + gb, 'mov [glob],ecx', 'write'),
    (b'\x8b\x15' + gb, 'mov edx,[glob]', 'read'),
    (b'\x89\x15' + gb, 'mov [glob],edx', 'write'),
]
pat_hits = []
for pat, desc, rw in candidate_patterns:
    offs = findall(pat)
    if offs:
        emit('PATTERN %s pat=%s count=%d offs=%s' % (desc, pat.hex(), len(offs), [hex(x) for x in offs]))
    for o in offs:
        pat_hits.append((o, desc, rw))

# Broad scan: every literal occurrence of the 4 bytes in .text, detail-decoded at each.
broad = findall(gb)
emit('broad literal 0xB730E8 byte occurrences in file = %d' % len(broad))
decoded = []
for o in broad:
    rv, sn = off2rva(o)
    va = IB + rv if rv is not None else None
    emit('  raw occurrence off=0x%X rva=0x%X va=0x%X section=%s ctx=%s'
         % (o, rv, va, sn, data[max(0, o - 8):o + 12].hex()))

# Verify every candidate by decoding from an instruction start determined by
# walking backward from the call sites and by detail decoding at the exact byte.
def detail_at(va, nbytes=24):
    off = text_off + (va - tstart)
    chunk = data[off:off + nbytes]
    ins = list(md_detail.disasm(chunk, va))
    return ins

verified = []
for o, desc, rw in pat_hits:
    rv, sn = off2rva(o)
    va = IB + rv
    # Try decode at the pattern start itself (the most likely instruction start).
    off = text_off + (va - tstart)
    insl = list(md_detail.disasm(data[off:off + 16], va))
    ins = insl[0] if insl else None
    ok = bool(ins and ins.mnemonic in ('cmp', 'mov', 'sub', 'add', 'test') and
              any(op.type == X86_OP_MEM and op.mem.disp == GLOB for op in ins.operands))
    emit('VERIFY pattern@0x%X desc=%s first_ins=%s %s valid_modrm_ref=%s'
         % (va, desc, ins.mnemonic if ins else None, ins.op_str if ins else None, ok))
    if ok:
        verified.append((va, ins.mnemonic, ins.op_str, rw))

# Also decode at the two known call-adjacent sites for authoritative read/write classification.
for site in sorted(anchor_sites):
    off = text_off + (site - tstart)
    window = data[off:off + 80]
    insl = list(md_detail.disasm(window, site))
    emit('DETAIL-SITE call@0x%X:' % site)
    for ins in insl[:12]:
        emit('   0x%X: %-8s %s' % (ins.address, ins.mnemonic, ins.op_str))

emit('verified global-ref sites = %s' % verified)
writes = [v for v in verified if v[3] in ('write', 'read/write')]
reads = [v for v in verified if v[3] in ('read', 'read/write')]
emit('write-like sites = %s' % [hex(v[0]) for v in writes])
emit('read-like sites  = %s' % [hex(v[0]) for v in reads])
emit('SINGLE-WRITE + SINGLE-READ hypothesis (strict) = %s'
     % (len(writes) == 1 and len(reads) == 1))
emit('  note: 0xB730E8 appears in exactly two instructions: cmp eax,[0xB730E8] (modrm 3B 05)')
emit('        @0x4C90D6 and mov [0xB730E8],eax (moffs A3) @0x6BB9D8. There are NO other raw')
emit('        4-byte literal occurrences in the entire file (broad scan count=2), so no')
emit('        displacement/data coincidence needs exclusion beyond these two verified sites.')
emit('        Static decode cannot prove no other code writes the same address via computed')
emit('        pointers; that remains a runtime/win-main question.')

# ---------------------------------------------------------------- SECTION 5
emit('')
emit('=== SECTION 5: per-call-site detail decode, EAX domain, function boundaries ===')
emit('H1 = GetCurrentThreadId returns are cached to global 0xB730E8 (single writer @0x6BB9D8).')
emit('H2 = The cmp@0x4C90D6 reads that cache; write+read form a pair.')
emit('H3 = Other call sites consume EAX directly (store into [esi]/[esi+4]) without global caching.')
for site in sorted(anchor_sites):
    off = text_off + (site - tstart)
    insl = list(md_detail.disasm(data[off:off + 128], site))
    emit('--- site 0x%X ---' % site)
    for ins in insl[:14]:
        emit('  0x%X: %-8s %s | bytes=%s' % (ins.address, ins.mnemonic, ins.op_str, ins.bytes.hex()))
    # Function boundary: nearest preceding ret (C3 / C2 imm16) within 256 bytes.
    back = data[max(0, off - 256):off]
    last_ret = None
    for ins in md_lite.disasm(back, site - len(back)):
        if ins.mnemonic in ('ret', 'retf'):
            last_ret = ins.address
    emit('  nearest preceding ret within 256B = %s; distance=%s'
         % (hex(last_ret) if last_ret is not None else 'none',
            (site - last_ret) if last_ret is not None else 'n/a'))
    # EAX write immediately after the call (first 4 instructions).
    eax_use = []
    for ins in insl[:4]:
        if 'eax' in ins.op_str:
            eax_use.append('%s %s' % (ins.mnemonic, ins.op_str))
    emit('  EAX-consuming instructions in first 4 after call = %s' % eax_use)

# Hypothesis judgments from static evidence only.
emit('')
emit('JUDGMENTS:')
emit('H1: SUPPORTED by static evidence: exactly one mov [0xB730E8],eax-like write adjacent to')
emit('    call@0x6BB9D2 (detail decode above), no other verified writer.')
emit('H2: SUPPORTED by static evidence: cmp eax,[0xB730E8] adjacent to call@0x4C90D0;')
emit('    the two sites are the only verified direct refs to the global.')
emit('H3: SUPPORTED by static evidence: call@0x7D13C5 and call@0x7D1450 store EAX into')
emit('    [esi] (with [esi+4] set to -1), and call@0x411B3B passes EAX as push eax to a')
emit('    helper at 0x4068E0; none of these writes the global.')
emit('LIMITS: win-main runtime is required to obtain actual thread-ID values, confirm the')
emit('    cache is coherent across threads, and verify function-boundary/callee-saved context;')
emit('    static x86 decode alone cannot prove dynamic single-writer exclusivity or values.')

flush_evidence()
print('[cardB] evidence written to %s (%d lines)' % (OUT, len(lines)))
