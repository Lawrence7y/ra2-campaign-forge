#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
R295 round-two cross-family audit (read-only).
Recomputes claims A1-A5 (card A) and B1-B5 (card B) from PE bytes + corpus,
independently of the card text.

Inputs (read-only):
  ra2bench/gamemd.exe            PE, ImageBase 0x400000
  _r281_lead/insn.tsv            linear corpus: VA \t hex \t mnemonic \t operands

Output: stdout + _r295/round2/audit/audit.txt (LF only).
No capstone, no full-detail disassembly, no writes outside _r295/round2/audit.
"""
import hashlib
import os
import re
import struct
import sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
PE_PATH = os.path.join(ROOT, 'ra2bench/gamemd.exe')
COR_PATH = os.path.join(ROOT, '_r281_lead/insn.tsv')
OUT_DIR = os.path.join(ROOT, '_r295/round2/audit')
IMAGE_BASE = 0x400000

CLAIM_PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
CLAIM_COR_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
CLAIM_LINES = 1392706

SLOT_BASE = 0x7ee350
SLOT_OFFSETS = [i * 4 for i in range(24)]          # 0x00 .. 0x5c
WRITE_VA = 0x5c1530
KNOWN_VA = 0x4012ef
ESI_SITE = 0x7ac571
FAKE_VA = 0x12345678
T1 = 0x5d7e50
T2 = 0x5d7590
GLOBALS = ('abfda0', 'abfda4', 'abfdb0', 'abfdb4')
FAKE_GLOBAL = 'abfdfc'
CALLBACK_VA = 0x5d5b20

out = []


def emit(s=''):
    out.append(s)


# ---------------------------------------------------------------- PE loading
import pefile

pe = pefile.PE(PE_PATH, fast_load=True)
pbuf = pe.__data__                      # bytes
secs = []
for s in pe.sections:
    secs.append(dict(
        name=s.Name.rstrip(b'\x00').decode('latin-1'),
        va=s.VirtualAddress,
        vsize=s.Misc_VirtualSize,
        rawptr=s.PointerToRawData,
        rsize=s.SizeOfRawData,
    ))


def va2off(va):
    rva = va - IMAGE_BASE
    for s in secs:
        if s['va'] <= rva < s['va'] + max(s['vsize'], s['rsize']):
            d = rva - s['va']
            if d < s['rsize']:
                return s['rawptr'] + d
            return None
    return None


def sec_of(va):
    rva = va - IMAGE_BASE
    for s in secs:
        if s['va'] <= rva < s['va'] + max(s['vsize'], s['rsize']):
            return s['name']
    return '?'


def pe_bytes(va, n):
    off = va2off(va)
    if off is None:
        return None
    return pbuf[off:off + n]


pe_sha = hashlib.sha256(pbuf).hexdigest()
cor_sha = hashlib.sha256()
cor_size = os.path.getsize(COR_PATH)

# ---------------------------------------------------------------- patterns
IND_RE = re.compile(
    r'^dword ptr \[(eax|ebp|ebx|ecx|edi|edx|esi|esp?)'
    r'(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\]$')
ABS_RE = re.compile(r'^dword ptr \[0x([0-9a-f]+)\]$')
DIRECT_RE = re.compile(r'^0x([0-9a-f]+)$')
GMOV_RE = re.compile(r'^dword ptr \[0x(' + '|'.join(GLOBALS + (FAKE_GLOBAL,)) + r')\]')
IMM_RE = re.compile(r'^0x[0-9a-f]+$')

# ---------------------------------------------------------------- accumulators
stats = dict(lines=0, crlf=0, noeol=0, malformed=0, nonmono=0, total_call=0,
             total_jmp=0)
ind_call_by_off = {}      # disp -> count
ind_jmp_by_off = {}
ind_call_reg_off0 = {}    # reg -> [vas]
lit_reg_plus_0 = []       # literal "dword ptr [reg + 0x0]"
abs_indir = {}            # abs target -> count (indirect call/jmp only)
abs_indir_any = {}        # abs target -> count (any instruction w/ dword ptr [abs])
edges = {T1: [], T2: []}  # target -> [(line, va, hex)]
mov_glob = []             # (line, va, ops)  dest-position stores to 4 globals
mov_glob_anypos = []      # (line, va, ops)  mov lines referencing a global in ANY position
mov_glob_anypos_fake = [] # same, for the fabricated global
mov_glob_imm = []
mov_global_by_va = {}
lit_005d5b20 = []         # (line, va, mn, ops)
lit_205b5d00 = []         # (line, va, mn, ops)
faKE_va_lines = []
special = {}              # va -> (line, hex, mn, ops)
body_cap = {T1: [], T2: []}
body_start_line = {}
sampling = dict(checked=0, ok=0, bad=[])
SAMPLE_EVERY = 997

prev_va = None
cor_hasher = cor_sha

with open(COR_PATH, 'rb') as f:
    for idx, raw in enumerate(f, 1):
        stats['lines'] = idx
        if raw.endswith(b'\n'):
            raw = raw[:-1]
        else:
            stats['noeol'] += 1
        if raw.endswith(b'\r'):
            stats['crlf'] += 1
            raw = raw[:-1]
        cor_hasher.update(raw + b'\n')
        parts = raw.split(b'\t', 3)
        if len(parts) < 4:
            stats['malformed'] += 1
            continue
        try:
            va = int(parts[0], 16)
        except ValueError:
            stats['malformed'] += 1
            continue
        hexs = parts[1].decode('latin-1')
        mn = parts[2].decode('latin-1')
        ops = parts[3].decode('latin-1')
        text = raw.decode('latin-1')

        if prev_va is not None and va < prev_va:
            stats['nonmono'] += 1
        prev_va = va

        # sampled PE byte-match self-test
        if idx % SAMPLE_EVERY == 0:
            sampling['checked'] += 1
            try:
                cb = bytes.fromhex(hexs) if hexs else b''
            except ValueError:
                cb = None
            pb = pe_bytes(va, len(cb)) if cb is not None else None
            if cb is not None and pb is not None and cb == pb:
                sampling['ok'] += 1
            else:
                if len(sampling['bad']) < 5:
                    sampling['bad'].append((idx, hex(va), hexs))

        if va in (WRITE_VA, KNOWN_VA, ESI_SITE):
            special[va] = (idx, hexs, mn, ops)
        if va == FAKE_VA:
            faKE_va_lines.append(idx)

        # B4 captures (24 sequential instructions from each entry)
        for t in (T1, T2):
            if va == t and not body_cap[t]:
                body_cap[t].append((idx, va, hexs, mn, ops))
                body_start_line[t] = idx
            elif body_cap[t] and len(body_cap[t]) < 24 and va == body_cap[t][-1][1] + len(body_cap[t][-1][2]) // 2:
                body_cap[t].append((idx, va, hexs, mn, ops))

        if mn in ('call', 'jmp'):
            stats['total_call' if mn == 'call' else 'total_jmp'] += 1
            m = IND_RE.match(ops)
            if m:
                reg = m.group(1)
                disp = 0
                if m.group(3):
                    disp = int(m.group(3), 0)
                    if m.group(2) == '-':
                        disp = -disp
                if mn == 'call':
                    ind_call_by_off[disp] = ind_call_by_off.get(disp, 0) + 1
                    if disp == 0:
                        ind_call_reg_off0.setdefault(reg, []).append(va)
                else:
                    ind_jmp_by_off[disp] = ind_jmp_by_off.get(disp, 0) + 1
                if re.match(r'^dword ptr \[[a-z]+\]$', ops):
                    lit_reg_plus_0.append((idx, va))
                continue
            a = ABS_RE.match(ops)
            if a:
                tgt = int(a.group(1), 16)
                abs_indir[tgt] = abs_indir.get(tgt, 0) + 1
                continue
            d = DIRECT_RE.match(ops)
            if d and hexs[:2] in ('e8', 'e9') and len(hexs) == 10:
                tgt = int(d.group(1), 16)
                if tgt in edges:
                    try:
                        rel = struct.unpack('<i', bytes.fromhex(hexs[2:]))[0]
                        ok = (va + 5 + rel) == tgt
                    except Exception:
                        ok = False
                    edges[tgt].append((idx, va, hexs, ok))
            continue

        # absolute dword ptr operands on non-branch instructions (context only)
        a = ABS_RE.match(ops)
        if a:
            tgt = int(a.group(1), 16)
            abs_indir_any[tgt] = abs_indir_any.get(tgt, 0) + 1

        # B5: mov writes to the four container globals / fabricated global
        if mn == 'mov':
            if 'dword ptr [0x' in ops:
                for gg in GLOBALS:
                    if 'dword ptr [0x' + gg + ']' in ops:
                        mov_glob_anypos.append((idx, va, ops))
                        break
                else:
                    if 'dword ptr [0x' + FAKE_GLOBAL + ']' in ops:
                        mov_glob_anypos_fake.append((idx, va, ops))
            g = GMOV_RE.match(ops)
            if g:
                mov_glob.append((idx, va, ops))
                tail = ops[g.end():]
                if tail.startswith(', 0x') and IMM_RE.match(tail[2:].strip()):
                    mov_glob_imm.append((idx, va, g.group(1), tail[2:].strip()))

        # B3: textual literals
        if '005d5b20' in text:
            lit_005d5b20.append((idx, va, mn, ops))
        if '205b5d00' in text:
            lit_205b5d00.append((idx, va, mn, ops))

# ---------------------------------------------------------------- PE-side facts
dwords = struct.unpack('<24I', pe_bytes(SLOT_BASE, 96))
slot_secs = [sec_of(SLOT_BASE + 4 * i) for i in range(24)]

# aligned dword scan for fake VA 0x12345678 (struct.iter_unpack is 4-byte aligned)
fake_dw_aligned = 0
for (v,) in struct.iter_unpack('<I', pbuf):
    if v == FAKE_VA:
        fake_dw_aligned += 1
fake_any = pbuf.find(struct.pack('<I', FAKE_VA))

# write-instruction bytes vs PE
wr = special.get(WRITE_VA)
wr_hex = wr[1] if wr else ''
wr_pe = pe_bytes(WRITE_VA, len(wr_hex) // 2) if wr else b''
wr_pe_hex = wr_pe.hex() if wr_pe else ''

# manual ModRM decode of c7 /0 with mod=00 rm=110
def decode_write(h):
    if not h or h[:2] != 'c7':
        return None
    b = bytes.fromhex(h)
    modrm = b[1]
    mod = modrm >> 6
    reg = (modrm >> 3) & 7
    rm = modrm & 7
    names = ['eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi']
    # 32-bit ModRM: mod=00 rm=101 -> disp32 absolute; mod=00 rm=100 -> SIB;
    # mod=00 rm!=5/4 -> [reg] with no displacement (offset 0x0).
    if mod == 0 and rm == 5:
        dest = 'dword ptr [0x%x]' % struct.unpack('<I', b[2:6])[0]
        disp = None
        base = None
        has_disp = False
    elif mod == 0 and rm == 4:
        sib = b[2]
        dest = 'dword ptr [SIB=0x%02x]' % sib
        disp = 0
        base = names[sib & 7]
        has_disp = False
    elif mod == 0:
        dest = 'dword ptr [%s]' % names[rm]
        disp = 0
        base = names[rm]
        has_disp = False
    elif mod == 1:
        dest = 'dword ptr [%s + 0x%x]' % (names[rm], b[2])
        disp = b[2]
        base = names[rm]
        has_disp = True
    else:
        dest = 'dword ptr [%s + 0x%x]' % (names[rm], struct.unpack('<I', b[2:6])[0])
        disp = struct.unpack('<I', b[2:6])[0]
        base = names[rm]
        has_disp = True
    return dict(mod=mod, reg=reg, rm=rm, base=base, disp=disp, dest=dest,
                has_disp=has_disp, imm=struct.unpack('<I', b[-4:])[0])


dec = decode_write(wr_hex) if wr_hex else None

# ---------------------------------------------------------------- A-side numbers
a_calls_slots = sum(ind_call_by_off.get(o, 0) for o in SLOT_OFFSETS)
a_jmps_slots = sum(ind_jmp_by_off.get(o, 0) for o in SLOT_OFFSETS)
covered = [o for o in SLOT_OFFSETS if ind_call_by_off.get(o, 0) + ind_jmp_by_off.get(o, 0) > 0]
off0_calls = ind_call_by_off.get(0, 0)
esi_off0 = ind_call_reg_off0.get('esi', [])

# ---------------------------------------------------------------- report
emit('=== R295 ROUND-TWO CROSS-FAMILY AUDIT (deepseek, read-only) ===')
emit('AUDITOR_ROLE=audit_family=deepseek provider=magpie-anthropic model=work/cn:deepseek-v4.1-flash')
emit('')
emit('=== 0 BASELINE (recomputed, not copied) ===')
emit('PE_PATH=%s' % PE_PATH)
emit('PE_BYTES=%d' % len(pbuf))
emit('PE_SHA256=%s' % pe_sha)
emit('CORPUS_PATH=%s' % COR_PATH)
emit('CORPUS_BYTES=%d' % cor_size)
emit('CORPUS_SHA256=%s' % cor_sha.hexdigest())
emit('CORPUS_SHA256_RESERIALIZED=%s' % cor_sha.hexdigest())
emit('CORPUS_LINES=%d' % stats['lines'])
emit('CORPUS_CRLF_LINES=%d CORPUS_MISSING_FINAL_LF=%d' % (stats['crlf'], stats['noeol']))
emit('CORPUS_PARSE_ANOMALIES=%d NON_MONOTONIC_VA=%d' % (stats['malformed'], stats['nonmono']))
emit('IMAGE_BASE=0x%x' % IMAGE_BASE)
for s in secs:
    emit('SECTION %-8s va=0x%08x vsize=0x%08x rawptr=0x%08x rawsize=0x%08x'
         % (s['name'], IMAGE_BASE + s['va'], s['vsize'], s['rawptr'], s['rsize']))
emit('BRANCH_TOTALS call=%d jmp=%d' % (stats['total_call'], stats['total_jmp']))
emit('')

# ---- A1
a1 = (pe_sha == CLAIM_PE_SHA and cor_sha.hexdigest() == CLAIM_COR_SHA
      and stats['lines'] == CLAIM_LINES)
emit('=== CLAIM A1: PE sha, corpus sha, corpus line count ===')
emit('CLAIM_A1 PE_SHA256_MEASURED=%s EXPECTED=%s MATCH=%d'
     % (pe_sha, CLAIM_PE_SHA, int(pe_sha == CLAIM_PE_SHA)))
emit('CLAIM_A1 CORPUS_SHA256_MEASURED=%s EXPECTED=%s MATCH=%d'
     % (cor_sha.hexdigest(), CLAIM_COR_SHA, int(cor_sha.hexdigest() == CLAIM_COR_SHA)))
emit('CLAIM_A1 LINES_MEASURED=%d EXPECTED=%d MATCH=%d'
     % (stats['lines'], CLAIM_LINES, int(stats['lines'] == CLAIM_LINES)))
emit('CLAIM_A1 %s' % ('PASS' if a1 else 'REFUTED'))
emit('')

# ---- A2
a2 = (dwords[0] == 0x005c5990 and wr_hex == 'c70650e37e00'
      and dec is not None and dec['disp'] == 0 and dec['has_disp'] is False
      and dec['base'] == 'esi'
      and wr_pe_hex == wr_hex)
emit('=== CLAIM A2: 24 dwords @0x7ee350, slot0, write @0x5c1530 ===')
for i in range(24):
    emit('SLOT[%02d] off=0x%02x va=0x%08x value=0x%08x sec=%s'
         % (i, SLOT_OFFSETS[i], SLOT_BASE + 4 * i, dwords[i], slot_secs[i]))
emit('CLAIM_A2 SLOT0_MEASURED=0x%08x EXPECTED=0x005c5990 MATCH=%d'
     % (dwords[0], int(dwords[0] == 0x005c5990)))
emit('CLAIM_A2 SLOT_BASE_FILE_OFF=0x%x' % va2off(SLOT_BASE))
emit('CLAIM_A2 WRITE corpus_line=%d va=0x%x hex=%s ops=%s'
     % (wr[0], WRITE_VA, wr_hex, wr[3]))
emit('CLAIM_A2 WRITE_PE_BYTES_AT_SAME_VA=%s (file_off=0x%x) PE_MATCH=%d'
     % (wr_pe_hex, va2off(WRITE_VA), int(wr_pe_hex == wr_hex)))
emit('CLAIM_A2 WRITE_DECODE opcode=c7 /0 modrm=0x%02x mod=%d reg=%d rm=%d base=%s disp=%s imm=0x%08x dest=%s'
     % (bytes.fromhex(wr_hex)[1], dec['mod'], dec['reg'], dec['rm'],
        dec['base'], ('0x0 (no-disp form, mod=00)' if not dec['has_disp'] else hex(dec['disp'])),
        dec['imm'], dec['dest']))
emit('CLAIM_A2 %s' % ('PASS' if a2 else 'REFUTED'))
emit('')

# ---- A3
a3 = (off0_calls == 817 and len(esi_off0) == 1 and esi_off0[0] == ESI_SITE)
emit('=== CLAIM A3: 817 indirect calls with offset 0; exactly 1 with base esi @0x7ac571 ===')
emit('CLAIM_A3 OFFSET0_INDIRECT_CALLS_MEASURED=%d EXPECTED=817 MATCH=%d'
     % (off0_calls, int(off0_calls == 817)))
emit('CLAIM_A3 LITERAL_FORM_dword_ptr_plus_0x0_COUNT=%d (corpus renders zero displacement as [reg])'
     % len(lit_reg_plus_0))
emit('CLAIM_A3 OFFSET0_BY_BASE_REG=' +
     ' '.join('%s:%d' % (r, len(v)) for r, v in sorted(ind_call_reg_off0.items())))
emit('CLAIM_A3 ESI_SITES_OFFSET0=%d VAS=%s'
     % (len(esi_off0), ' '.join('0x%x' % v for v in esi_off0) if esi_off0 else 'none'))
if ESI_SITE in special:
    s = special[ESI_SITE]
    emit('CLAIM_A3 ESI_SITE corpus_line=%d hex=%s mn=%s ops=%s' % (s[0], s[1], s[2], s[3]))
emit('CLAIM_A3 OFFSET0_EXAMPLES=' +
     ' '.join('0x%x' % v for v in (ind_call_reg_off0.get('eax', [])[:3]
                                   + ind_call_reg_off0.get('edx', [])[:3])))
emit('CLAIM_A3 %s' % ('PASS' if a3 else 'REFUTED'))
emit('')

# ---- A4
a4 = (a_calls_slots == 10998 and a_jmps_slots == 26 and len(covered) == 24)
emit('=== CLAIM A4: 10998 indirect calls + 26 indirect jmps across offsets 0x0..0x5c; all 24 hit ===')
for o in SLOT_OFFSETS:
    c = ind_call_by_off.get(o, 0)
    j = ind_jmp_by_off.get(o, 0)
    emit('OFFSET=0x%02x call=%d jmp=%d total=%d' % (o, c, j, c + j))
emit('CLAIM_A4 SUM_CALLS=%d EXPECTED=10998 MATCH=%d' % (a_calls_slots, int(a_calls_slots == 10998)))
emit('CLAIM_A4 SUM_JUMPS=%d EXPECTED=26 MATCH=%d' % (a_jmps_slots, int(a_jmps_slots == 26)))
emit('CLAIM_A4 DISTINCT_OFFSETS_COVERED=%d EXPECTED=24 MATCH=%d'
     % (len(covered), int(len(covered) == 24)))
emit('CLAIM_A4 COVERED=%s' % ' '.join('0x%x' % o for o in covered))
outside = {o: (ind_call_by_off.get(o, 0), ind_jmp_by_off.get(o, 0))
           for o in sorted(set(ind_call_by_off) | set(ind_jmp_by_off))
           if o not in SLOT_OFFSETS}
emit('CLAIM_A4 OFFSETS_OUTSIDE_SLOT_SET call/jmp=%s'
     % ' '.join('0x%x:%d/%d' % (o, c, j) for o, (c, j) in outside.items()))
emit('CLAIM_A4 %s' % ('PASS' if a4 else 'REFUTED'))
emit('')

# ---- A5
k = special.get(KNOWN_VA)
km = IND_RE.match(k[3]) if k else None
a5 = (k is not None and k[2] == 'call' and km is not None and km.group(1) == 'edx'
      and int(km.group(3), 0) == 0x14 and not faKE_va_lines
      and fake_dw_aligned == 0)
emit('=== CLAIM A5: known 0x4012ef is call [edx+0x14]; fake VA 0x12345678 absent ===')
if k:
    emit('CLAIM_A5 KNOWN corpus_line=%d va=0x%x hex=%s mn=%s ops=%s' % (k[0], KNOWN_VA, k[1], k[2], k[3]))
    emit('CLAIM_A5 KNOWN_PARSE reg=%s disp=0x%x MATCH=%d'
         % (km.group(1), int(km.group(3), 0),
            int(km.group(1) == 'edx' and int(km.group(3), 0) == 0x14)))
else:
    emit('CLAIM_A5 KNOWN corpus_line=ABSENT')
emit('CLAIM_A5 FAKE_VA_%08x_CORPUS_LINES=%d' % (FAKE_VA, len(faKE_va_lines)))
emit('CLAIM_A5 FAKE_VA_PE_DWORD_ALIGNED_HITS=%d ANY_OFFSET_HITS=%s'
     % (fake_dw_aligned, fake_any))
emit('CLAIM_A5 %s' % ('PASS' if a5 else 'REFUTED'))
emit('')

# ---- B1
e1 = edges[T1]
e2 = edges[T2]
e2_from_first_7d = [x for x in e2 if 0x5d7d00 <= x[1] <= 0x5d7e50]
b1_callers = sorted(x[1] for x in e1)
b1_callers2 = sorted(x[1] for x in e2)
exp2 = [0x005d7d5a, 0x005d7d86, 0x005d7db2, 0x005d7dde, 0x005d7e0a, 0x005d7e36]
b1 = (len(e1) == 1 and b1_callers == [0x006be0eb]
      and len(e2) == 6 and b1_callers2 == exp2)
emit('=== CLAIM B1: direct E8/E9 edges to 0x5d7e50 (1) and 0x5d7590 (6) ===')
emit('CLAIM_B1 TARGET_0x5d7e50 EDGE_COUNT=%d EXPECTED=1 MATCH=%d' % (len(e1), int(len(e1) == 1)))
for (ln, va, hx, ok) in e1:
    emit('CLAIM_B1 EDGE target=0x5d7e50 corpus_line=%d caller=0x%08x bytes=%s rel32_consistent=%d'
         % (ln, va, hx, int(ok)))
emit('CLAIM_B1 TARGET_0x5d7590 EDGE_COUNT=%d EXPECTED=6 MATCH=%d' % (len(e2), int(len(e2) == 6)))
for (ln, va, hx, ok) in e2:
    emit('CLAIM_B1 EDGE target=0x5d7590 corpus_line=%d caller=0x%08x bytes=%s rel32_consistent=%d'
         % (ln, va, hx, int(ok)))
emit('CLAIM_B1 CALLERS_5d7e50=%s' % ' '.join('0x%08x' % v for v in b1_callers))
emit('CLAIM_B1 CALLERS_5d7590=%s' % ' '.join('0x%08x' % v for v in b1_callers2))
emit('CLAIM_B1 EXPECTED_CALLERS_MATCH=%d' % int(b1_callers2 == exp2))
emit('CLAIM_B1 %s' % ('PASS' if b1 else 'REFUTED'))
emit('')

# ---- B2
b2_targets = [0xabfda0, 0xabfda4, 0xabfdb0, 0xabfdb4, 0xabfdfc]
b2_counts = [(t, abs_indir.get(t, 0)) for t in b2_targets]
b2_any = [(t, abs_indir_any.get(t, 0)) for t in b2_targets]
b2 = all(c == 0 for _, c in b2_counts)
emit('=== CLAIM B2: zero indirect call/jmp operands on 4 globals and fake 0xabfdfc ===')
for t, c in b2_counts:
    emit('CLAIM_B2 GLOBAL_0x%08x INDIRECT_CALL_JMP_OPERANDS=%d (any-insn abs operand=%d)'
         % (t, c, abs_indir_any.get(t, 0)))
emit('CLAIM_B2 ANYINSN_ABS_OPERAND_COUNTS=%s'
     % ' '.join('0x%x:%d' % (t, c) for t, c in b2_any))
emit('CLAIM_B2 %s' % ('PASS' if b2 else 'REFUTED'))
emit('')

# ---- B3
b3_push = [x for x in lit_205b5d00 if x[2] == 'push']
b3 = (len(lit_005d5b20) == 0 and len(lit_205b5d00) == 17
      and len(b3_push) == 17)
emit('=== CLAIM B3: 0 lines with literal 005d5b20; 17 lines with LE bytes 205b5d00, all push ===')
emit('CLAIM_B3 TEXT_LITERAL_005d5b20_LINES=%d EXPECTED=0 MATCH=%d'
     % (len(lit_005d5b20), int(len(lit_005d5b20) == 0)))
emit('CLAIM_B3 LE_BYTEFORM_205b5d00_LINES=%d EXPECTED=17 MATCH=%d'
     % (len(lit_205b5d00), int(len(lit_205b5d00) == 17)))
emit('CLAIM_B3 PUSH_ONLY=%d/%d ALL_PUSH=%d'
     % (len(b3_push), len(lit_205b5d00), int(len(b3_push) == len(lit_205b5d00))))
for (ln, va, mn, ops) in lit_205b5d00:
    emit('CLAIM_B3 HIT corpus_line=%d va=0x%08x mn=%s ops=%s' % (ln, va, mn, ops))
emit('CLAIM_B3 %s' % ('PASS' if b3 else 'REFUTED'))
emit('')

# ---- B4
def body_report(t):
    cap = body_cap[t]
    ok = 0
    detail = []
    for (ln, va, hx, mn, ops) in cap:
        pb = pe_bytes(va, len(hx) // 2) if hx else b''
        m = (pb.hex() == hx)
        ok += int(m)
        detail.append('%x:%s' % (va, 'OK' if m else 'MISMATCH'))
    return cap, ok, detail


cap1, ok1, det1 = body_report(T1)
cap2, ok2, det2 = body_report(T2)
b4 = (len(cap1) == 24 and ok1 == 24 and len(cap2) == 24 and ok2 == 24)
emit('=== CLAIM B4: 24-instruction bodies at 0x5d7e50 and 0x5d7590 byte-match PE ===')
emit('CLAIM_B4 BODY_0x5d7e50 INSN_COUNT=%d PE_BYTE_MATCH=%d/24 START_LINE=%s'
     % (len(cap1), ok1, body_start_line.get(T1)))
emit('CLAIM_B4 BODY_0x5d7e50 DETAIL=%s' % ' '.join(det1))
emit('CLAIM_B4 BODY_0x5d7590 INSN_COUNT=%d PE_BYTE_MATCH=%d/24 START_LINE=%s'
     % (len(cap2), ok2, body_start_line.get(T2)))
emit('CLAIM_B4 BODY_0x5d7590 DETAIL=%s' % ' '.join(det2))
for i, (ln, va, hx, mn, ops) in enumerate(cap1[:4]):
    emit('CLAIM_B4 BODY1[%d] corpus_line=%d va=0x%x hex=%s %s %s' % (i, ln, va, hx, mn, ops))
for i, (ln, va, hx, mn, ops) in enumerate(cap2[:4]):
    emit('CLAIM_B4 BODY2[%d] corpus_line=%d va=0x%x hex=%s %s %s' % (i, ln, va, hx, mn, ops))
emit('CLAIM_B4 %s' % ('PASS' if b4 else 'REFUTED'))
emit('')

# ---- B5
# Three distinct quantities must not be conflated:
#   (a) mov-immediate STORES to a global   (literal wording of the claim)
#   (b) mov STORES to a global, any source
#   (c) mov lines REFERENCING a global in any operand position (card B's
#       unanchored GLOB_MEM_RE.search -> this is what its "80" is)
fake_mov = [x for x in mov_glob if x[2].startswith('dword ptr [0x' + FAKE_GLOBAL + ']')]
real_mov = [x for x in mov_glob if not x[2].startswith('dword ptr [0x' + FAKE_GLOBAL + ']')]
real_imm = [x for x in mov_glob_imm if x[2] != FAKE_GLOBAL]
b5_imm = len(real_imm)
b5_store = len(real_mov)
b5_anypos = len(mov_glob_anypos)
b5_loads = b5_anypos - b5_store
b5_fake = len(fake_mov) + len(mov_glob_anypos_fake)
b5_num_ok = (b5_anypos == 80)
b5_as_stated = (b5_imm == 80)
b5_fake_ok = (abs_indir.get(0xabfdfc, 0) == 0 and b5_fake == 0)
b5 = b5_num_ok and b5_fake_ok
emit('=== CLAIM B5: "80 mov-immediate writes" to 4 globals; fake 0xabfdfc zero ===')
emit('CLAIM_B5 MOVIMM_STORES_TO_4_GLOBALS=%d  (literal reading of the claim)' % b5_imm)
emit('CLAIM_B5 MOV_STORES_TO_4_GLOBALS_ANY_SOURCE=%d' % b5_store)
emit('CLAIM_B5 MOV_LOADS_FROM_4_GLOBALS=%d' % b5_loads)
emit('CLAIM_B5 MOV_LINES_REFERENCING_4_GLOBALS_ANY_POSITION=%d EXPECTED=80 MATCH=%d'
     % (b5_anypos, int(b5_num_ok)))
emit('CLAIM_B5 DECOMPOSITION: stores=%d + loads=%d = %d'
     % (b5_store, b5_loads, b5_anypos))
emit('CLAIM_B5 FAKE_0xabfdfc_MOV_TOKENS=%d EXPECTED=0 MATCH=%d'
     % (b5_fake, int(b5_fake == 0)))
from collections import Counter
cnt = Counter(x[2] for x in real_imm)
for g in GLOBALS:
    emit('CLAIM_B5 GLOBAL_0x%s MOVIMM_STORES=%d' % (g, cnt.get(g, 0)))
for (ln, va, g, imm) in real_imm[:6]:
    emit('CLAIM_B5 WRITE corpus_line=%d va=0x%08x [0x%s]=%s' % (ln, va, g, imm))
emit('CLAIM_B5 LABEL_DEFECT=%d (80 reproduces only as any-position mov lines: '
     '%d of them are register stores and %d are loads, not immediate writes)'
     % (int(not b5_as_stated), b5_store - b5_imm, b5_loads))
emit('CLAIM_B5_as_stated %s' % ('PASS' if b5_as_stated else 'REFUTED'))
emit('CLAIM_B5_under_cardB_convention %s' % ('PASS' if b5_num_ok else 'REFUTED'))
emit('CLAIM_B5_fake_global %s' % ('PASS' if b5_fake_ok else 'REFUTED'))
emit('CLAIM_B5 %s' % ('PASS' if (b5 and b5_as_stated) else 'PASS_WITH_LABEL_DEFECT'))
emit('')

# ---- self-tests
st = []
st.append(('POS_CORPUS_FIRST_LINE',
           special.get(0x4012ef) is not None and stats['lines'] > 0,
           'corpus parsed; 0x4012ef line=%s' % (special.get(0x4012ef, ('-',))[0],)))
first_ok = False
with open(COR_PATH, 'rb') as f:
    l1 = f.readline().rstrip(b'\n').split(b'\t')
    if len(l1) >= 4 and int(l1[0], 16) == 0x401000 and l1[2] == b'push':
        pb = pe_bytes(0x401000, len(l1[1]) // 2)
        first_ok = (pb.hex() == l1[1].decode('latin-1'))
st.append(('POS_FIRST_INSN_PE_BYTEMATCH', first_ok,
           'line1 va=0x401000 push; PE bytes equal corpus hex=%d' % int(first_ok)))
st.append(('POS_SAMPLED_PE_BYTEMATCH',
           sampling['checked'] > 0 and sampling['ok'] == sampling['checked'],
           'sampled every %d lines: checked=%d ok=%d bad=%s'
           % (SAMPLE_EVERY, sampling['checked'], sampling['ok'], sampling['bad'])))
e_neg = [x for x in edges.get(0x5d7e51, [])]
st.append(('NEG_EDGE_ONE_OFF_TARGET', len(e_neg) == 0,
           'edges to 0x5d7e51 (target+1) = %d (matcher is exact, not substring)' % len(e_neg)))
st.append(('NEG_FAKE_VA_ABSENT', len(faKE_va_lines) == 0 and fake_dw_aligned == 0,
           '0x12345678 corpus lines=%d aligned PE dwords=%d any-offset=%s'
           % (len(faKE_va_lines), fake_dw_aligned, fake_any)))
st.append(('NEG_FAKE_GLOBAL_ABSENT',
           abs_indir.get(0xabfdfc, 0) == 0 and len(fake_mov) == 0,
           '0xabfdfc indirect operands=%d mov writes=%d'
           % (abs_indir.get(0xabfdfc, 0), len(fake_mov))))
st.append(('POS_OUTSIDE_SLOT_OFFSET_NONZERO',
           ind_call_by_off.get(0xf0, 0) == 27,
           'offset 0xf0 indirect calls=%d (proves extractor sees calls outside 0x0..0x5c)'
           % ind_call_by_off.get(0xf0, 0)))
st.append(('POS_CORPUS_VA_MONOTONIC', stats['nonmono'] == 0,
           'non-monotonic VA lines=%d' % stats['nonmono']))
st.append(('POS_LF_ONLY_INPUT', stats['crlf'] == 0, 'CRLF lines in corpus=%d' % stats['crlf']))

emit('=== SELF-TESTS (independent of card text) ===')
for name, ok, note in st:
    emit('SELFTEST %s %s %s' % (name, 'PASS' if ok else 'FAIL', note))
emit('SELFTEST_SUMMARY=%d/%d PASS' % (sum(1 for _, ok, _ in st if ok), len(st)))
emit('')

# ---- verdict summary
verdicts = [('A1', a1), ('A2', a2), ('A3', a3), ('A4', a4), ('A5', a5),
            ('B1', b1), ('B2', b2), ('B3', b3), ('B4', b4), ('B5', b5)]
verdict_labels = {'B5': 'PASS (numeric) / LABEL_DEFECT (claim text says '
                        '"mov-immediate writes"; 80 = 60 stores incl. 43 register '
                        'stores + 20 loads; immediate stores = 17)'}
emit('=== VERDICTS ===')
for cid, ok in verdicts:
    lab = verdict_labels.get(cid)
    if lab and ok:
        emit('CLAIM_%s %s' % (cid, lab))
    else:
        emit('CLAIM_%s %s' % (cid, 'PASS' if ok else 'REFUTED'))
emit('VERDICT_SUMMARY pass=%d refuted=%d total=%d'
     % (sum(1 for _, ok in verdicts if ok), sum(1 for _, ok in verdicts if not ok), len(verdicts)))
emit('')
emit('=== MINIMAL RECOMPUTE COMMANDS (each one-shot) ===')
emit('sha256sum ra2bench/gamemd.exe _r281_lead/insn.tsv; wc -l _r281_lead/insn.tsv')
emit("rg -c '^4012ef\\t' _r281_lead/insn.tsv")
emit("rg -n '^5c1530\\t' _r281_lead/insn.tsv")
emit("rg -n '^7ac571\\t' _r281_lead/insn.tsv")
emit("rg -c '\\tcall\\tdword ptr \\[(eax|ebp|ebx|ecx|edi|edx|esi|esp)\\]$' _r281_lead/insn.tsv")
emit("rg -c '\\tcall\\t0x5d7590$' _r281_lead/insn.tsv; rg -c '\\tcall\\t0x5d7e50$' _r281_lead/insn.tsv")
emit("rg -c '205b5d00' _r281_lead/insn.tsv; rg -c '005d5b20' _r281_lead/insn.tsv")
emit("rg -c $'\\t(call|jmp)\\tdword ptr \\[0xabfda[04]\\]|\\t(call|jmp)\\tdword ptr \\[0xabfdb[04]\\]' _r281_lead/insn.tsv  # B2: 0 indirect operands")
emit("rg -c $'\\tmov\\tdword ptr \\[0xabfda[04]\\], 0x|\\tmov\\tdword ptr \\[0xabfdb[04]\\], 0x' _r281_lead/insn.tsv  # B5: 17 immediate stores")
emit("rg -c $'\\tmov\\t.*dword ptr \\[0xabfda[04]\\]|\\tmov\\t.*dword ptr \\[0xabfdb[04]\\]' _r281_lead/insn.tsv  # B5: 80 any-position")
emit("sed -n '666092,666115p' _r281_lead/insn.tsv   # body 0x5d7e50, 24 insns")
emit("sed -n '665507,665530p' _r281_lead/insn.tsv   # body 0x5d7590, 24 insns")

text = '\n'.join(out) + '\n'
sys.stdout.write(text)
os.makedirs(OUT_DIR, exist_ok=True)
with open(os.path.join(OUT_DIR, 'audit.txt'), 'w', encoding='utf-8', newline='\n') as fh:
    fh.write(text)
print('WROTE %s/audit.txt' % OUT_DIR)
print('DONE')
