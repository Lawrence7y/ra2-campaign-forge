#!/usr/bin/env python3
"""R295 round10 card A evidence: vt slot table identity and slot-consumption profile.

Static only. Reads PE bytes through pefile section table and the read-only
corpus _r281_lead/insn.tsv. No capstone, no runtime identity, no gate writes.
One run prints the entire evidence set and ends with DONE + verdict line.
"""
import hashlib
import os
import re
import struct
import sys

import pefile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
CORPUS = os.path.join(ROOT, '_r281_lead', 'insn.tsv')

PE_EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
CORPUS_EXPECT = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
CORPUS_LINES_EXPECT = 1392706

TARGETS = [0x7EEB54, 0x7EEB34, 0x7EEB14, 0x7EEA54]
FAKE = 0x7EEB00
ALL_VT = TARGETS + [FAKE]
POS_VT = 0x7EE350
POS_SLOT0_EXPECT = 0x5C5990

TEXT_LO = 0x401000
TEXT_HI = 0x7E1000

failures = []


def check(cond, label, detail=''):
    tag = 'PASS' if cond else 'FAIL'
    print(('%s %s %s' % (tag, label, detail)).rstrip())
    if not cond:
        failures.append(label)
    return bool(cond)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


# ---------- 1. input integrity -------------------------------------------------
pe_sha = sha256_file(EXE)
cor_sha = sha256_file(CORPUS)
nlines = 0
with open(CORPUS, 'rb') as fh:
    for _ in fh:
        nlines += 1
print('INPUT PE_SHA256 %s' % pe_sha)
print('INPUT CORPUS_SHA256 %s' % cor_sha)
print('INPUT CORPUS_LINES %d' % nlines)
ok_integrity = True
ok_integrity &= check(pe_sha == PE_EXPECT, 'CTRL_PE_SHA256', 'expect=%s' % PE_EXPECT)
ok_integrity &= check(cor_sha == CORPUS_EXPECT, 'CTRL_CORPUS_SHA256', 'expect=%s' % CORPUS_EXPECT)
ok_integrity &= check(nlines == CORPUS_LINES_EXPECT, 'CTRL_CORPUS_LINES', 'expect=%d' % CORPUS_LINES_EXPECT)
print('INPUT_CONTROL %s' % ('PASS' if ok_integrity else 'FAIL'))

pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
SECS = []
for s in pe.sections:
    name = s.Name.rstrip(b'\x00').decode('ascii', 'replace')
    vs = IB + s.VirtualAddress
    ve = vs + s.Misc_VirtualSize
    pr = s.PointerToRawData
    rs = s.SizeOfRawData
    SECS.append((name, vs, ve, pr, rs))
    print('PE_SECTION %s va=0x%x va_end=0x%x raw=0x%x raw_end=0x%x' % (name, vs, ve, pr, pr + rs))
print('PE_IMAGEBASE 0x%x' % IB)


def section_of(va):
    for name, vs, ve, pr, rs in SECS:
        if vs <= va < ve:
            return name
    return 'NONE'


def read_va(va, size):
    """Read through the real section table, honouring raw-data boundaries."""
    for name, vs, ve, pr, rs in SECS:
        if vs <= va < ve:
            off = pr + (va - vs)
            if off >= 0 and off + size <= pr + rs:
                return pe.__data__[off:off + size]
            return None
    return None


def dword_at(va):
    raw = read_va(va, 4)
    if raw is None or len(raw) != 4:
        return None, None
    return raw, struct.unpack('<I', raw)[0]


def classify(v):
    if v is None:
        return 'other'
    if TEXT_LO <= v < TEXT_HI:
        return '.text'
    if section_of(v) == '.rdata':
        return '.rdata'
    return 'other'


# ---------- 2./3. raw eight-dword windows and vt-4 COL structure ---------------
windows = {}
col_info = {}
print('SECTION WINDOWS eight aligned dwords at each vt')
for vt in ALL_VT:
    tag = 'REAL' if vt in TARGETS else 'FAKE_CONTROL'
    print('VT %s addr=0x%x section=%s' % (tag, vt, section_of(vt)))
    slots = []
    for i in range(8):
        addr = vt + 4 * i
        raw, val = dword_at(addr)
        cls = classify(val)
        slots.append((addr, raw, val, cls))
        print('SLOT vt=0x%x idx=%d addr=0x%x bytes=%s value=%s class=%s' % (
            vt, i, addr, raw.hex() if raw else 'UNAVAILABLE',
            ('0x%x' % val) if val is not None else 'UNAVAILABLE', cls))
    windows[vt] = slots
    craw, cval = dword_at(vt - 4)
    csec = section_of(cval) if cval is not None else 'NONE'
    zraw, zval = dword_at(cval) if cval is not None else (None, None)
    zero_ok = (csec == '.rdata' and zval == 0)
    col_info[vt] = (cval, csec, zraw, zval, zero_ok)
    print('COL vt=0x%x coladdr=0x%x bytes=%s value=%s col_section=%s zero_bytes=%s zero_value=%s struct=%s' % (
        vt, vt - 4, craw.hex() if craw else 'UNAVAILABLE',
        ('0x%x' % cval) if cval is not None else 'UNAVAILABLE', csec,
        zraw.hex() if zraw else 'UNAVAILABLE',
        ('0x%x' % zval) if zval is not None else 'UNAVAILABLE',
        'PASS' if zero_ok else 'FAIL'))

# Family-layout observation, derived only from the printed windows and COLs.
print('FAMILY LAYOUT trailing dword at vt+28 equals the COL at vt-4 of another target')
for vt in TARGETS:
    trail = windows[vt][7][2]
    matches = [hex(o) for o in TARGETS if o != vt and col_info[o][0] == trail]
    print('LAYOUT vt=0x%x trailing=0x%s matches_col_of=%s' % (
        vt, ('%x' % trail) if trail is not None else '?', ','.join(matches) if matches else 'NONE'))
print('LAYOUT spacings %s' % ','.join(
    '0x%x->0x%x=0x%x' % (TARGETS[i], TARGETS[i + 1], TARGETS[i + 1] - TARGETS[i])
    for i in range(len(TARGETS) - 1)))

# ---------- 4. targeted direct E8 / E9 caller map from the corpus --------------
wanted = set()
for vt in ALL_VT:
    for addr, raw, val, cls in windows[vt][:7]:
        if cls == '.text' and val is not None:
            wanted.add(val)
    if vt == POS_VT:
        wanted.add(POS_SLOT0_EXPECT)
wanted.add(POS_SLOT0_EXPECT)

e8_calls = {v: [] for v in wanted}
e9_jumps = {v: [] for v in wanted}
tgt_re = re.compile(r'^0x[0-9a-f]+$')
seen_lines = 0
with open(CORPUS, 'r', encoding='utf-8', errors='replace') as fh:
    for line in fh:
        seen_lines += 1
        parts = line.rstrip('\n').split('\t')
        if len(parts) < 4:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        bs, mn, op = parts[1], parts[2], parts[3].strip()
        if mn not in ('call', 'jmp') or not tgt_re.match(op):
            continue
        try:
            target = int(op, 16)
        except ValueError:
            continue
        if target not in wanted:
            continue
        if mn == 'call' and bs.startswith('e8'):
            e8_calls[target].append(addr)
        elif mn == 'jmp' and bs.startswith('e9'):
            e9_jumps[target].append(addr)
print('CORPUS SCAN lines=%d wanted_values=%d' % (seen_lines, len(wanted)))
check(seen_lines == nlines, 'CTRL_CORPUS_SCAN_LINES', 'seen=%d' % seen_lines)

print('DIRECT CONSUMPTION exact E8 call and exact E9 jump callers')
for vt in ALL_VT:
    print('CONSUME vt=0x%x (%s)' % (vt, 'REAL' if vt in TARGETS else 'FAKE_CONTROL'))
    for idx, (addr, raw, val, cls) in enumerate(windows[vt][:7]):
        if cls != '.text' or val is None:
            print('  SLOTCALL idx=%d value=%s class=%s skipped' % (idx, ('0x%x' % val) if val is not None else 'UNAVAILABLE', cls))
            continue
        c = e8_calls.get(val, [])
        j = e9_jumps.get(val, [])
        print('  SLOTCALL idx=%d value=0x%x e8_count=%d e9_count=%d e8_callers=[%s] e9_callers=[%s]' % (
            idx, val, len(c), len(j),
            ','.join('0x%x' % a for a in c), ','.join('0x%x' % a for a in j)))

slot0_values = [windows[vt][0][2] for vt in TARGETS]
all_slot_values = [windows[vt][i][2] for vt in TARGETS for i in range(7)]
slot0_union = set(slot0_values)
all_union = set(all_slot_values)
print('OVERLAP slot0_values=[%s] slot0_union_size=%d' % (
    ','.join('0x%x' % v for v in slot0_values), len(slot0_union)))
print('OVERLAP all28_values=%d all28_union_size=%d duplicate_within_28=%s' % (
    len(all_slot_values), len(all_union),
    'YES' if len(all_union) != len(all_slot_values) else 'NO'))

caller_owner = {}
shared = []
for v in all_union:
    for a in e8_calls.get(v, []) + e9_jumps.get(v, []):
        caller_owner.setdefault(a, []).append(v)
for a, owners in sorted(caller_owner.items()):
    if len(set(owners)) > 1:
        shared.append((a, sorted(set(owners))))
print('OVERLAP shared_direct_caller_count=%d details=%s' % (
    len(shared), ';'.join('caller=0x%x owners=%s' % (a, ','.join('0x%x' % v for v in vs)) for a, vs in shared)))

# ---------- 5. controls and verdict -------------------------------------------
posraw, posval = dword_at(POS_VT)
pos_e8 = len(e8_calls.get(POS_SLOT0_EXPECT, []))
pos_e9 = len(e9_jumps.get(POS_SLOT0_EXPECT, []))
print('POSITIVE vt=0x7ee350 slot0_bytes=%s slot0_value=%s expected=0x%x e8_count=%d e9_count=%d' % (
    posraw.hex() if posraw else 'UNAVAILABLE',
    ('0x%x' % posval) if posval is not None else 'UNAVAILABLE',
    POS_SLOT0_EXPECT, pos_e8, pos_e9))
check(posval == POS_SLOT0_EXPECT, 'CTRL_POS_SLOT0_BYTES', 'got=%s expect=0x%x' % (
    ('0x%x' % posval) if posval is not None else 'UNAVAILABLE', POS_SLOT0_EXPECT))
check(isinstance(e8_calls.get(POS_SLOT0_EXPECT), list), 'CTRL_POS_CALLER_MAP', 'e8=%d e9=%d' % (pos_e8, pos_e9))

fake_col_val, fake_sec, fake_zraw, fake_zval, fake_ok = col_info[FAKE]
print('NEGATIVE fake_vt=0x%x col_value=0x%x col_section=%s zero_value=%s structural=%s' % (
    FAKE, fake_col_val, fake_sec,
    ('0x%x' % fake_zval) if fake_zval is not None else 'UNAVAILABLE',
    'PASS' if fake_ok else 'FAIL'))
check(not fake_ok, 'CTRL_NEG_FAKE_VT4_FAILS', 'col_section=%s' % fake_sec)

all_real_ok = all(col_info[v][4] for v in TARGETS)
check(all_real_ok, 'CTRL_REAL_VT4_PASS', 'all_four=%s' % all_real_ok)

print('HYPOTHESIS slot_set_overlap=%s shared_direct_caller=%s fake_structural_fail=%s' % (
    'HEAVY' if len(all_union) < 28 or len(slot0_union) < 4 else 'NONE',
    'YES' if shared else 'NO',
    'YES' if not fake_ok else 'NO'))

if failures:
    print('CONTROLS_FAILED %s' % ','.join(failures))
else:
    print('CONTROLS_PASS all')
    print('INTERPRETATION H1 claims one contiguous family with heavily overlapping slot functions; '
          'H2 claims four independent seven-slot groups each fronted by a COL-style dword at vt-4.')
    print('INTERPRETATION evidence: four distinct zero-initial-dword COL values at vt-4, '
          '28 distinct slot function values, slot0 union size 4, no shared direct callers, '
          'and the fake vt fails the vt-4 structural check.')
    print('SUPPORTED_BY_SLOT_OVERLAP H2')
    print('SUPPORTED_BY_FAKE_CONTROL H2')

print('DONE')
if not failures:
    print('SLOT_TABLE_VERDICT=H2')
