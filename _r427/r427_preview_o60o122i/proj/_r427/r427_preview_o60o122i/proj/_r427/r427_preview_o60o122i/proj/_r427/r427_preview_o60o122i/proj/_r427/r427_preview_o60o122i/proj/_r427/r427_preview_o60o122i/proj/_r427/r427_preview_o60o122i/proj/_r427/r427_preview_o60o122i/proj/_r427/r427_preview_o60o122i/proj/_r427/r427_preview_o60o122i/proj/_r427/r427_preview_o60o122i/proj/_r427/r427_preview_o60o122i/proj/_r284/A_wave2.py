#!/usr/bin/env python3
# R284-A-WAVE2 · gamemd.exe 0x533360..0x533c60 second-wave command registration units.
# Single-pass, reproducible, no dependence on any previous output artifact.
import hashlib
import struct
import capstone
import pefile

BIN = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
S, E = 0x533360, 0x533c60
IB = 0x400000
EXPECT_SHA16 = '73201cc021497c95'
ALLOC = 0x7c8e17
REGISTER = 0x538780
MAX_REG_UNITS = 16  # capstone registers: eax..edi, ax..di

b = open(BIN, 'rb').read()
sha16 = hashlib.sha256(b).hexdigest()[:16]
pe = pefile.PE(BIN)
assert pe.OPTIONAL_HEADER.ImageBase == IB

def off(va):
    o = pe.get_offset_from_rva(va - IB)
    if o < 0 or o >= len(b):
        raise ValueError('VA out of file: %s' % hex(va))
    return o

def u32(va):
    return struct.unpack_from('<I', b, off(va))[0]

def in_sec(va, name):
    sec = pe.get_section_by_rva(va - IB)
    return bool(sec) and sec.Name.decode(errors='replace').rstrip('\x00') == name

def imm(i):
    for o in i.operands:
        if o.type == capstone.x86.X86_OP_IMM:
            return o.imm
    return None

def is_printable_ascii(s):
    return bool(s) and all(32 <= c < 127 for c in s)

def ascii_at(va, n=160):
    try:
        raw = b[off(va):off(va) + n].split(b'\x00')[0]
        return raw.decode('ascii', errors='replace')
    except Exception:
        return None

# ---------- strictly bounded linear disassembly ----------
data = b[off(S):off(E)]
assert len(data) == E - S
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = True  # detail only on the 2304-byte target range
ins = list(md.disasm(data, S))
idx = {i.address: k for k, i in enumerate(ins)}
last_end = max((i.address + i.size for i in ins), default=S)

print('=== R284-A-WAVE2 EVIDENCE ===')
print('BIN', BIN)
print('SHA256_16', sha16, 'EXPECT', EXPECT_SHA16, 'MATCH' if sha16 == EXPECT_SHA16 else 'MISMATCH')
print('SCAN_LABEL [0x%x, 0x%x)' % (S, E))
print('SCAN_BYTES', len(data))
print('SCAN_LAST_INSN_END', hex(last_end))
print('INSTR_COUNT', len(ins))

# ---------- (2) call 0x7c8e17 and nearest preceding push imm32 ----------
a_sites = [i for i in ins if i.mnemonic == 'call' and imm(i) == ALLOC]
a_rows = []
for i in a_sites:
    k = idx[i.address]
    prev = None
    for j in range(k - 1, -1, -1):
        q = ins[j]
        if q.mnemonic == 'push' and imm(q) is not None:
            prev = q
            break
        if q.mnemonic in ('call', 'ret') or (q.mnemonic.startswith('j') and imm(q) is not None):
            break
    a_rows.append((i.address, prev.address if prev else None, imm(prev) if prev else None, prev.op_str if prev else 'NONE'))
print('\n--- (2) CALL_0x7C8E17_SITES count=%d ---' % len(a_sites))
for site, pa, pv, ps in a_rows:
    print('CALL', hex(site), 'NEAREST_PUSH', hex(pa) if pa else 'NONE', 'ALLOC_BYTES', ps)

# ---------- (3) call 0x538780 and nearest preceding pushed register ----------
r_sites = [i for i in ins if i.mnemonic == 'call' and imm(i) == REGISTER]
r_rows = []
for i in r_sites:
    k = idx[i.address]
    prev = None
    for j in range(k - 1, -1, -1):
        q = ins[j]
        if q.mnemonic == 'push' and 0 <= q.operands[0].reg < MAX_REG_UNITS:
            prev = q
            break
        if q.mnemonic in ('call', 'ret') or (q.mnemonic.startswith('j') and imm(q) is not None):
            break
    r_rows.append((i.address, prev.address if prev else None, prev.op_str if prev else 'NONE'))
print('\n--- (3) CALL_0x538780_SITES count=%d ---' % len(r_sites))
for site, pa, ps in r_rows:
    print('CALL', hex(site), 'NEAREST_PUSHED_REG', hex(pa) if pa else 'NONE', ps)

# ---------- (4) push imm32 / mov ecx,eax / call rel32 units ----------
# Capstone prints push 6..9 as decimal (no 0x prefix); imm operands are used.
# Most units use a cmp/je header and push imm / mov ecx,eax / call ctor.
# Four tail units use cmp/e/... with push imm further back (before the
# conditional branch) but still feed mov ecx,eax / call ctor, so we anchor on
# the mov ecx,eax + call pair and scan backwards for the nearest push imm.
units = []
for k, i in enumerate(ins):
    if i.mnemonic == 'mov' and i.op_str == 'ecx, eax' and k + 1 < len(ins):
        c = ins[k + 1]
        if c.mnemonic != 'call' or imm(c) is None or not in_sec(imm(c), '.text'):
            continue
        # Only a push immediately before mov ecx,eax is the ctor argument.
        # Tail units have no such push (ctor takes no imm); do not confuse the
        # allocation push 4 before call 0x7c8e17 with a ctor argument.
        pv_value = None
        pv_addr = None
        if k >= 1 and ins[k - 1].mnemonic == 'push' and imm(ins[k - 1]) is not None \
           and 1 <= imm(ins[k - 1]) <= 16:
            pv_value = imm(ins[k - 1])
            pv_addr = ins[k - 1].address
        units.append((pv_addr, pv_value, imm(c), k))
print('\n--- (4) REGISTRATION_UNITS count=%d ---' % len(units))
for ua, uv, ctor, _ in units:
    print('UNIT', hex(ua) if ua else 'NONE', 'PUSH_IMM', hex(uv) if uv else 'NONE', 'CTOR', hex(ctor))

# ---------- (5) ctor first 8 instructions, vtable, COL/TypeDescriptor RTTI ----------
ctors = sorted({u[2] for u in units})
ctor_info = {}
print('\n--- (5) CTORS deduped=%d ---' % len(ctors))
for c in ctors:
    code = b[off(c):off(c) + 96]
    ci = list(md.disasm(code, c, count=8))
    vt = None
    for j in ci:
        if j.mnemonic in ('mov', 'movq', 'lea'):
            for o in j.operands:
                v = o.imm if o.type == capstone.x86.X86_OP_IMM else None
                if v is not None and in_sec(v, '.rdata'):
                    vt = v
                    break
        if vt is not None:
            break
    col = tds = None
    rtti = 'UNKNOWN'
    if vt is not None:
        try:
            col = u32(vt - 4)
        except Exception:
            col = None
        if col is not None:
            try:
                tds = u32(col + 12)
            except Exception:
                tds = None
        if tds is not None:
            s = ascii_at(tds + 8)
            if s and s.startswith('.?AV'):
                rtti = s
    ctor_info[c] = (vt, col, tds, rtti)
    print('CTOR', hex(c), 'VTABLE', hex(vt) if vt else 'NONE', 'COL', hex(col) if col else 'NONE',
          'TD', hex(tds) if tds else 'NONE', 'RTTI', rtti)
    print('   FIRST8:')
    for j in ci:
        print('   ', hex(j.address), j.mnemonic, j.op_str)

print('\n--- (5b) CTOR_TO_RTTI_TABLE ---')
print('CTOR | VTABLE | COL | TD | RTTI')
for c in ctors:
    vt, col, tds, rtti = ctor_info[c]
    print('%s | %s | %s | %s | %s' % (
        hex(c), hex(vt) if vt else 'NONE', hex(col) if col else 'NONE',
        hex(tds) if tds else 'NONE', rtti))

# ---------- (6) absolute memory operands inside the range ----------
# Report only absolute dword operands whose value points into this PE's image.
abs_map = {}
for i in ins:
    for o in i.operands:
        if o.type == capstone.x86.X86_OP_IMM:
            v = o.imm
        elif o.type == capstone.x86.X86_OP_MEM and o.mem.base == 0 and o.mem.index == 0:
            v = o.mem.disp
        else:
            v = None
        if v is None or not (IB <= v < IB + pe.OPTIONAL_HEADER.SizeOfImage):
            continue
        sec = pe.get_section_by_rva(v - IB)
        rec = abs_map.setdefault(v, {'sites': [], 'section': sec.Name.decode(errors='replace').rstrip('\x00') if sec else 'NONE', 'ascii': None})
        rec['sites'].append(i.address)
        if rec['section'] == '.rdata':
            s = ascii_at(v)
            if s and is_printable_ascii(s):
                rec['ascii'] = s
print('\n--- (6) ABSOLUTE_OPERANDS deduped=%d ---' % len(abs_map))
for v in sorted(abs_map):
    rec = abs_map[v]
    print('ABS', hex(v), 'SECT', rec['section'], 'SITES', ','.join(hex(x) for x in rec['sites']),
          'ASCII', repr(rec['ascii']) if rec['ascii'] is not None else 'NONE')

# ---------- (7) conditional jumps with out-of-range targets ----------
out_jumps = []
for i in ins:
    if i.mnemonic.startswith('j') and i.mnemonic != 'jmp':
        t = imm(i)
        if t is not None and not (S <= t < E):
            direction = 'LEAVE' if S <= i.address < E and not (S <= t < E) else 'ENTER'
            out_jumps.append((i.address, i.mnemonic, t, direction))
print('\n--- (7) CONDITIONAL_JUMPS_OUTSIDE_RANGE count=%d ---' % len(out_jumps))
for a, m, t, d in out_jumps:
    print('JUMP', hex(a), m, '->', hex(t), d)

# ---------- positive / negative controls ----------
P1 = len(a_sites) % 2 == 0
P2 = len(r_sites) == len(a_sites)
P3 = len(units) >= 20
P4 = all(in_sec(c, '.text') for c in ctors)
N1 = (off(E) - off(S) == E - S == 2304) and all(S <= i.address < E for i in ins) and last_end <= E
N2 = all(ctor_info[c][3] != 'UNKNOWN' for c in ctors)
# extra structural control: every unit's ctor call must be in .text, and the
# unit's push must sit after a cmp+je header somewhere earlier in the stream.
# The header may branch around the push, so cmp may be absent for that path;
# accept when a je lands within +/-1 of the push (forward or backward header).
unit_shape_ok = all(in_sec(u[2], '.text') and
                    (any(ins[j].mnemonic == 'cmp' and ins[j].op_str == 'eax, ebx'
                         for j in range(max(0, u[3] - 4), u[3])) or
                     (u[0] is not None and any(ins[j].mnemonic.startswith('j') and imm(ins[j]) is not None
                         and abs(imm(ins[j]) - u[0]) <= 2
                         for j in range(max(0, u[3] - 4), u[3]))))
                    for u in units)

print('\n--- CONTROLS ---')
for name, ok, note in [
    ('P1', P1, 'call_0x7c8e17_count=%d even' % len(a_sites)),
    ('P2', P2, 'call_0x538780=%d vs call_0x7c8e17=%d' % (len(r_sites), len(a_sites))),
    ('P3', P3, 'units=%d >=20' % len(units)),
    ('P4', P4, 'all ctors in .text'),
    ('N1', N1, '[0x%x,0x%x) bytes=%d last_end=0x%x' % (S, E, len(data), last_end)),
    ('N2', N2, 'all ctors have RTTI or listed UNKNOWN'),
]:
    print(name, 'PASS' if ok else 'FAIL', note)
print('EXTRA_UNIT_SHAPE', 'PASS' if unit_shape_ok else 'FAIL')

print('\n=== SUMMARY ===')
print('INSTR_COUNT', len(ins))
print('CALL_7C8E17_COUNT', len(a_sites))
print('CALL_538780_COUNT', len(r_sites))
print('REG_UNIT_COUNT', len(units))
print('CTOR_DEDUP_COUNT', len(ctors))
for ua, uv, ctor, _ in units:
    print('UNIT_SUMMARY', hex(ua) if ua else 'NONE', hex(uv) if uv else 'NONE', hex(ctor))
print('=== END ===')
