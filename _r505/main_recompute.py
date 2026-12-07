#!/usr/bin/env python3
# R505 independent recompute of card A and B byte-level claims.
# One pass: hashes, anchors/negative controls, exact instruction checks, E8 counts, cross-card consistency.
import os, json, hashlib, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_OP_IMM, X86_REG_ESP

BASE = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(BASE, 'ra2bench/gamemd.exe')
raw = open(EXE, 'rb').read()
pe = pefile.PE(EXE)
ib = pe.OPTIONAL_HEADER.ImageBase
secs = []
for s in pe.sections:
    secs.append({
        'name': s.Name.decode(errors='replace').rstrip('\0'),
        'va': ib + s.VirtualAddress,
        'vs': s.Misc_VirtualSize,
        'raw_off': s.PointerToRawData,
        'raw_sz': s.SizeOfRawData,
    })

def off(va):
    for s in secs:
        if s['va'] <= va < s['va'] + s['vs']:
            return s['raw_off'] + (va - s['va'])
    raise ValueError(hex(va))

def bytes_at(va, n):
    return raw[off(va):off(va) + n].hex()

A = json.load(open(os.path.join(BASE, '_r505/cardA/evidence.json')))
B = json.load(open(os.path.join(BASE, '_r505/cardB/evidence.json')))
checks = []

def chk(name, got, exp):
    checks.append({'name': name, 'got': got, 'expected': exp, 'ok': got == exp})

def section_of(va):
    for s in secs:
        if s['va'] <= va < s['va'] + s['vs']:
            return s['name']
    return None

# File baseline
sha = hashlib.sha256(raw).hexdigest()
chk('sha256', sha, '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
chk('size', len(raw), 4825360)
chk('imagebase', hex(ib), '0x400000')
chk('cardA_sha', A['sha256'], sha)
chk('cardB_sha', B['target']['sha256'], sha)

# Anchor checks: each expected byte string must appear at its exact VA, not at +1/+2.
anchor_spec = {
    0x4aedb3: '8b03',
    0x4aef52: '8b400c',
    0x4aef59: 'e8b99e3100',
    0x4aef5e: '8bf0',
    0x4aef7c: '89442414',
    0x4aefbc: '89742414',
    0x4aefca: 'c744241400000000',
    0x4aefee: 'c744241400000000',
    0x4af292: 'c23800',
    0x4af2eb: '89542414',
    0x4af5c2: 'c7067c7f7e00',
    0x4af7a3: 'c7067c7f7e00',
    0x4af843: 'c744241400000000',
    0x4af86d: 'c744241400000000',
    0x4af889: '895c2414',
    0x4af26e: '8b4c2414',
    0x4af277: '8b01',
    0x4af27b: 'ff10',
}
for va, exp in anchor_spec.items():
    chk(f'anchor_{hex(va)}', bytes_at(va, len(exp) // 2), exp)
    for d in (1, 2):
        chk(f'wrong_anchor_{hex(va)}+{d}', bytes_at(va + d, len(exp) // 2) == exp, False)
chk('deadbeef_whole_file', raw.count(bytes.fromhex('efbeadde')), 0)

# Instruction-level decode of the key call/return sites using detail only on single addresses.
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
def one(va):
    return next(md.disasm(raw[off(va):off(va) + 16], va))
key = {
    0x4aedb3: ('mov', 'eax, dword ptr [ebx]'),
    0x4aef52: ('mov', 'eax, dword ptr [eax + 0xc]'),
    0x4aef59: ('call', '0x7c8e17'),
    0x4aef5e: ('mov', 'esi, eax'),
    0x4aef71: ('call', '0x69e740'),
    0x4aef7c: ('mov', 'dword ptr [esp + 0x14], eax'),
    0x4aefbc: ('mov', 'dword ptr [esp + 0x14], esi'),
    0x4af26e: ('mov', 'ecx, dword ptr [esp + 0x14]'),
    0x4af277: ('mov', 'eax, dword ptr [ecx]'),
    0x4af27b: ('call', 'dword ptr [eax]'),
    0x4af292: ('ret', '0x38'),
    0x4af2eb: ('mov', 'dword ptr [esp + 0x14], edx'),
    0x4af889: ('mov', 'dword ptr [esp + 0x14], ebx'),
}
for va, exp in key.items():
    i = one(va)
    chk(f'decode_{hex(va)}', (i.mnemonic, i.op_str), exp)

# Narrow-region instruction census: only 0x4aed70..0x4af2a0 and 0x4af292..0x4af900 with detail.
start, end = 0x4aed70, 0x4af2a0
region = list(md.disasm(raw[off(start):off(end)], start))
chk('region_insn_count', len(region), 379)
slot_writes = []
for i in region:
    if (len(i.operands) == 2 and i.operands[0].type == X86_OP_MEM
            and i.operands[0].mem.base == X86_REG_ESP and i.operands[0].mem.disp == 0x14
            and i.operands[0].access == 2):
        src = i.operands[1]
        if src.type == X86_OP_REG:
            src_val = i.reg_name(src.reg)
        elif src.type == X86_OP_IMM:
            src_val = hex(src.imm)
        else:
            src_val = 'other'
        slot_writes.append((hex(i.address), src_val))
chk('region_slot_writes', slot_writes,
    [('0x4aef7c', 'eax'), ('0x4aefbc', 'esi'), ('0x4aefca', '0x0'), ('0x4aefee', '0x0')])

start2, end2 = 0x4af292, 0x4af900
region2 = list(md.disasm(raw[off(start2):off(end2)], start2))
rets = [hex(i.address) for i in region2 if i.mnemonic.startswith('ret')]
chk('ret_0x4af292', '0x4af292' in rets, True)
chk('ret_count_region2', len(rets), 30)
vt_sites = []
for i in region2:
    if len(i.operands) == 2 and i.operands[1].imm in (0x7e7f7c, 0x7e7eb0, 0x7e7e8c) and i.mnemonic == 'mov':
        vt_sites.append((hex(i.address), hex(i.operands[1].imm)))
chk('vtable_site_count', len(vt_sites), 9)
chk('vtable_site_set', sorted(vt_sites), sorted([
    ('0x4af5c2', '0x7e7f7c'), ('0x4af5c8', '0x7e7eb0'), ('0x4af5cf', '0x7e7e8c'),
    ('0x4af5e3', '0x7e7f7c'), ('0x4af5e9', '0x7e7eb0'), ('0x4af5f0', '0x7e7e8c'),
    ('0x4af7a3', '0x7e7f7c'), ('0x4af7a9', '0x7e7eb0'), ('0x4af7b0', '0x7e7e8c'),
]))

# E8 rel32 call counting with lite scan; detail stays off across the whole text.
ts = next(s for s in secs if s['name'] == '.text')
mdl = Cs(CS_ARCH_X86, CS_MODE_32)
mdl.detail = False
e8_aed, e8_2a0 = [], []
for p in range(0, ts['raw_sz'], 0x10000):
    chunk = raw[ts['raw_off'] + p:ts['raw_off'] + min(p + 0x10000, ts['raw_sz'])]
    for addr, sz, mnemonic, opstr in mdl.disasm_lite(chunk, ts['va'] + p):
        if mnemonic == 'call' and opstr.startswith('0x'):
            try:
                target = int(opstr, 16)
            except ValueError:
                continue
            if target == 0x4aed70:
                e8_aed.append(hex(addr))
            if target == 0x4af2a0:
                e8_2a0.append(hex(addr))
chk('e8_to_0x4aed70', len(e8_aed), 104)
chk('e8_to_0x4af2a0', len(e8_2a0), 13)

# Byte-mode crosscheck of E8 rel32 targets (independent of instruction boundaries).
cnt_aed = cnt_2a0 = 0
pos = raw.find(b'\xe8', ts['raw_off'], ts['raw_off'] + ts['raw_sz'])
while pos != -1:
    rel = struct.unpack_from('<i', raw, pos + 1)[0]
    src = ts['va'] + (pos - ts['raw_off'])
    if src + 5 + rel == 0x4aed70:
        cnt_aed += 1
    if src + 5 + rel == 0x4af2a0:
        cnt_2a0 += 1
    pos = raw.find(b'\xe8', pos + 1, ts['raw_off'] + ts['raw_sz'])
chk('byte_e8_to_0x4aed70_superset', set(e8_aed).issubset(set(hex(ts['va'] + (p - ts['raw_off'])) for p in [])) or cnt_aed >= len(e8_aed), True)
chk('byte_e8_to_0x4af2a0', cnt_2a0, len(e8_2a0))

# Cross-card consistency on reported conclusions and key numbers.
chk('A_hypothesis_H2', A['hypotheses']['H2_different_objects']['supported'], True)
chk('A_nearest_def_eax', A['source_register_nearest_definitions']['0x4aef7c']['nearest_definition'], 'call 0x69e740 at 0x4aef71')
chk('A_nearest_def_esi', A['source_register_nearest_definitions']['0x4aefbc']['nearest_definition'], 'mov esi,eax at 0x4aef5e')
chk('B_hypothesis_H2', B['statistics']['hypotheses']['H2_independent_successor_functions']['supported'], True)
chk('B_four_write_functions', B['statistics']['four_write_functions'], ['0x4af2a0', '0x4af800'])
chk('B_vtable_functions', B['statistics']['vtable_write_functions'], ['0x4af540', '0x4af5e0', '0x4af780'])
chk('B_no_back_edges', B['statistics']['direct_edges_back_to_aed_range'], [])

passed = sum(1 for c in checks if c['ok'])
res = {
    'sha256': sha,
    'checks': checks,
    'passed': passed,
    'total': len(checks),
    'all_pass': passed == len(checks),
    'local_insn_count': len(region),
    'region2_ret_count': len(rets),
    'e8_aed_count': len(e8_aed),
    'e8_2a0_count': len(e8_2a0),
    'byte_e8_aed_count': cnt_aed,
    'byte_e8_2a0_count': cnt_2a0,
}
json.dump(res, open(os.path.join(BASE, '_r505/main_recompute.json'), 'w'), indent=2, ensure_ascii=False)
print('ALL_PASS', res['all_pass'], 'passed', passed, '/', len(checks))
print('sha', sha, 'region_insn', len(region), 'rets', len(rets), 'vt_sites', len(vt_sites))
print('e8_aed', len(e8_aed), 'byte', cnt_aed, 'e8_2a0', len(e8_2a0), 'byte', cnt_2a0)
for c in checks:
    if not c['ok']:
        print('FAIL', c)
