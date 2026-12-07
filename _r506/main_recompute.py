#!/usr/bin/env python3
# R506 independent recompute of card A and B claims.
# One pass: hashes, anchors/negative controls, exact instruction checks, E8 counts, cross-card consistency.
import os, json, hashlib
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BASE = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(BASE, 'ra2bench/gamemd.exe')
raw = open(EXE, 'rb').read()
pe = pefile.PE(EXE)
ib = pe.OPTIONAL_HEADER.ImageBase
secs = []
for s in pe.sections:
    secs.append({'name': s.Name.decode(errors='replace').rstrip('\0'),
                 'va': ib + s.VirtualAddress, 'vs': s.Misc_VirtualSize,
                 'raw_off': s.PointerToRawData, 'raw_sz': s.SizeOfRawData})

def off(va):
    for s in secs:
        if s['va'] <= va < s['va'] + s['vs']:
            return s['raw_off'] + (va - s['va'])
    raise ValueError(hex(va))

def bytes_at(va, n):
    return raw[off(va):off(va)+n].hex()

A = json.load(open(os.path.join(BASE, '_r506/cardA/evidence.json')))
B = json.load(open(os.path.join(BASE, '_r506/cardB/evidence.json')))
checks = []

def chk(name, got, exp):
    checks.append({'name': name, 'got': got, 'expected': exp, 'ok': got == exp})

# File baseline.
sha = hashlib.sha256(raw).hexdigest()
chk('sha256', sha, '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
chk('size', len(raw), 4825360)
chk('imagebase', hex(ib), '0x400000')
chk('cardA_sha', A['exe']['sha256'], sha)
chk('cardB_sha', B['input']['sha256'], sha)

# Byte anchors.
anchor_spec = {
    0x4aef59: ('e8b99e3100', A),
    0x4aef71: ('e8caf71e00', A),
    0x4aef8b: ('c7460c00000000', A),
    0x4aefaa: ('c7461001000000', A),
    0x4aef92: ('c70604217e00', A),
    0x4aefb6: ('c70670207e00', A),
    0x4af277: ('8b01', A),
    0x4af27b: ('ff10', A),
    0x4af2eb: ('89542414', B),
    0x4af889: ('895c2414', B),
}
for va, (exp, card) in anchor_spec.items():
    chk(f'anchor_{hex(va)}', bytes_at(va, len(exp)//2), exp)
    for d in (1, 2):
        chk(f'wrong_anchor_{hex(va)}+{d}', bytes_at(va+d, len(exp)//2) == exp, False)
chk('deadbeef_whole_file', raw.count(bytes.fromhex('efbeadde')), 0)

# Exact callee bodies with detail (small windows only).
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
def decode_window(va, n):
    code = raw[off(va):off(va)+n]
    return [(i.address, i.mnemonic, i.op_str) for i in md.disasm(code, va)]

bodyA = decode_window(0x69e740, 160)
bodyB = decode_window(0x7c8e17, 14)
chk('bodyA_len', len(bodyA), 55)
chk('bodyA_ret', (0x69e7d5, 'ret', '4') in [(a,m,o) for a,m,o in bodyA], True)
chk('bodyA_eax_def', (0x69e7c8, 'add', 'eax, ecx') in [(a,m,o) for a,m,o in bodyA], True)
chk('bodyB_len', len(bodyB), 6)
chk('bodyB_ret', bodyB[-1], (0x7c8e24, 'ret', ''))
chk('bodyA_first', bodyA[0][:2], (0x69e740, 'sub'))
chk('bodyB_first', bodyB[0][:2], (0x7c8e17, 'push'))
chk('bodyA_e8_calls', sum(1 for _,m,_ in bodyA if m == 'call'), 5)
chk('bodyB_e8_calls', sum(1 for _,m,_ in bodyB if m == 'call'), 1)
chk('bodyB_call_target', [o for _,m,o in bodyB if m=='call'], ['0x7c9442'])

# Callee vtable slot writes absent; caller has two.
chk('callee_A_vtable_writes', A['metrics']['callee_A_vtable_writes'], 0)
chk('callee_B_vtable_writes', A['metrics']['callee_B_vtable_writes'], 0)
chk('caller_vtable_slot0_writes', A['metrics']['caller_vtable_slot0_writes'], 2)
chk('caller_vtable_values', sorted(A['metrics']['caller_vtable_values']), ['0x7e2070', '0x7e2104'])

# Full .text disasm_lite E8 census in 64KB chunks, no whole-section detail.
text_start = ib + 0x1000
text_size = 0x3e0000
text_code = raw[0x1000:0x1000+text_size]
mdlite = Cs(CS_ARCH_X86, CS_MODE_32)
targets = {0x4af2a0: [], 0x4aed70: [], 0x69e740: [], 0x7c8e17: []}
insn_total = 0
for base in range(0, text_size, 65536):
    chunk = text_code[base:base+65536]
    for addr, size, mnemonic, op_str in mdlite.disasm_lite(chunk, text_start + base):
        insn_total += 1
        if mnemonic == 'call' and op_str.startswith('0x'):
            try:
                t = int(op_str, 16)
            except ValueError:
                continue
            if t in targets:
                targets[t].append(addr)
chk('lite_insn_total_nonzero', insn_total > 1000000, True)
chk('e8_4af2a0', len(targets[0x4af2a0]), 13)
chk('e8_4aed70', len(targets[0x4aed70]), 104)
chk('e8_69e740', len(targets[0x69e740]), 13)
chk('cardB_13_sites', sorted(targets[0x4af2a0]), sorted(x['site_int'] for x in B['calls']['target_4af2a0']))
chk('cardA_callee_census_69e740', A['text_census']['0x69e740']['capstone_e8_count'], len(targets[0x69e740]))

# Byte-pattern E8 rel32 confirmation for the 13 sites.
byte_sites = []
for va in targets[0x4af2a0]:
    pos = off(va)
    if raw[pos] == 0xe8:
        rel = int.from_bytes(raw[pos+1:pos+5], 'little', signed=True)
        if text_start <= va + 5 + rel < text_start + text_size and va + 5 + rel == 0x4af2a0:
            byte_sites.append(va)
chk('byte_e8_4af2a0', len(byte_sites), 13)

# Card B def chains and caller-site table.
chk('B_def_edx', B['definitions']['edx_at_0x4af2eb']['defining_insn']['ops'], 'edx, dword ptr [ecx + 0xc]')
chk('B_def_edx_class', B['definitions']['edx_at_0x4af2eb']['class'], 'memory_from_ecx')
chk('B_def_ebx', B['definitions']['ebx_at_0x4af889']['defining_insn']['ops'], 'ebx, dword ptr [esp + 0x10]')
chk('B_def_ebx_class', B['definitions']['ebx_at_0x4af889']['class'], 'stack_or_frame_param')
chk('B_param_counts', B['stats']['parameter_category_counts'], {'ebx_copy': 5, 'stack_param': 8})
chk('B_function_overlap', B['stats']['overlap_function_count'], 1)
ov = B['overlap']['details'][0]
chk('B_overlap_func', ov['function_entry'], '0x4b6c30')
chk('B_overlap_4af2a0_sites', len(ov['sites_4af2a0']), 4)
chk('B_overlap_4aed70_sites', len(ov['sites_4aed70']), 5)
chk('B_overlap_vtable_writes', len(ov['vtable_writes']), 14)

# Card A field/vcall chain.
chk('A_field_0xc', any(f['addr'] == '0x4aef8b' and 'esi + 0xc' in f['text'] for f in A['field_writes']), True)
chk('A_field_0x10', any(f['addr'] == '0x4aefaa' and 'esi + 0x10' in f['text'] for f in A['field_writes']), True)
chk('A_vcall_bytes', A['vcall_0x4af277']['bytes'], '8b01')
chk('A_vcall_follow', [x['bytes'] for x in A['vcall_0x4af277']['following'][:3]], ['8b01', '6a01', 'ff10'])
chk('A_reachable_vtable_sites', A['metrics']['reachable_vtable_sites'], 2)

# Cross-card consistency of slot 0x14 writers.
chk('A_slot14_writes', A['metrics']['slot14_write_count'], 4)
chk('B_slot14_writes_function_count', B['stats']['esp14_writes_4af2a0'] + B['stats']['esp14_writes_4af800'], 4)

# Local positive/negative controls from cards.
chk('A_positive_pass', A['self_tests']['positive_pass'], True)
chk('A_negative_pass', A['self_tests']['negative_pass'], True)
chk('B_negative_all_zero', B['controls']['negative']['negative_control_all_zero'], True)
chk('B_pos_count', B['controls']['positive']['positive_control_count'], 5)

out = {
    'round': 506,
    'sha256': sha,
    'checks': checks,
    'pass': sum(1 for c in checks if c['ok']),
    'total': len(checks),
    'all_pass': all(c['ok'] for c in checks),
    'notes': {
        'insn_total_lite': insn_total,
        'e8_targets': {hex(k): len(v) for k,v in targets.items()},
        'bodyA_len': len(bodyA), 'bodyB_len': len(bodyB),
    },
}
json.dump(out, open(os.path.join(BASE, '_r506/main_recompute.json'), 'w'), indent=2)
for c in checks:
    if not c['ok']:
        print('FAIL', c['name'], 'got=', c['got'], 'exp=', c['expected'])
print('RESULT', out['pass'], '/', out['total'], 'ALL_PASS' if out['all_pass'] else 'HAS_FAIL')
