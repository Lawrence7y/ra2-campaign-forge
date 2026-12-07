#!/usr/bin/env python3
# R503 main-session targeted verification of card A/B hard claims. No backticks.
import struct, json, hashlib, collections
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
b = open(EXE, 'rb').read()
assert hashlib.sha256(b).hexdigest() == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
lfanew = struct.unpack_from('<I', b, 0x3c)[0]
IB = struct.unpack_from('<I', b, lfanew + 24 + 28)[0]
nsec = struct.unpack_from('<H', b, lfanew + 6)[0]
size_opt = struct.unpack_from('<H', b, lfanew + 20)[0]
secs = {}
for i in range(nsec):
    s = lfanew + 24 + size_opt + i * 40
    name = b[s:s+8].rstrip(b'\0').decode()
    vs, va, rs, ptr = struct.unpack_from('<IIII', b, s + 8)
    secs[name] = (va + IB, vs, rs, ptr)

def va2off(va):
    for name, (sva, vs, rs, ptr) in secs.items():
        if sva <= va < sva + vs:
            return ptr + (va - sva)
    return None

def cb(pat):
    return sum(1 for i in range(len(b) - len(pat) + 1) if b[i:i+len(pat)] == pat)

report = {}
# --- card A byte patterns (include correct fc728800) ---
pats = {
    '0x8872fc_fc728800': 'fc728800', '0x8872fc_wrong_2c738800': '2c738800',
    '0x887300': '00738800', '0x88730c': '0c738800', '0x887310': '10738800',
    '0x88731c': '1c738800', '0x887314': '14738800',
}
report['byte_patterns'] = {k: cb(bytes.fromhex(v)) for k, v in pats.items()}
print('=== byte patterns ===')
for k, v in report['byte_patterns'].items():
    print(k, v)

# --- card A grouped-write site bytes ---
# format: addr -> (slot, expected disp32 pattern somewhere in 12-byte window)
grouped = {
    0x53400d: '10738800', 0x534038: '0c738800', 0x534063: '1c738800',
    0x53408e: 'fc728800', 0x5340b9: '00738800',
    0x560e26: '10738800', 0x560e51: '0c738800', 0x560e7c: 'fc728800',
    0x560ea7: '00738800', 0x560ed2: '1c738800',
    0x6bb90d: None, 0x6bb923: None, 0x6bb939: None, 0x6bb94f: None, 0x6bb965: None,
    0x6d4057: '1c738800', 0x6d405d: 'fc728800', 0x6d4063: '1c738800', 0x6d4069: 'fc728800',
    0x4f436e: '14738800', 0x4f4367: '0c738800', 0x4f4374: '14738800', 0x4f438b: '14738800',
}
print('=== grouped write-site byte anchors ===')
gw = {}
for addr, pat in sorted(grouped.items()):
    o = va2off(addr)
    win = b[o:o+12].hex() if o is not None else None
    ok = None if pat is None else (pat in win)
    gw[hex(addr)] = {'bytes': win, 'expect': pat, 'match': ok}
    print(hex(addr), win, 'expect', pat, 'match', ok)
report['grouped_sites'] = gw

# --- card A host function claims: decode 0x533fd1 / 0x560dd9 / 0x6bb8e5 / 0x6d3d10 prologues ---
print('=== host prologue bytes ===')
hosts = {}
for h in [0x533fd1, 0x560dd9, 0x6bb8e5, 0x6d3d10]:
    o = va2off(h)
    hosts[hex(h)] = b[o:o+16].hex()
    print(hex(h), b[o:o+16].hex())
report['host_prologues'] = hosts

# --- card B: 5 vtable addresses, file offsets, first 8 dwords ---
vtables = [0x7e2104, 0x7e2070, 0x7e7f7c, 0x7e7eb0, 0x7e7e8c]
expect_first = {0x7e2104: 0x4115a0, 0x7e2070: 0x411650, 0x7e7f7c: 0x4af720,
                0x7e7eb0: 0x4b4d90, 0x7e7e8c: 0x4b4dc0}
print('=== vtable first-slot verification ===')
vtab = {}
tva, tvs = secs['.text'][0], secs['.text'][1]
for va in vtables:
    o = va2off(va)
    dwords = [struct.unpack_from('<I', b, o + 4*i)[0] for i in range(8)]
    in_text = sum(1 for d in dwords if tva <= d < tva + tvs)
    ok = dwords[0] == expect_first[va]
    vtab[hex(va)] = {'off': hex(o), 'first8': [hex(x) for x in dwords],
                     'in_text_count': in_text, 'first_match': ok}
    print(hex(va), 'off', hex(o), 'first', hex(dwords[0]), 'expect', hex(expect_first[va]),
          'match', ok, 'in_text', in_text)
report['vtables'] = vtab

# --- card B: vtable write sites (extended region to 0x4af900) ---
write_sites = [0x4aeee3, 0x4aef92, 0x4aeefb, 0x4aefb6,
               0x4af5c2, 0x4af5e3, 0x4af7a3, 0x4af5c8, 0x4af5e9, 0x4af7a9,
               0x4af5cf, 0x4af5f0, 0x4af7b0]
print('=== vtable write-site bytes ===')
md = Cs(CS_ARCH_X86, CS_MODE_32)
vsites = {}
for addr in sorted(write_sites):
    o = va2off(addr)
    win = b[o:o+10].hex()
    d = next(md.disasm(b[o:o+10], addr), None)
    vsites[hex(addr)] = {'bytes': win, 'insn': (d.mnemonic + ' ' + d.op_str) if d else None}
    print(hex(addr), win, (d.mnemonic + ' ' + d.op_str) if d else None)
report['vtable_write_sites'] = vsites

# --- card B: E8 count with R501 convention (skipdata=False) ---
md2 = Cs(CS_ARCH_X86, CS_MODE_32)
tva_t, tvs_t, _, tptr = secs['.text']
e8 = []
for off in range(tptr, tptr + tvs_t, 65536):
    chunk = b[off:min(off+65536, tptr+tvs_t)]
    for (a, sz, m, ops) in md2.disasm_lite(chunk, tva_t + (off - tptr)):
        if m == 'call' and ops.strip().startswith('0x'):
            try:
                if int(ops.strip(), 16) == 0x4aed70:
                    e8.append(a)
            except ValueError:
                pass
report['e8_aed70'] = len(e8)
print('=== E8 0x4aed70 count ===', len(e8), '(expect 104)')

# --- card B: ret imm16 0x38 and vtable-candidate count in extended region ---
print('=== card B anchors ===')
for va, exp in [(0x4af277, '8b01'), (0x4af27b, 'ff10'), (0x4af292, 'c23800')]:
    o = va2off(va)
    got = b[o:o+len(exp)//2].hex()
    print(hex(va), got, exp, got == exp)
report['cardB_anchors'] = {hex(va): b[va2off(va):va2off(va)+len(exp)//2].hex()
                           for va, exp in [(0x4af277,'8b01'),(0x4af27b,'ff10'),(0x4af292,'c23800')]}

# --- negative controls ---
neg = {
    'deadbeef_byte': cb(bytes.fromhex('deadbeef')),
    'slot_wrong_anchors': {p: cb(bytes.fromhex(p)) for p in
        ['fd728800','01738800','0d738800','11738800','1d738800','15738800']},
}
report['negative_controls'] = neg
print('=== negative controls ===')
print('deadbeef', neg['deadbeef_byte'])
for k, v in neg['slot_wrong_anchors'].items():
    print('wrong_anchor', k, v)

# --- verdicts ---
checks = {
    'byte_0x887314_300': report['byte_patterns']['0x887314'] == 300,
    'byte_0x8872fc_31': report['byte_patterns']['0x8872fc_fc728800'] == 31,
    'grouped_sites_all_match': all(v['match'] is not False for v in gw.values()),
    'vtable_first_all_match': all(v['first_match'] for v in vtab.values()),
    'vtable_write_sites_decoded': all(v['insn'] is not None for v in vsites.values()),
    'e8_104': len(e8) == 104,
    'anchors_match': all(report['cardB_anchors'][h] == e for h, e in
        [('0x4af277','8b01'),('0x4af27b','ff10'),('0x4af292','c23800')]),
    'negative_all_zero': neg['deadbeef_byte'] == 0 and all(v == 0 for v in neg['slot_wrong_anchors'].values()),
}
report['checks'] = checks
print('=== CHECKS ===')
for k, v in checks.items():
    print(k, v)
print('ALL_PASS', all(checks.values()))
json.dump(report, open('/home/t628/projects/ra2-campaign-forge/_r503/main_verify_cards.json', 'w'), indent=2)
print('WROTE _r503/main_verify_cards.json')
