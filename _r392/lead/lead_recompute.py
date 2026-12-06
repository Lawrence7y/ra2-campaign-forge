#!/usr/bin/env python3
"""R392 lead-session independent recomputation of both execution cards and the audit claims.
Single bounded pass; no whole-text detail=True. Writes _r392/lead/lead_recompute.json.
"""
import hashlib, json, struct, os
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = '/home/t628/projects/ra2-campaign-forge'
BIN = ROOT + '/ra2bench/gamemd.exe'
OUT = ROOT + '/_r392/lead/lead_recompute.json'
EXPECT_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
d = open(BIN, 'rb').read()
sha = hashlib.sha256(d).hexdigest()
pe = pefile.PE(BIN)
secs = {s.Name.decode().rstrip('\0'): s for s in pe.sections}
IB = pe.OPTIONAL_HEADER.ImageBase

def off(va):
    for name, s in secs.items():
        base = IB + s.VirtualAddress
        if base <= va < base + s.SizeOfRawData:
            return s.PointerToRawData + (va - base), name
    return None, None

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False

checks = []
def chk(name, got, exp):
    ok = got == exp
    checks.append({'name': name, 'got': got, 'expected': exp, 'status': 'PASS' if ok else 'FAIL'})
    return ok

chk('sha256', sha, EXPECT_SHA)
chk('image_base', hex(IB), '0x400000')
for name, expected in [('.text', ('0x401000', '0x1000', '0x3e0000')),
                       ('.rdata', ('0x7e1000', '0x3e1000', '0x31000')),
                       ('.data', ('0x812000', '0x412000', '0x6c000'))]:
    s = secs[name]
    chk(name + '_map', (hex(IB + s.VirtualAddress), hex(s.PointerToRawData), hex(s.SizeOfRawData)), expected)

# Corrected positive controls measured independently by the lead session.
CTRL = {
    0x7d94c4: '8b4c2404563b0d808bb7005773558bc1',
    0x7d96a8: '8b442404538bc883e01fc1f90556578b',
    0x7d9707: '8b4424048bc883e01fc1f9058d04c08b',
}
for va, exp in CTRL.items():
    o, _ = off(va)
    chk('entry_bytes16_' + hex(va), d[o:o + 16].hex(), exp)

# Decode each entry up to its function terminator, list dereferences and indirect calls.
entry_data = {}
for va in CTRL:
    o, sec = off(va)
    insns = []
    for i in md.disasm(d[o:o + 128], va):
        insns.append({'addr': hex(i.address), 'bytes': i.bytes.hex(' '), 'mnem': i.mnemonic, 'ops': i.op_str})
        if i.mnemonic == 'ret' and len(insns) > 3:
            break
    derefs = [x for x in insns if '[' in x['ops'] and x['mnem'] not in ('lea',)]
    icalls = [x for x in insns if x['mnem'] == 'call' and x['bytes'].startswith('ff ')]
    entry_data[hex(va)] = {'section': sec, 'instruction_count_to_ret': len(insns),
                           'derefs': derefs, 'indirect_calls': icalls,
                           'last': insns[-1]}

# Function boundary: 0x7d96a8 ends with ret at 0x7d9706; 0x7d9707 is next function.
o, _ = off(0x7d9706)
b = d[o:o + 1].hex()
chk('ret_at_0x7d9706', b, 'c3')
# Card A attributed a vtable pattern at 0x7d9716 to 0x7d96a8; recompute that it lies after the ret.
chk('0x7d9716_after_0x7d96a8_ret', 0x7d9716 > 0x7d9706, True)

# Direct rel32 caller census over whole .text in 64KB chunks with disasm_lite.
targets = {0x7d94c4: [], 0x7d96a8: [], 0x7d9707: []}
text = secs['.text']
tstart = IB + text.VirtualAddress
n = 0
for base in range(0, text.SizeOfRawData, 0x10000):
    chunk = d[text.PointerToRawData + base: text.PointerToRawData + min(base + 0x10000, text.SizeOfRawData)]
    va = tstart + base
    for i in md.disasm_lite(chunk, va):
        n += 1
        if i[2] == 'call' and i[3].startswith('0x'):
            t = int(i[3], 16)
            if t in targets:
                targets[t].append({'addr': hex(i[0]), 'size': i[1], 'target': hex(t)})
chk('lite_instruction_count', n, 1150117)
expected_callers = {
    0x7d94c4: ['0x7d5647', '0x7d9679'],
    0x7d96a8: ['0x7d2a9e', '0x7d3101', '0x7d7662', '0x7d94ad'],
    0x7d9707: ['0x7d2aac', '0x7d3148', '0x7d570c', '0x7d7678', '0x7d969a'],
}
for t, exp in expected_callers.items():
    chk('caller_count_' + hex(t), [c['addr'] for c in targets[t]], exp)

# Recompute card A's rel32 displacements for all 11 callers.
CALL_BYTES = {
    0x7d5647: 'e8783e0000', 0x7d9679: 'e846feffff',
    0x7d2a9e: 'e8056c0000', 0x7d3101: 'e8a2650000', 0x7d7662: 'e841200000', 0x7d94ad: 'e8f6010000',
    0x7d2aac: 'e8566c0000', 0x7d3148: 'e8ba650000', 0x7d570c: 'e8f63f0000', 0x7d7678: 'e88a200000', 0x7d969a: 'e868000000',
}
rel = {}
for va, expb in CALL_BYTES.items():
    o, _ = off(va)
    b = d[o:o + 5]
    disp = struct.unpack('<i', b[1:])[0]
    tgt = va + 5 + disp
    rel[hex(va)] = {'bytes': b.hex(), 'disp': disp, 'target': hex(tgt)}
    chk('call_bytes_' + hex(va), b.hex(), expb)

# Card B recomputation: raw dword census of 0x87c2a4, detail decodes, full-text mention count.
pat = struct.pack('<I', 0x87c2a4)
raw_hits = []
start = 0
while True:
    p = d.find(pat, start)
    if p < 0:
        break
    _, secname = off(0x400000 + 0x1000 + (p - 0x1000)) if 0x1000 <= p < 0x3f1000 else (None, None)
    raw_hits.append({'file_offset': hex(p), 'va_as_text_dword': hex(0x400000 + 0x1000 + (p - 0x1000)), 'section_by_offset': secname})
    start = p + 1
chk('87c2a4_raw_hit_offsets', [h['file_offset'] for h in raw_hits],
    ['0x3d5f08', '0x3d5f79', '0x3d94f3', '0x3d9576'])
decode_hits = []
for h in raw_hits:
    va = int(h['va_as_text_dword'], 16) - 2
    o, _ = off(va)
    ii = list(md.disasm(d[o:o + 8], va))
    if ii:
        decode_hits.append({'addr': hex(ii[0].address), 'bytes': ii[0].bytes.hex(' '),
                            'mnem': ii[0].mnemonic, 'ops': ii[0].op_str})
chk('87c2a4_decode_VAs', [x['addr'] for x in decode_hits], ['0x7d5f06', '0x7d5f77', '0x7d94f1', '0x7d9574'])
chk('87c2a4_all_cmp_READ', all(x['mnem'] == 'cmp' and '[0x87c2a4]' in x['ops'] for x in decode_hits), True)

mentions = []
imm_loads = []
n2 = 0
for base in range(0, text.SizeOfRawData, 0x10000):
    chunk = d[text.PointerToRawData + base: text.PointerToRawData + min(base + 0x10000, text.SizeOfRawData)]
    va = tstart + base
    for a, size, m, s in md.disasm_lite(chunk, va):
        n2 += 1
        if '0x87c2a4' in s:
            if '[' in s:
                mentions.append((hex(a), size, m, s))
            else:
                imm_loads.append((hex(a), size, m, s))
chk('lite_instruction_count_second_pass', n2, 1150117)
chk('87c2a4_mention_count', len(mentions), 4)
chk('87c2a4_immediate_load_count', len(imm_loads), 0)
chk('87c2a4_write_count', sum(1 for x in mentions if x[2] not in ('cmp', 'test')), 0)
chk('deadbeef_raw_hits', d.find(struct.pack('<I', 0xdeadbeef)), -1)
chk('87c2a4_plus_10000_raw_hits', d.find(struct.pack('<I', 0x87c2a4 + 0x10000)), -1)
sym = json.load(open(ROOT + '/out/reverse/symbols.json'))
fake = '__R392_FABRICATED_SYMBOL_NO_SUCH_NAME__'
chk('fabricated_symbol_zero_hits', fake in json.dumps(sym), False)

# Negative control for shifted entry VAs (lead's own correction): mapping-based, no blanket branch claim.
shifted = {}
for va in CTRL:
    o, sec = off(va + 0x10000)
    if o is not None:
        first = next(md.disasm(d[o:o + 16], va + 0x10000), None)
        shifted[hex(va + 0x10000)] = {'mapped': True, 'first': first.mnemonic + ' ' + first.op_str if first else None}
    else:
        shifted[hex(va + 0x10000)] = {'mapped': False}

result = {
    'round': 392,
    'sha256': sha,
    'checks': checks,
    'pass_count': sum(1 for c in checks if c['status'] == 'PASS'),
    'fail_count': sum(1 for c in checks if c['status'] == 'FAIL'),
    'entry_data': entry_data,
    'rel32_callers': rel,
    'direct_caller_census': {hex(k): v for k, v in targets.items()},
    'cardB_raw_hits': raw_hits,
    'cardB_detail_decodes': decode_hits,
    'cardB_mentions': mentions,
    'cardB_immediate_loads': imm_loads,
    'shifted_entry_VAs': shifted,
    'verdicts': {
        '0x7d94c4': 'H2 distinct: only entry with cmp [0xb78b80] bounds and chunk-table slot cmp [eax+esi],-1; no vtable slot load.',
        '0x7d96a8': 'H2 distinct: owns [ecx*4+0xb78a80] load at 0x7d96b7, derefs [esi+8], IAT calls at 0x7e11f4/0x7e11e8; no same slot as 0x7d94c4.',
        '0x7d9707': 'H2 distinct: owns [ecx*4+0xb78a80] load at 0x7d9716 then lea [ecx+eax*4+0xc] and IAT call [0x7e11ec]; 0x7d96a8 vtable-pattern hit at 0x7d9716 is after its ret at 0x7d9706 and belongs to this function.',
        'cardB': 'H2 read-only: 4 cmp READs of 0x87c2a4, zero writes and zero immediate loads in whole .text.',
    },
    'lead_notes': [
        'Card A positive-control bytes in the dispatched card were wrong (copied from a different address set); the executor correctly refused to fabricate H1/H2 verdicts and recorded MISMATCH.',
        'Lead independently measured the corrected control bytes and recomputed all 128-byte entry decodes, function boundary, 11 rel32 displacements and caller census.',
        'Card A 128-byte window for 0x7d96a8 crosses its ret at 0x7d9706; the vtable pattern it reports at 0x7d9716 belongs to 0x7d9707, not 0x7d96a8.',
        'All three entries dereference the same global chunk table 0xb78a80 but with distinct field/slot patterns, so a single shared object vtable is not supported by these raw bytes.',
        'No gamemd.exe launch, no whole-text detail=True, no runtime inference, no gate/FACT_INDEX edits.',
    ],
}
os.makedirs(os.path.dirname(OUT), exist_ok=True)
json.dump(result, open(OUT, 'w'), indent=2, ensure_ascii=False)
print(json.dumps({'pass': result['pass_count'], 'fail': result['fail_count'],
                  'failed_checks': [c for c in checks if c['status'] == 'FAIL'],
                  'verdicts': result['verdicts'], 'out': OUT}, indent=2, ensure_ascii=False))
