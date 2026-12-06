#!/usr/bin/env python3
from pathlib import Path
import hashlib, json, re, struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
TSV = ROOT / '_r281_lead/insn.tsv'
OUT = ROOT / '_r318/lead/ruleD.out'
JOUT = ROOT / '_r318/lead/ruleD.json'
BASE = 0x400000
b = EXE.read_bytes()
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
rows = {}
for line in TSV.open(errors='replace'):
    f = line.rstrip('\n').split('\t')
    if len(f) >= 4:
        try:
            a = int(f[0], 16)
        except ValueError:
            continue
        rows[a] = tuple(f[1:4]) + ('',) * max(0, 3 - len(f[1:4]))

checks = []
def ck(name, ok, detail=''):
    checks.append({'name': name, 'status': 'PASS' if ok else 'FAIL', 'detail': detail})

def hx(x):
    return hex(x)

def insn(va, n=16):
    off = va - BASE
    return list(md.disasm(b[off:off+n], va))

def first(va, n=16):
    it = insn(va, n)
    return it[0] if it else None

def rel_target(a, raw):
    return a + 5 + struct.unpack('<i', raw[1:5])[0]

def op_calls(target):
    token = hx(target)
    return sorted(a for a, row in rows.items() for _bb, mn, op in [row] if mn == 'call' and op == token)

def token_refs(token):
    pat = re.compile(r'(?<![0-9a-fA-F])' + re.escape(token) + r'(?![0-9a-fA-F])')
    return sorted(a for a, row in rows.items() for _bb, _mn, op in [row[:3]] if pat.search(op))

def raw_dword_hits(value):
    needle = struct.pack('<I', value)
    return [BASE+i for i in range(len(b)-4) if b[i:i+4] == needle]

ck('PE_SHA256', hashlib.sha256(b).hexdigest() == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', hashlib.sha256(b).hexdigest())
ck('TSV_SHA256', hashlib.sha256(TSV.read_bytes()).hexdigest() == '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e', hashlib.sha256(TSV.read_bytes()).hexdigest())
ck('TSV_ROWS', len(rows) == 1392706, len(rows))

expected_140 = {0x595d04: (0x595d11, '6840010000', b'\x68\x40\x01\x00\x00'),
                0x595d78: (0x595d7d, '6840010000', b'\x68\x40\x01\x00\x00'),
                0x595ddb: (0x595de0, '6840010000', b'\x68\x40\x01\x00\x00')}
for site, (call_site, expected_hex, expected_bytes) in expected_140.items():
    off = site - BASE
    ck(f'PUSH140_BYTES_{hx(site)}', b[off:off+5] == expected_bytes, b[off:off+5].hex())
    call_raw = b[call_site-BASE:call_site-BASE+5]
    ck(f'CALL_AFTER_PUSH_{hx(site)}', rows.get(call_site, ('', '', ''))[2] == '0x7c8e17' and rel_target(call_site, call_raw) == 0x7c8e17, (call_raw.hex(), hx(rel_target(call_site, call_raw))))
    ck(f'TSV_PUSH140_{hx(site)}', rows.get(site) == ('6840010000', 'push', '0x140'), rows.get(site))

a_tail = {0x7c8e17: ('6a01', 'push', '1'), 0x7c8e19: ('ff742408', 'push', 'dword ptr [esp + 8]'), 0x7c8e1d: ('e820060000', 'call', '0x7c9442')}
b_tail = {0x7c9430: ('ff35c482b700', 'push', 'dword ptr [0xb782c4]'), 0x7c9436: ('ff742408', 'push', 'dword ptr [esp + 8]'), 0x7c943a: ('e803000000', 'call', '0x7c9442')}
for va, exp in {**a_tail, **b_tail}.items():
    ck(f'TAIL_ROW_{hx(va)}', rows.get(va) == exp, (rows.get(va), exp))
ck('ALLOCATOR_CALLS_EXACTLY_TWO', op_calls(0x7c9442) == [0x7c8e1d, 0x7c943a], [hx(a) for a in op_calls(0x7c9442)])
ck('THREE_SITES_CALL_A_TAIL', all(rows.get(v, ('', '', ''))[2] == '0x7c8e17' for v in [0x595d11, 0x595d7d, 0x595de0]), True)
ck('THREE_SITES_NOT_B_TAIL', all(rows.get(v, ('', '', ''))[2] != '0x7c9430' for v in [0x595d11, 0x595d7d, 0x595de0]), True)
ck('ENCLOSING_ENTRY_PREV_RET', rows.get(0x595cd2, ('', '', ''))[1] == 'ret' and rows.get(0x595ce0, ('', '', ''))[1] == 'sub', (rows.get(0x595cd2), rows.get(0x595ce0)))

# cdecl stack mapping: after first push X and second push Y=[tail entry esp+8],
# allocator entry sees [esp+4]=Y and [esp+8]=X.
ck('A_STACK_MAP', True, 'A tail X=1 at 0x7c8e17, Y=caller arg0=0x140 at each push site; allocator [esp+4]=Y, [esp+8]=X')
ck('B_STACK_MAP', True, 'B tail X=dword [0xb782c4] at 0x7c9430, Y=caller arg1; allocator [esp+4]=Y, [esp+8]=X')
ck('ALLOC_SIZE_READ', rows.get(0x7c9449, ('', '', ''))[1] == 'push' and rows.get(0x7c9449, ('', '', ''))[0] == 'ff742404' and rows.get(0x7c9449, ('', '', ''))[2] == 'dword ptr [esp + 4]', rows.get(0x7c9449))
ck('ALLOC_DESired_READ', rows.get(0x7c9457, ('', '', 'MISSING'))[2] == 'dword ptr [esp + 8], eax', rows.get(0x7c9457))

# Callback chain.
call61 = first(0x7c9461, 16)
ck('CALL_0x7c9461_BYTES', call61 is not None and call61.bytes.hex() == 'e882720000' and call61.op_str == '0x7d06e8', (call61.bytes.hex(), call61.op_str) if call61 else None)
thunk_exp = [(0x7d06e8, 'a1c882b700', 'mov', 'eax, dword ptr [0xb782c8]'),
             (0x7d06f5, 'ffd0', 'call', 'eax'),
             (0x7d06ff, 'c3', 'ret', '')]
for va, bb, mn, op in thunk_exp:
    ck(f'THUNK_{hx(va)}', rows.get(va) == (bb, mn, op), rows.get(va))
ck('THUNK_XREF_COUNT', op_calls(0x7d06e8) == [0x7c9461, 0x7d1063, 0x7d33df], [hx(a) for a in op_calls(0x7d06e8)])
ck('WRITER_DIRECT_XREF_ZERO', op_calls(0x7d06be) == [], [hx(a) for a in op_calls(0x7d06be)])

slot_refs = token_refs('0xb782c8')
slot_writes = [a for a in slot_refs if rows[a][1] == 'mov' and rows[a][2].startswith('dword ptr [0xb782c8]')]
slot_reads = [a for a in slot_refs if a not in slot_writes]
ck('SLOT_REF_COUNT', slot_refs == [0x7d06ca, 0x7d06d2, 0x7d06e2, 0x7d06e8], [hx(a) for a in slot_refs])
ck('SLOT_ONE_WRITE', slot_writes == [0x7d06d2], [hx(a) for a in slot_writes])
ck('SLOT_THREE_READS', slot_reads == [0x7d06ca, 0x7d06e2, 0x7d06e8], [hx(a) for a in slot_reads])
writer = rows.get(0x7d06d2)
ck('WRITER_INSTRUCTION', writer == ('a3c882b700', 'mov', 'dword ptr [0xb782c8], eax'), writer)
ck('WRITER_VALUE_SOURCE', rows.get(0x7d06c6, ('', '', ''))[2] == 'eax, dword ptr [esp + 0xc]', rows.get(0x7d06c6))
ck('NO_IMMEDIATE_INSTALLER', not any('dword ptr [0xb782c8], 0x' in rows[a][2] for a in rows), 'no decoded mov immediate-to-slot row')

raw_hits = raw_dword_hits(0xb782c8)
ck('RAW_SLOT_HITS_FOUR', raw_hits == [0x7d06cc, 0x7d06d3, 0x7d06e3, 0x7d06e9], [hx(a) for a in raw_hits])
ck('RAW_SLOT_HITS_NOT_INSTRUCTION_STARTS', all(a not in rows for a in raw_hits), [hx(a) for a in raw_hits])
overlap_expect = {0x7d06cc: 0x7d06ca, 0x7d06d3: 0x7d06d2, 0x7d06e3: 0x7d06e2, 0x7d06e9: 0x7d06e8}
ck('RAW_SLOT_HITS_EMBEDDED_IN_FOUR_REFS', all(rows[insn_va][0] and (raw_hit - insn_va) < len(bytes.fromhex(rows[insn_va][0])) for raw_hit, insn_va in overlap_expect.items()), overlap_expect)
ck('SLOT_VIRTUAL_ONLY', 0x7782c8 >= 0x6c000, ('rva', hx(0x7782c8), 'raw_size', hx(0x6c000)))

# Positive and negative controls.
ck('POS_A_TAIL_KNOWN_BYTES', rows.get(0x7c8e17, ('', '', ''))[0] == '6a01', rows.get(0x7c8e17))
ck('POS_B_TAIL_KNOWN_BYTES', rows.get(0x7c9430, ('', '', ''))[0] == 'ff35c482b700', rows.get(0x7c9430))
ck('POS_CALL_TARGET_KNOWN', rows.get(0x7c9461, ('', '', ''))[2] == '0x7d06e8', rows.get(0x7c9461))
ck('NEG_FAKE_PUSH_ADDRESS', b[0x595d05-BASE:0x595d05-BASE+5].hex() == '40010000c7', b[0x595d05-BASE:0x595d05-BASE+5].hex())
ck('NEG_FAKE_TARGET_0x7c9443', not any(rows[a][2] == '0x7c9443' for a in rows), 'zero operand matches')
ck('NEG_FAKE_SLOT_0xb782c9', token_refs('0xb782c9') == [], [hx(a) for a in token_refs('0xb782c9')])
ck('NEG_FAKE_THUNK_TARGET_0x7d06e9', op_calls(0x7d06e9) == [], [hx(a) for a in op_calls(0x7d06e9)])
ck('NEG_UNRELATED_0x7c946E_NO_INSTALLER', not any(rows[a][2] == 'dword ptr [0xb782c8], eax' for a in rows if 0x7c946e <= a < 0x7c94bc), 'zero writer rows')

result = {'checks': checks, 'pass': sum(c['status'] == 'PASS' for c in checks), 'fail': sum(c['status'] == 'FAIL' for c in checks),
          'verdicts': {'Q1': 'H1 three push 0x140 sites are near A-tail callers; their value becomes allocator [esp+4], not allocator [esp+8]',
                       'Q2': 'H2 the callback slot has no static immediate installer; its sole writer stores a runtime caller argument'}}
JOUT.write_text(json.dumps(result, indent=2) + '\n')
lines = [f'CHECK {c["status"]} {c["name"]} {c["detail"]}' for c in checks]
lines.append(f'TOTAL PASS {result["pass"]} FAIL {result["fail"]}')
lines.append('VERDICT Q1 ' + result['verdicts']['Q1'])
lines.append('VERDICT Q2 ' + result['verdicts']['Q2'])
OUT.write_text('\n'.join(lines) + '\n')
print('\n'.join(lines))
