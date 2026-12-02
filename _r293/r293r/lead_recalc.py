#!/usr/bin/env python3
# Lead independent recalc for R293R Card A and Card B.
from pathlib import Path
import struct, hashlib, json, re
from pefile import PE

P = Path('/home/t628/projects/ra2-campaign-forge')
EXE = P / 'ra2bench/gamemd.exe'
data = EXE.read_bytes()
pe = PE(str(EXE))
base = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData), s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]

def raw(va, n):
    rva = va - base
    for v, vs, p, rs in secs:
        if v <= rva < v + min(vs, rs):
            return data[p + rva - v:p + rva - v + n]
    return b''

rows = []
for line in (P / '_r281_lead/insn.tsv').open():
    s = line.rstrip('\n').split('\t')
    rows.append((int(s[0], 16), bytes.fromhex(s[1]), s[2], s[3] if len(s) > 3 else ''))
idx = {r[0]: i for i, r in enumerate(rows)}
sym = json.load((P / 'out/reverse/symbols.json').open())
C = []

def ok(name, cond):
    C.append((name, bool(cond)))

# shared integrity
ok('sha', hashlib.sha256(data).hexdigest() == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
ok('rows', len(rows) == 1392706)
ok('ascending', all(rows[i][0] < rows[i + 1][0] for i in range(len(rows) - 1)))
ok('classes', len(sym['classes']) == 988)

# Card A: ctor boundary and path
ok('A_prev_ret', rows[idx[0x5d86cb] - 1][0] == 0x5d86c8 and rows[idx[0x5d86cb] - 1][2] == 'ret')
ok('A_nop_pad', all(rows[idx[0x5d86cb] + i][1] == b'\x90' for i in range(5)))
ok('A_entry_bytes', raw(0x5d86d0, 4) == rows[idx[0x5d86d0]][1] == bytes.fromhex('8b442404'))
fr = next(r[0] for r in rows[idx[0x5d86d0]:] if r[2] == 'ret')
ok('A_first_ret', fr == 0x5d872a)
body = [r for r in rows[idx[0x5d86d0]:idx[0x5d872a] + 1]]
ok('A_body_count', len(body) == 27)
ok('A_rawmatch', all(raw(a, len(b)) == b for a, b, m, o in body))
ok('A_store20', raw(0x5d8713, 6) == bytes.fromhex('c70620ed7e00'))
ok('A_store40', raw(0x5d86eb, 6) == bytes.fromhex('c70640ed7e00'))
ok('A_je', rows[idx[0x5d86f1]][1] == bytes.fromhex('7420') and rows[idx[0x5d86f1]][3] == '0x5d8713')
ok('A_jmp', rows[idx[0x5d86fe]][1] == bytes.fromhex('eb13'))
ok('A_shl2', rows[idx[0x5d8700]][1] == bytes.fromhex('c1e002'))
ok('A_push_eax', rows[idx[0x5d8703]][1] == b'\x50')
ok('A_call_alloc', raw(0x5d8704, 5) == rows[idx[0x5d8704]][1] == bytes.fromhex('e80e071f00') and rows[idx[0x5d8704]][3] == '0x7c8e17')
ok('A_add_esp4', rows[idx[0x5d8709]][1] == bytes.fromhex('83c404'))
calls = [hex(a) for a, b, m, o in rows if m == 'call' and o.strip().lower() == '0x5d86d0']
jmps = [hex(a) for a, b, m, o in rows if m == 'jmp' and o.strip().lower() == '0x5d86d0']
ok('A_tsv_caller', calls == ['0x5d7d08'])
ok('A_tsv_no_jmp', len(jmps) == 0)
text = pe.sections[0]
buf = data[text.PointerToRawData:text.PointerToRawData + text.SizeOfRawData]
refs = []
for i in range(len(buf) - 4):
    if buf[i] in (0xe8, 0xe9):
        t = base + text.VirtualAddress + i + 5 + struct.unpack('<i', buf[i + 1:i + 5])[0]
        if t == 0x5d86d0:
            refs.append((hex(base + text.VirtualAddress + i), hex(buf[i])))
ok('A_raw_caller', refs == [('0x5d7d08', '0xe8')])
ok('A_caller_bytes', raw(0x5d7d08, 5) == bytes.fromhex('e8c3090000'))
cls20 = [k for k, v in sym['classes'].items() if v.get('vtable_va') == '007EED20']
ok('A_class20', cls20 == ['?$DynamicVectorClass@PAVMultiplayerGameMode@@'])
slots = [f'{struct.unpack("<I", raw(0x7eed20 + 4 * i, 4))[0]:08X}' for i in range(7)]
ok('A_slots', slots == sym['classes'][cls20[0]]['vfuncs'])
ok('A_class40', any(k == '?$VectorClass@PAVMultiplayerGameMode@@' and v.get('vtable_va') == '007EED40' for k, v in sym['classes'].items()))
ok('A_no_call_vtable', not any(m == 'call' and o.strip().lower() in ('0x7eed20', '0x7eed40') for a, b, m, o in rows))
ok('A_no20_ctor', not any(b == bytes.fromhex('c70620ed7e00') for a, b, m, o in rows if 0x5d5b60 <= a < 0x5d5d1d))
ok('A_no20_lazy', not any(b == bytes.fromhex('c70620ed7e00') for a, b, m, o in rows if 0x5d67b0 <= a < 0x5d688d))

# Card B: destructor vptr pattern
for addr, exp in [(0x5d5d59, '8b4e38'), (0x5d5d5c, '3bcb'), (0x5d5d5e, '7406'), (0x5d5d60, '8b11'), (0x5d5d62, '6a01'), (0x5d5d64, 'ff12')]:
    bb = bytes.fromhex(exp)
    ok(f'B_dt_{addr:x}', raw(addr, len(bb)) == bb == rows[idx[addr]][1])
ok('B_branch_target', 0x5d5d5e + 2 + 6 == 0x5d5d66)
ok('B_dt_in_body', idx[0x5d5d20] < idx[0x5d5d59] < idx[0x5d5d64])
for addr, exp in [(0x5d5d40, '8b11'), (0x5d5d42, '6a01'), (0x5d5d44, 'ff12')]:
    bb = bytes.fromhex(exp)
    ok(f'B_loop_{addr:x}', raw(addr, len(bb)) == bb == rows[idx[addr]][1])
ok('B_loop_bound', rows[idx[0x5d5d2f]][1] == bytes.fromhex('8b4618') and rows[idx[0x5d5d32]][1] == bytes.fromhex('3bc3'))
ok('B_loop_term', rows[idx[0x5d5d49]][1] == b'\x47' and rows[idx[0x5d5d4c]][1] == bytes.fromhex('7ce8'))
slots40 = [f'{struct.unpack("<I", raw(0x7eed40 + 4 * i, 4))[0]:08X}' for i in range(7)]
ok('B_slots40', slots40 == sym['classes']['?$VectorClass@PAVMultiplayerGameMode@@']['vfuncs'])
ok('B_slot0_differ', slots[0] != slots40[0])
def cstr(va, n=80):
    b = raw(va, n)
    z = b.find(b'\0')
    return b[:z if z >= 0 else n].decode('ascii', 'replace')
col20 = struct.unpack('<I', raw(0x7eed1c, 4))[0]
td20 = struct.unpack('<I', raw(col20 + 0xc, 4))[0]
col40 = struct.unpack('<I', raw(0x7eed3c, 4))[0]
td40 = struct.unpack('<I', raw(col40 + 0xc, 4))[0]
ok('B_rtti20', cstr(td20 + 0xc) == '?$DynamicVectorClass@PAVMultiplayerGameMode@@@@')
ok('B_rtti40', cstr(td40 + 0xc) == '?$VectorClass@PAVMultiplayerGameMode@@@@')
# pattern census: [reg+0x38] load into dest, then deref dest and indirect call through it
pat38 = re.compile(r'^\s*(\w+),\s*dword ptr \[(eax|ebx|ecx|edx|esi|edi|ebp)\s*\+\s*0x38\]')
found = []
for a, b, m, o in rows:
    mm = pat38.match(o)
    if not mm or m != 'mov':
        continue
    dest = mm.group(1)
    i = idx[a]
    for k in range(i + 1, min(i + 6, len(rows))):
        a2, b2, m2, o2 = rows[k]
        if m2 == 'mov' and re.match(r'^\w+,\s*dword ptr \[' + dest + r'\]$', o2.strip()):
            for k2 in range(k + 1, min(k + 4, len(rows))):
                if rows[k2][2] == 'call' and rows[k2][3].strip().lower().startswith('dword ptr ['):
                    found.append((hex(a), hex(a2), hex(rows[k2][0]), rows[k2][3]))
                    break
            break
ok('B_pattern_count', len(found) >= 2)
ok('B_pattern_dt38', any(x[0] == '0x5d5d59' for x in found))
ok('B_call38_total', sum(1 for r in rows if r[2] == 'call' and '0x38]' in r[3]) == 125)

p = sum(1 for n, v in C if v)
f = len(C) - p
out = [f'LEAD RECALC R293R PASS={p} FAIL={f} TOTAL={len(C)}']
for n, v in C:
    out.append(('PASS ' if v else 'FAIL ') + n)
res = '\n'.join(out) + '\n'
(P / '_r293/r293r/lead_recalc.txt').write_text(res)
print(res)
