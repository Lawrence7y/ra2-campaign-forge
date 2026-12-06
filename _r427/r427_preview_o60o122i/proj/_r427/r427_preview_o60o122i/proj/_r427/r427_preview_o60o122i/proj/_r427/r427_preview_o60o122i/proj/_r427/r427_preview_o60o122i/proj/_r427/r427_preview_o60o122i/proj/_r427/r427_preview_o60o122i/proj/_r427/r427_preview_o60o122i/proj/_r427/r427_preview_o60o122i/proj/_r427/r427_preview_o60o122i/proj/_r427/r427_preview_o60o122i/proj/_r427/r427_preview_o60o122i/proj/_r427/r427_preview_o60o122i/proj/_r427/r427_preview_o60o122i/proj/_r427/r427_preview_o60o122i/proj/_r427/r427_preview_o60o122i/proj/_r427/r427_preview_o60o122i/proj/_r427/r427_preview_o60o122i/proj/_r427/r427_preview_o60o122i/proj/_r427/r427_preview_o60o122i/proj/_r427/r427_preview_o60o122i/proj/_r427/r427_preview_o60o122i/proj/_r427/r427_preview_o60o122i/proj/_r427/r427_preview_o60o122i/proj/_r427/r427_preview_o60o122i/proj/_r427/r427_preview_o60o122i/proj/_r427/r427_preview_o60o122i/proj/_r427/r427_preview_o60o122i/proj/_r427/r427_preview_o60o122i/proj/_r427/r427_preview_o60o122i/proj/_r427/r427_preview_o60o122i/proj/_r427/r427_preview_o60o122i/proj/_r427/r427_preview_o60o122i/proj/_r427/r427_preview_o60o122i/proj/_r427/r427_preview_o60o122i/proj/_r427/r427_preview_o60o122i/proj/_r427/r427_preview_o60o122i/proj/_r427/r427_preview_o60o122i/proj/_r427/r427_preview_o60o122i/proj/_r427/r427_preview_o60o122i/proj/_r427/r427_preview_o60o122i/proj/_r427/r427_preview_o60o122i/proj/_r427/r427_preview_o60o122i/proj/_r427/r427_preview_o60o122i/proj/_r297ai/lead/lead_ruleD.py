from pathlib import Path
import hashlib, csv, struct, bisect, re, pefile, capstone

root = Path('/home/t628/projects/ra2-campaign-forge')
exe = root / 'ra2bench/gamemd.exe'
tsv = root / '_r281_lead/insn.tsv'
data = exe.read_bytes()
pe = pefile.PE(str(exe), fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData), s.PointerToRawData, s.SizeOfRawData,
         s.Name.rstrip(b'\0').decode('ascii', 'replace')) for s in pe.sections]

def off(va):
    rva = va - ib
    for v, vs, pr, rs, nm in secs:
        if v <= rva < v + vs:
            o = pr + rva - v
            assert o + 4 <= pr + rs, hex(va)
            return o
    raise KeyError(hex(va))

def va_of_file(i):
    for v, vs, pr, rs, nm in secs:
        if pr <= i < pr + rs:
            return ib + v + i - pr, nm
    return None, None

rows = []
with tsv.open('r', encoding='utf-8', errors='replace', newline='') as f:
    for p in csv.reader(f, delimiter='\t'):
        if len(p) >= 4:
            rows.append((int(p[0], 16), p[1], p[2], p[3]))
rows.sort()
addrs = [x[0] for x in rows]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = False
md_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
checks = []
def chk(name, observed, expected):
    checks.append((observed == expected, name, observed, expected))

def dec(va, n=16):
    o = off(va)
    ins = next(md.disasm(data[o:o + n], va))
    return ins.mnemonic, ins.op_str

def idx(va):
    return bisect.bisect_left(addrs, va)

def body(va):
    i = idx(va)
    assert i < len(rows) and rows[i][0] == va
    s = i
    while s > 0 and rows[s - 1][2] != 'ret':
        s -= 1
    e = i
    while e < len(rows) and rows[e][2] != 'ret':
        e += 1
    return rows[s:e + 1]

def exact_edges(target):
    out = []
    for a, b, m, o in rows:
        if not b.startswith(('e8', 'e9')) or len(b) < 10 or o.strip().lower() != hex(target):
            continue
        rel = struct.unpack('<i', bytes.fromhex(b[2:10]))[0]
        if a + len(b) // 2 + rel == target:
            out.append(a)
    return out

chk('exe_sha', hashlib.sha256(data).hexdigest(), '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
chk('tsv_sha', hashlib.sha256(tsv.read_bytes()).hexdigest(), '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
chk('tsv_rows', len(rows), 1392706)
chk('unique_addrs', len(set(addrs)), 1392706)
chk('image_base', hex(ib), '0x400000')
pc = next(md_lite.disasm(bytes.fromhex('e8f1600000'), 0x40100a))
chk('positive_control', (pc.mnemonic, pc.op_str), ('call', '0x407100'))
chk('negative_control', data[off(0x6d024e)], 0x8b)

# Card A: thin boolean flag wrappers.
for va, imm in [(0x723ea0, 1), (0x723eb0, 0)]:
    b = [r for r in rows if va <= r[0] <= va + 6 and r[0] in (va, va + 2, va + 6)]
    chk(hex(va) + '_body_len', len(b), 3)
    chk(hex(va) + '_body_rows', [x[0] for x in b], [va, va + 2, va + 6])
    chk(hex(va) + '_body_bytes', [x[1] for x in b], ['8b01', 'c6412d0' + str(imm), 'ff6048'])
    chk(hex(va) + '_body_mnem', [x[2] for x in b], ['mov', 'mov', 'jmp'])
    chk(hex(va) + '_body_ops', [x[3] for x in b], ['eax, dword ptr [ecx]', 'byte ptr [ecx + 0x2d], ' + str(imm), 'dword ptr [eax + 0x48]'])
    chk(hex(va) + '_single_write', sum(1 for x in b if x[2] == 'mov' and x[3].startswith('byte ptr')), 1)
    chk(hex(va) + '_direct_calls', sum(1 for x in b if x[1].startswith('e8') or x[1].startswith('e9')), 0)
    chk(hex(va) + '_anchor', data[off(va):off(va) + 8].hex(), ('8b01c6412d01' if imm else '8b01c6412d00') + 'ff60')
    chk(hex(va) + '_decode0', dec(va, 2), ('mov', 'eax, dword ptr [ecx]'))
    chk(hex(va) + '_decode1', dec(va + 2, 4), ('mov', 'byte ptr [ecx + 0x2d], ' + str(imm)))
    chk(hex(va) + '_decode2', dec(va + 6, 4), ('jmp', 'dword ptr [eax + 0x48]'))
chk('thunk_edges_a', len(exact_edges(0x723ea0)), 10)
chk('thunk_edges_b', len(exact_edges(0x723eb0)), 9)
chk('thunk_edges_total', len(exact_edges(0x723ea0)) + len(exact_edges(0x723eb0)), 19)
chk('fake_a_edges', len(exact_edges(0x723ea1)), 0)
chk('fake_b_edges', len(exact_edges(0x723eb1)), 0)
chk('edge_a_from_dispatch', 0x6d17a7 in exact_edges(0x723ea0), True)
chk('edge_b_from_dispatch', 0x6d17e5 in exact_edges(0x723eb0), True)
chk('thunk_token_rows', sum(1 for a, b, m, o in rows if '0x723ea0' in o or '0x723eb0' in o), 19)

# Card B: three vtable slots and the flag field write sites.
tables = [0x7e195c, 0x7edfac, 0x7f108c]
for t in tables:
    h = hex(t)
    oprows = [a for a, b, m, o in rows if h in o.lower()]
    raw = []
    needle = struct.pack('<I', t)
    i = data.find(needle)
    while i >= 0:
        va, sec = va_of_file(i)
        if sec == '.text':
            raw.append(va)
        i = data.find(needle, i + 1)
    chk(h + '_tsv_rows', len(oprows), 4 if t == 0x7e195c else 2 if t == 0x7edfac else 1)
    chk(h + '_raw_hits', len(raw), len(oprows))
    raw_operand = sorted([a + len(rows[idx(a)][1]) // 2 - 4 for a in oprows])
    chk(h + '_raw_eq_tsv', len(raw), len(oprows))
    chk(h + '_raw_operand_delta', sorted(raw), raw_operand)
    chk(h + '_slot0', hex(struct.unpack('<I', data[off(t):off(t) + 4])[0]), '0x6d1770')
    chk(h + '_slot48', hex(struct.unpack('<I', data[off(t + 0x48):off(t + 0x4c)])[0]), '0x6d0a20')
    chk(h + '_fake_tsv_zero', sum(1 for a, b, m, o in rows if hex(t + 1) in o.lower()), 0)
    chk(h + '_fake_raw_zero', data.count(struct.pack('<I', t + 1)), 0)

writes = [(0x40d1bc, 0x7e195c), (0x40d29b, 0x7e195c), (0x5bda68, 0x7e195c),
          (0x5be0b4, 0x7e195c), (0x6922cb, 0x7f108c), (0x6cfe6e, 0x7edfac)]
for a, v in writes:
    rr = rows[idx(a)]
    chk(hex(a) + '_value', hex(v) in rr[3], True)
    chk(hex(a) + '_bytes', rr[1][:2], 'c7')
chk('edfac_installer_site', 0x5be9cd in [x[0] for x in rows] and '0x7edfac' in rows[idx(0x5be9cd)][3], True)

# Exact +0x2d store census and read-back in dispatch body.
stores = [(a, o) for a, b, m, o in rows
          if m == 'mov' and o.lower().startswith('byte ptr') and '+ 0x2d]' in o.lower()
          and ', ' in o and not o.lower().split(', ', 1)[0].startswith('byte ptr [esp')]
groups = {}
for a, o in stores:
    base = re.search(r'\[(\w+)', o).group(1)
    groups.setdefault(base, []).append(a)
chk('store2d_rows', len(stores), 34)
chk('store2d_groups', sorted(groups), ['eax', 'ecx', 'edi', 'edx', 'esi'])
chk('store2d_group_counts', [len(groups[k]) for k in sorted(groups)], [2, 4, 2, 1, 25])
chk('store2d_heap_rows', len(stores), 34)
chk('store2d_all_bodies', len(set(body(a)[0][0] for a, o in stores)), 30)
chk('store2d_thunk_true', 0x723ea2 in [a for a, o in stores] and 0x723eb2 in [a for a, o in stores], True)
chk('fake2e_rows', sum(1 for a, b, m, o in rows if m == 'mov' and o.lower().startswith('byte ptr') and '+ 0x2e]' in o.lower() and not o.lower().split(', ', 1)[0].startswith('byte ptr [esp')), 6)
chk('read_2d_a', rows[idx(0x6d17a0)][3], 'al, byte ptr [ecx + 0x2d]')
chk('read_2d_b', rows[idx(0x6d17de)][3], 'al, byte ptr [ecx + 0x2d]')

# Indirect dispatch anchors: zero direct edges to slot[0] and slot[0x48].
chk('edges_6d1770', len(exact_edges(0x6d1770)), 0)
chk('edges_6d0a20', len(exact_edges(0x6d0a20)), 0)
chk('operands_6d1770', sum(1 for a, b, m, o in rows if '0x6d1770' in o.lower()), 0)
chk('dispatch_anchor', data[off(0x6d1774):off(0x6d1774) + 5].hex(), '3dc7110000')
chk('dispatch_decode', dec(0x6d1774, 5), ('cmp', 'eax, 0x11c7'))
chk('dispatch_call_a', rows[idx(0x6d17a7)][3], '0x723ea0')
chk('dispatch_call_b', rows[idx(0x6d17e5)][3], '0x723eb0')

out = root / '_r297ai/lead/lead_ruleD.txt'
lines = [f'{name}\tOBS={obs}\tEXP={exp}\t' + ('PASS' if ok else 'FAIL') for ok, name, obs, exp in checks]
lines.append(f'TOTAL\t{sum(1 for x in checks if x[0])}/{len(checks)}\t' + ('ALL_PASS' if all(x[0] for x in checks) else 'HAS_FAIL'))
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text('\n'.join(lines) + '\n', encoding='utf-8')
print('\n'.join(lines[-5:]))
print('WROTE', out, 'checks', len(checks))
