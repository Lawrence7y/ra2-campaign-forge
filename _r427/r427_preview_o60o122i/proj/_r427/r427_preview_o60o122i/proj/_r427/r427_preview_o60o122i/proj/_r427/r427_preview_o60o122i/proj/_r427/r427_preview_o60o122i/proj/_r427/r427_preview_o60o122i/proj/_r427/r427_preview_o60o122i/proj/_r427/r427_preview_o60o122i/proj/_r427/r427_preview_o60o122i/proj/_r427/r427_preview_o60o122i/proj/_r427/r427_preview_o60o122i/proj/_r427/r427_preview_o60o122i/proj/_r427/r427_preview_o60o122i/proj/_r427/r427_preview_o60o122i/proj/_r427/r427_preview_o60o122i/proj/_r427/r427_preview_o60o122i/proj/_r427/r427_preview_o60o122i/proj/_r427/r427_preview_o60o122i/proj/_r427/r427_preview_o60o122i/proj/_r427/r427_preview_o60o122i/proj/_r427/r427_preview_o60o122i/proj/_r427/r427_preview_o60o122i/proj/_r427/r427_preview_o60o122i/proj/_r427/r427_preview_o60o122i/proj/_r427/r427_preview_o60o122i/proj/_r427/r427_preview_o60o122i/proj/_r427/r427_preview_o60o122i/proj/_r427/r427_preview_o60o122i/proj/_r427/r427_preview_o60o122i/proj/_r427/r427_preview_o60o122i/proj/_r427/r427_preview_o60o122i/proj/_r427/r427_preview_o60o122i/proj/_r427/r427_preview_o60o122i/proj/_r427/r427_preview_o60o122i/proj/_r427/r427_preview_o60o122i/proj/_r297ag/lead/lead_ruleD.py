from pathlib import Path
import hashlib, csv, struct, bisect
import pefile
import capstone

root = Path('/home/t628/projects/ra2-campaign-forge')
exe = root / 'ra2bench/gamemd.exe'
tsv = root / '_r281_lead/insn.tsv'
data = exe.read_bytes()
pe = pefile.PE(str(exe), fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData), s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]

def off(va):
    rva = va - ib
    for v, vs, pr, rs in secs:
        if v <= rva < v + vs:
            return pr + rva - v
    raise ValueError(hex(va))

rows = []
with tsv.open('r', encoding='utf-8', errors='replace', newline='') as f:
    for parts in csv.reader(f, delimiter='\t'):
        if len(parts) >= 4:
            try:
                rows.append((int(parts[0], 16), bytes.fromhex(parts[1]), parts[2], parts[3]))
            except (ValueError, TypeError):
                raise AssertionError('bad TSV row')
rows.sort(key=lambda x: x[0])
addrs = [x[0] for x in rows]
assert len(addrs) == len(set(addrs)) == 1392706

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = True

def dec(va):
    i = bisect.bisect_left(addrs, va)
    assert i < len(rows) and rows[i][0] == va
    a, b = rows[i][0], rows[i][1]
    ins = next(md.disasm(data[off(a):off(a) + len(b)], a))
    return a, b.hex(), ins.mnemonic, ins.op_str

def body(start, ends):
    s = bisect.bisect_left(addrs, start)
    e = bisect.bisect_left(addrs, ends)
    return rows[s:e]

checks = []
def chk(name, observed, expected):
    checks.append((observed == expected, name, observed, expected))

chk('exe_sha', hashlib.sha256(data).hexdigest(), '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
chk('tsv_sha', hashlib.sha256(tsv.read_bytes()).hexdigest(), '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
chk('tsv_rows', len(rows), 1392706)
chk('image_base', hex(ib), '0x400000')
md_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
pc = list(md_lite.disasm(bytes.fromhex('e8f1600000'), 0x40100a))
chk('positive_control', (pc[0].mnemonic, pc[0].op_str), ('call', '0x407100'))
chk('negative_control', data[off(0x6d024e)], 0x8b)

# Exact decoded E8/E9 edges: raw rel32 must agree with TSV operand.
e8e9 = 0
full = 0
mismatch = 0
edges_5be9b0 = []
edges_5be9a5 = []
for a, b, mnem, op in rows:
    if not b or b[0] not in (0xe8, 0xe9):
        continue
    e8e9 += 1
    if len(b) < 5:
        mismatch += 1
        continue
    full += 1
    rel = struct.unpack('<i', b[1:5])[0]
    target = a + len(b) + rel
    if op.strip().lower() != hex(target):
        mismatch += 1
        continue
    if target == 0x5be9b0:
        edges_5be9b0.append((hex(a), b.hex(), op))
    if target == 0x5be9a5:
        edges_5be9a5.append((hex(a), b.hex(), op))
chk('e8e9_rows', e8e9, 71545)
chk('full_rel32_rows', full, 71538)
chk('rel32_mismatches', mismatch, 24)
chk('edges_0x5be9b0', edges_5be9b0, [('0x5be0a8', 'e803090000', '0x5be9b0')])
chk('edges_0x5be9a5', edges_5be9a5, [])

# 0x6a4f20 body and in-place object initialization.
callee = body(0x6a4f20, 0x6a4fed)
chk('callee_6a4f20_rows', len(callee), 61)
chk('callee_6a4f20_anchor_pre', data[off(0x6a4f10)], 0xc3)
chk('callee_6a4f20_anchor_post', data[off(0x6a4fed):off(0x6a4fed) + 3].hex(), 'c20400')
for va, exp in [
    (0x6a4f20, ('mov', 'eax, dword ptr [esp + 4]')),
    (0x6a4f28, ('mov', 'edi, ecx')),
    (0x6a4f8e, ('mov', 'dword ptr [edi + 0x1520], eax')),
    (0x6a4f9a, ('mov', 'dword ptr [edi], 0x7eff54')),
    (0x6a4fe1, ('mov', 'dword ptr [edi], 0x7f3058')),
    (0x6a4fe7, ('mov', 'eax, edi')),
]:
    got = dec(va)
    chk('decode_' + hex(va), (got[2], got[3]), exp)
direct_calls = [a for a, b, mnem, op in callee if b and b[0] == 0xe8]
ff15 = [a for a, b, mnem, op in callee if b[:2] == b'\xff\x15']
mem_writes = []
for a, b, mnem, op in callee:
    ins = next(md.disasm(data[off(a):off(a) + len(b)], a))
    if mnem.startswith('mov') and ins.operands and ins.operands[0].type == capstone.x86.X86_OP_MEM:
        base = ins.operands[0].mem.base
        reg = ins.reg_name(base) if base else 'none'
        if reg in ('edi', 'esi'):
            mem_writes.append(hex(a))
chk('callee_6a4f20_direct_e8', len(direct_calls), 8)
chk('callee_6a4f20_ff15', len(ff15), 0)
chk('callee_6a4f20_ecx_derived_writes', len(mem_writes), 11)
chk('callee_6a4f20_returns_edi', dec(0x6a4fe7)[3], 'eax, edi')

# Reader bodies, dataflow and callees.
r1 = body(0x6379c0, 0x637a01)
r2 = body(0x637a10, 0x637a9a)
chk('r1_rows', len(r1), 17)
chk('r2_rows', len(r2), 43)
for va, b, mnem, op in r1 + r2:
    if op.strip().lower().endswith('0xac4b80'):
        got = dec(va)
        chk('global_hit_' + hex(va), got[3], 'ecx, dword ptr [0xac4b80]')
chk('reader_0xac4b80_hits', [hex(a) for a, b, mnem, op in r1 + r2 if '0xac4b80' in op.lower()], ['0x6379ec', '0x637a80'])
chk('reader_indirect_mov', [hex(a) for a, b, mnem, op in r1 + r2 if op.strip().lower() == 'edx, dword ptr [ecx]'], ['0x6379f6', '0x637a8a'])
chk('reader_indirect_calls', [hex(a) for a, b, mnem, op in r1 + r2 if op.strip().lower() == 'dword ptr [edx]'], ['0x6379ff', '0x637a92'])
chk('reader_events', [hex(a) for a, b, mnem, op in r1 + r2 if op.strip().lower() in ('0x11c7', '0x11c8')], ['0x6379fa', '0x637a8d'])
chk('reader_writebacks', [hex(a) for a, b, mnem, op in r1 + r2 if '0xac4b80' in op.lower() and 'dword ptr [0xac4b80]' in op.lower() and not op.strip().lower().startswith('ecx,')], [])
for va, exp in [
    (0x6379dc, ('mov', 'ecx, dword ptr [eax + 0x1d4]')),
    (0x637a2c, ('lea', 'ecx, [esp + 0x14]')),
    (0x637a38, ('mov', 'ecx, 0x1b')),
    (0x637a6a, ('mov', 'ecx, dword ptr [eax + 0x1e0]')),
]:
    got = dec(va)
    chk('precall_' + hex(va), (got[2], got[3]), exp)
chk('precall_sites', [hex(a) for a, b, mnem, op in r1 + r2 if b and b[0] == 0xe8],
    ['0x6379e7', '0x637a30', '0x637a48', '0x637a7b'])

passed = sum(1 for x in checks if x[0])
for ok, name, obs, exp in checks:
    print(('PASS' if ok else 'FAIL'), name, 'observed=', repr(obs), 'expected=', repr(exp))
print('SUMMARY', passed, '/', len(checks), 'PASS')
print('VERDICT', 'ALL_RULE_D_PASS' if passed == len(checks) else 'RULE_D_FAILURE')
print('VERDICTS H2_exact_caller_but_in_place_initializer H2_message_preparation_unresolved_semantic_label')
