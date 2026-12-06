from pathlib import Path
import hashlib, struct, bisect
import pefile
import capstone

root = Path('/home/t628/projects/ra2-campaign-forge')
exe = root / 'ra2bench/gamemd.exe'
tsv = root / '_r281_lead/insn.tsv'
data = exe.read_bytes()
pe = pefile.PE(str(exe), fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]

def off(va):
    rva = va - ib
    for v, vs, pr, rs in secs:
        if v <= rva < v + max(vs, rs):
            return pr + rva - v
    raise ValueError(hex(va))

rows = []
with tsv.open('rb') as f:
    for ln in f:
        parts = ln.rstrip(b'\n').split(b'\t')
        if len(parts) >= 4:
            rows.append((int(parts[0], 16), bytes.fromhex(parts[1].decode()),
                         parts[2].decode('utf-8', 'replace'), parts[3].decode('utf-8', 'replace')))
rows.sort(key=lambda x: x[0])
addrs = [x[0] for x in rows]
addr_set = set(addrs)
dup = len(addrs) - len(addr_set)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = True

def decode_at(va):
    i = bisect.bisect_left(addrs, va)
    if i >= len(rows) or rows[i][0] != va:
        return None
    a, b, _tsv_mnem, _tsv_op = rows[i]
    ins = next(md.disasm(data[off(a):off(a) + len(b)], a))
    return (a, b.hex(), ins.mnemonic, ins.op_str)

checks = []
def chk(name, observed, expected):
    checks.append((observed == expected, name, observed, expected))

chk('exe_sha', hashlib.sha256(data).hexdigest(),
    '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
chk('tsv_sha', hashlib.sha256(tsv.read_bytes()).hexdigest(),
    '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
chk('tsv_rows', len(rows), 1392706)
chk('tsv_duplicates', dup, 0)
chk('image_base', hex(ib), '0x400000')

md_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
pc = list(md_lite.disasm(bytes.fromhex('e8f1600000'), 0x40100a))
chk('positive_control', (pc[0].mnemonic, pc[0].op_str), ('call', '0x407100'))
chk('negative_control', data[off(0x6d024e)], 0x8b)

hits = []
for a, b, mnem, op in rows:
    if '804bac00' in b.hex() or '0xac4b80' in op.lower():
        hits.append((a, b.hex(), op))
chk('global_hits_n', len(hits), 3)
chk('global_hits', [(hex(a), bh, op) for a, bh, op in hits], [
    ('0x637060', '890d804bac00', 'dword ptr [0xac4b80], ecx'),
    ('0x6379ec', '8b0d804bac00', 'ecx, dword ptr [0xac4b80]'),
    ('0x637a80', '8b0d804bac00', 'ecx, dword ptr [0xac4b80]'),
])

for va, exp in [
    (0x637060, ('mov', 'dword ptr [0xac4b80], ecx')),
    (0x6379ec, ('mov', 'ecx, dword ptr [0xac4b80]')),
    (0x637a80, ('mov', 'ecx, dword ptr [0xac4b80]')),
    (0x6379b4, ('nop', '')),
    (0x637a02, ('nop', '')),
]:
    got = decode_at(va)
    chk('decode_' + hex(va), (got[2], got[3]), exp)

for va, exp in [
    (0x410170, ('mov', 'eax, ecx')),
    (0x4101c0, ('mov', 'eax, ecx')),
    (0x5be9b0, ('mov', 'eax, dword ptr [esp + 4]')),
    (0x5be9b5, ('mov', 'esi, ecx')),
    (0x5be9b8, ('call', '0x6a4f20')),
    (0x6e8000, ('mov', 'edx, dword ptr [esp + 4]')),
    (0x6e8004, ('mov', 'eax, ecx')),
]:
    got = decode_at(va)
    chk('decode_' + hex(va), (got[2], got[3]), exp)

for va, exp in [
    (0x410174, ('mov', 'dword ptr [eax + 8], 0x7e1fbc')),
    (0x4101c2, ('mov', 'dword ptr [eax + 8], 0x7e1fbc')),
    (0x5be9bd, ('mov', 'dword ptr [esi + 0x5518], 0x7e1fbc')),
    (0x5be9c7, ('mov', 'dword ptr [esi], 0x7edfb4')),
    (0x5be9cd, ('mov', 'dword ptr [esi + 0x5518], 0x7edfac')),
    (0x6e8008, ('mov', 'dword ptr [eax + 8], 0x7e1fbc')),
]:
    got = decode_at(va)
    chk('site_' + hex(va), (got[2], got[3]), exp)

VT = {'0x7e1fbc', '0x7edfac', '0x7edfb4'}
bodies = {
    0x410174: (0x410167, 0x4101b6),
    0x4101c2: (0x4101b7, 0x4101eb),
    0x5be9bd: (0x5be9a5, 0x5be9da),
    0x5be9c7: (0x5be9a5, 0x5be9da),
    0x5be9cd: (0x5be9a5, 0x5be9da),
    0x6e8008: (0x6e7ff9, 0x6e80ed),
}
vtsets = {}
for site, (lo, hi) in bodies.items():
    s = set()
    for a, b, mnem, op in rows:
        if lo <= a <= hi:
            opl = op.lower()
            for v in VT:
                if v in opl:
                    s.add(v)
    vtsets[site] = sorted(s)
    exp = sorted(VT) if site in (0x5be9bd, 0x5be9c7, 0x5be9cd) else ['0x7e1fbc']
    chk('vtset_' + hex(site), sorted(s), exp)

chk('all_six_same_three_vtable_set', all(set(v) == VT for v in vtsets.values()), False)

for site, (lo, hi) in [(0x410174, bodies[0x410174]), (0x4101c2, bodies[0x4101c2]), (0x6e8008, bodies[0x6e8008])]:
    later = [(hex(a), op) for a, b, mnem, op in rows
             if lo <= a <= hi and a > site and '[eax + 8]' in op.lower()]
    chk('eax8_overwrite_' + hex(site), bool(later), True)

for hit, (lo, hi) in [(0x6379ec, (0x6379b4, 0x637a01)), (0x637a80, (0x637a02, 0x637a9a))]:
    bad = [(hex(a), op) for a, b, mnem, op in rows
           if lo <= a <= hi and ('0x5518' in op.lower() or any(v in op.lower() for v in VT))]
    chk('no_layout_' + hex(hit), bad, [])

reader_layout = any(
    '0x5518' in op.lower() or any(v in op.lower() for v in VT)
    for hit, (lo, hi) in [(0x6379ec, (0x6379b4, 0x637a01)), (0x637a80, (0x637a02, 0x637a9a))]
    for a, b, mnem, op in rows if lo <= a <= hi)
chk('H1_layout_consumer', reader_layout, False)

entries = {0x410167, 0x4101b7, 0x5be9a5, 0x6e7ff9}
edges = []
for a, b, mnem, op in rows:
    if len(b) >= 5 and b[0] in (0xe8, 0xe9):
        rel = struct.unpack('<i', b[1:5])[0]
        target = a + len(b) + rel
        if target in entries:
            edges.append((hex(a), hex(target)))
chk('direct_edges_into_external_entries', edges, [])

passed = sum(1 for x in checks if x[0])
for ok, name, observed, expected in checks:
    print(('PASS' if ok else 'FAIL'), name, 'observed=', repr(observed), 'expected=', repr(expected))
print('SUMMARY', passed, '/', len(checks), 'PASS')
print('VERDICT', 'ALL_RULE_D_PASS' if passed == len(checks) else 'RULE_D_FAILURE')
print('VTSETS', {hex(k): v for k, v in vtsets.items()})
print('VERDICTS H2_publication_only H2_external_not_one_shared_layout')
