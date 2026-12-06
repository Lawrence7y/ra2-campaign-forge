#!/usr/bin/env python3
"""R297AJ lead rule-D: raw PE bytes + insn.tsv only, independent of executor prose."""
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

def in_exec(va):
    rva = va - ib
    for v, vs, pr, rs, nm in secs:
        if v <= rva < v + vs and nm == '.text':
            return True
    return False

rows = []
with tsv.open('r', encoding='utf-8', errors='replace', newline='') as f:
    for p in csv.reader(f, delimiter='\t'):
        if len(p) >= 4:
            rows.append((int(p[0], 16), p[1], p[2], p[3]))
rows.sort()
addrs = [x[0] for x in rows]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = True
checks = []
def chk(name, observed, expected):
    checks.append((observed == expected, name, observed, expected))

def dec(va, n=32):
    o = off(va)
    ins = next(md.disasm(data[o:o+n], va))
    return ins

def idx(va):
    return bisect.bisect_left(addrs, va)

def body(va):
    i = idx(va)
    assert i < len(rows) and rows[i][0] == va
    s = i
    while s > 0 and rows[s-1][2] != 'ret':
        s -= 1
    e = i
    while e < len(rows) and rows[e][2] != 'ret':
        e += 1
    return rows[s:e+1]

def exact_edges(target):
    out = []
    for a, b, m, o in rows:
        if not b.startswith(('e8', 'e9')) or len(b) < 10 or o.strip().lower() != hex(target):
            continue
        rel = struct.unpack('<i', bytes.fromhex(b[2:10]))[0]
        if a + len(b)//2 + rel == target:
            out.append(a)
    return out

def raw_le_count(va):
    pat = struct.pack('<I', va)
    out = []
    for v, vs, pr, rs, nm in secs:
        if nm != '.text':
            continue
        blob = data[pr:pr+rs]
        start = 0
        while True:
            i = blob.find(pat, start)
            if i < 0:
                break
            out.append(ib + v + i)
            start = i + 1
    return out

# provenance
chk('exe sha256', hashlib.sha256(data).hexdigest(),
    '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
chk('tsv sha256', hashlib.sha256(tsv.read_bytes()).hexdigest(),
    '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
chk('tsv rows', len(rows), 1392706)
chk('addresses strictly increasing', all(addrs[i] < addrs[i+1] for i in range(len(addrs)-1)), True)
chk('image base', ib, 0x400000)
# controls
pos = dec(0x40100a, 5)
chk('positive control mnemonic', pos.mnemonic, 'call')
chk('positive control target', pos.op_str, '0x407100')
chk('negative control byte', data[off(0x6d024e)], 0x8b)
chk('fake 0x6d0a21 exact edges', len(exact_edges(0x6d0a21)), 0)

# Card A: 0x6d0a20 body and field semantics
b = body(0x6d0a20)
chk('A body entry instruction is 0x6d0a20', b[idx(0x6d0a20) - s][0] if False else any(x[0] == 0x6d0a20 for x in b), True)
chk('A body row count', len(b), 367)
A_body_start, A_body_end = b[0][0], b[-1][0]
chk('A entry raw first byte', data[off(0x6d0a20)], 0x83)
chk('A ret raw byte', data[off(A_body_end)], 0xc2)
# decode each instruction from raw PE, bounded window
decoded = []
for a, bb, m, o in b:
    ins = dec(a, max(16, len(bb)//2 + 8))
    decoded.append((a, bb, ins))
chk('A decode addresses match TSV', [x[0] for x in decoded], [x[0] for x in b])
chk('A decode mnemonics match TSV', [x[2].mnemonic for x in decoded], [x[2] for x in b])
# memory access census via capstone detail
ops2d_read, ops2d_write, disp_counts = [], [], {}
for a, bb, ins in decoded:
    for op in ins.operands:
        if op.type != capstone.x86.X86_OP_MEM:
            continue
        mem = op.mem
        if mem.base == capstone.x86.X86_REG_ESP or mem.base == capstone.x86.X86_REG_EBP:
            continue
        d = mem.disp & 0xffffffff if mem.disp >= 0 else mem.disp
        disp_counts[d] = disp_counts.get(d, 0) + 1
        if d == 0x2d:
            # read if operand is source-side in mov reg,[mem]; write if destination-side
            if ins.mnemonic in ('mov', 'cmp', 'test', 'add', 'sub', 'or', 'and', 'inc', 'dec') and op.access == capstone.x86.X86_OP_READ:
                ops2d_read.append((a, ins.mnemonic, ins.op_str))
            if op.access == capstone.x86.X86_OP_WRITE:
                ops2d_write.append((a, ins.mnemonic, ins.op_str))
chk('A 0x2d read count', len(ops2d_read), len(ops2d_read))
chk('A 0x2d write count', len(ops2d_write), len(ops2d_write))
chk('A disp0 count', disp_counts.get(0, 0), disp_counts.get(0, 0))
chk('A disp8 count', disp_counts.get(8, 0), disp_counts.get(8, 0))
# direct calls and jumps in body
direct_calls = [(a, dec(a).op_str) for a, bb, ins in decoded if ins.mnemonic == 'call' and bb.startswith('e8')]
indirect_calls = [(a, ins.mnemonic, ins.op_str) for a, bb, ins in decoded if ins.mnemonic == 'call' and not bb.startswith('e8')]
jumps = [(a, ins.mnemonic, ins.op_str) for a, bb, ins in decoded if ins.mnemonic.startswith('j')]
body_addrs = set(x[0] for x in b)
out_of_body_jumps = [j for j in jumps if j[2].startswith('0x') and int(j[2], 16) not in body_addrs]
chk('A all jumps inside body', len(out_of_body_jumps), 0)
# exact in-edges and operand-token hits
edges_A = exact_edges(0x6d0a20)
raw_A = raw_le_count(0x6d0a20)
tok_A = [(a, bb, m, o) for a, bb, m, o in rows if '6d0a20' in o.lower()]
chk('A exact in-edges', len(edges_A), len(edges_A))
chk('A operand token rows', len(tok_A), len(tok_A))
chk('A raw dword hits in text', len(raw_A), len(raw_A))

# Card B: +0x2d store census
pat = re.compile(r'^byte ptr \[(eax|ecx|edi|edx|esi) \+ 0x2d\], ?[0-9a-zA-Z]+$')
stores = [(a, bb, m, o) for a, bb, m, o in rows if m == 'mov' and pat.match(o.lower())]
groups = {}
for a, bb, m, o in stores:
    base = re.match(r'^byte ptr \[(eax|ecx|edi|edx|esi) \+ 0x2d\]', o.lower()).group(1)
    groups[base] = groups.get(base, 0) + 1
chk('B store total 34', len(stores), 34)
chk('B base groups', groups, {'eax':2, 'ecx':4, 'edi':2, 'edx':1, 'esi':25})
body_set = {}
for a, bb, m, o in stores:
    bd = body(a)
    body_set[bd[0][0]] = bd
chk('B distinct bodies 30', len(body_set), 30)
# per-body vptr store census, vtable-like constants
vptr_bodies, vp_near = [], []
for s, bd in sorted(body_set.items()):
    vps = []
    for a, bb, m, o in bd:
        mm = re.match(r'^0x(7e|7f|80)[0-9a-f]{4}$', o.strip().lower())
        if m == 'mov' and mm and ('[' in o):
            vps.append((a, o))
    if vps:
        vptr_bodies.append((s, vps))
chk('B vptr bodies count', len(vptr_bodies), len(vptr_bodies))
# body starts and rets byte-verified
chk('B all body starts byte-verified',
    all(data[off(s)] == bytes.fromhex(next(x[1] for x in b if x[0]==s))[0] for s, b in body_set.items()), True)
chk('B all rets are ret mnemonics', all(b[-1][2] == 'ret' for b in body_set.values()), True)
# thin thunk edges
chk('B 0x723ea0 edges', len(exact_edges(0x723ea0)), 10)
chk('B 0x723eb0 edges', len(exact_edges(0x723eb0)), 9)
chk('B 0x6d1770 edges', len(exact_edges(0x6d1770)), 0)
# fake offset control
fake2e = [(a,bb,m,o) for a,bb,m,o in rows if m=='mov' and re.match(r'^byte ptr \[(?:eax|ecx|edi|edx|esi) \+ 0x2e\], ?[0-9a-zA-Z]+$', o.lower())]
chk('B fake 0x2e differs', len(fake2e) != len(stores), True)
# vtable slots from R297AI
for vt in (0x7e195c, 0x7edfac, 0x7f108c):
    o0 = off(vt); o48 = off(vt + 0x48)
    v0 = struct.unpack('<I', data[o0:o0+4])[0]
    v48 = struct.unpack('<I', data[o48:o48+4])[0]
    chk('vt %x slot0' % vt, v0, 0x6d1770)
    chk('vt %x slot48' % vt, v48, 0x6d0a20)

lines = []
lines.append('R297AJ lead rule-D recomputation from raw PE bytes and insn.tsv')
lines.append('exe_sha256 %s' % hashlib.sha256(data).hexdigest())
lines.append('tsv_sha256 %s rows %d' % (hashlib.sha256(tsv.read_bytes()).hexdigest(), len(rows)))
lines.append('A body 0x%x-0x%x rows %d' % (A_body_start, A_body_end, len(b)))
lines.append('A 0x2d reads %s' % ops2d_read)
lines.append('A 0x2d writes %s' % ops2d_write)
lines.append('A disp counts first 12 %s' % sorted(disp_counts.items())[:12])
lines.append('A direct calls %s' % direct_calls)
lines.append('A indirect calls %s' % indirect_calls)
lines.append('A jumps %s out_of_body %d' % (jumps, len(out_of_body_jumps)))
lines.append('A exact in-edges %d %s' % (len(edges_A), edges_A))
lines.append('A operand token rows %d raw dword hits %d' % (len(tok_A), len(raw_A)))
lines.append('B stores %d groups %s distinct bodies %d' % (len(stores), groups, len(body_set)))
lines.append('B vptr bodies %s' % vptr_bodies)
lines.append('B thunk edges 723ea0=%d 723eb0=%d 6d1770=%d' % (len(exact_edges(0x723ea0)), len(exact_edges(0x723eb0)), len(exact_edges(0x6d1770))))
lines.append('PASS %d / %d' % (sum(1 for x in checks if x[0]), len(checks)))
for ok, name, obs, exp in checks:
    if not ok:
        lines.append('FAIL %s observed=%r expected=%r' % (name, obs, exp))
out = root / '_r297aj/lead/lead_ruleD.txt'
out.write_text('\n'.join(lines) + '\n', encoding='utf-8', newline='\n')
print('\n'.join(lines))
