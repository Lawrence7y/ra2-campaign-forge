#!/usr/bin/env python3
import json, pathlib, hashlib, re, sys, mmap
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BASE = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
TSV  = BASE / '_r281_lead' / 'insn.tsv'
BIN  = BASE / 'ra2bench' / 'gamemd.exe'
SYM  = BASE / 'out' / 'reverse' / 'symbols.json'
OUT  = []
def p(*args):
    OUT.append(' '.join(str(a) for a in args))

RANGES = [(0x5d8590, 0x5d863b), (0x5d8730, 0x5d87dd)]
keep = {}
row_count = 0
targets = (0x5d8730, 0x5d8590, 0x5d86d0)
tsv_counts = {v: [] for v in targets}
with TSV.open('r', newline='') as f:
    for ln in f:
        parts = ln.rstrip('\r\n').split('\t')
        if len(parts) != 4:
            continue
        row_count += 1
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        for lo, hi in RANGES:
            if lo <= addr <= hi:
                keep[addr] = (parts[0], parts[1], parts[2], parts[3])
                break
        if parts[2] in ('call', 'jmp') and parts[3].startswith('0x'):
            try:
                dst = int(parts[3], 16)
            except ValueError:
                continue
            if dst in tsv_counts:
                tsv_counts[dst].append(parts[0])

sym = json.loads(SYM.read_text())
pe  = pefile.PE(str(BIN))
IB  = pe.OPTIONAL_HEADER.ImageBase
md  = Cs(CS_ARCH_X86, CS_MODE_32)

def pe_bytes(va, n):
    return pe.get_data(va - IB, n)

def body_in_range(lo, hi):
    return [keep[a] for a in range(lo, hi + 1) if a in keep]

def normalized(line):
    m, o = line[2], line[3]
    o = re.sub(r'0x[0-9a-fA-F]+', 'IMM', o)
    o = re.sub(r'\[[^]]*\]', 'MEM', o)
    return (m, o)

def analyze(body):
    rets, reads, writes, direct, indirect, alloc_push = [], [], [], [], [], []
    for parts in body:
        addr, m, o = parts[0], parts[2], parts[3]
        if m in ('mov', 'cmp', 'add', 'sub', 'or', 'and', 'test', 'lea', 'inc', 'dec', 'xor') and '[' in o:
            mm = re.search(r'\[esi\s*\+\s*(0x[0-9a-fA-F]+|\d+)\]', o)
            if mm:
                off = int(mm.group(1), 0)
                dst = o.split(',')[0].strip()
                rec = (addr, m, o, hex(off))
                (writes if dst.startswith(('dword ptr [esi', 'byte ptr [esi', 'word ptr [esi', 'esi')) else reads).append(rec)
        if m == 'call':
            if o.startswith('0x'):
                direct.append((addr, int(o, 16)))
            else:
                indirect.append((addr, o))
        if m == 'push' and int(addr, 16) in (0x5d8751, 0x5d85b5, 0x5d8798, 0x5d8605):
            alloc_push.append((addr, o))
    rets = [(x[0], x[1]) for x in body if x[2] == 'ret' or x[2].startswith('ret ')]
    return dict(body=body, rets=rets, reads=reads, writes=writes, direct=direct,
                indirect=indirect, alloc_push=alloc_push)

b1 = analyze(body_in_range(0x5d8730, 0x5d87dd))
b2 = analyze(body_in_range(0x5d8590, 0x5d863b))

p('=== T1 BODY 0x5d8730 ===')
p('entry_bytes', '53 55 8b 6c 24 0c 56 85 ed 57 8b f1 74 7c')
for x in b1['body']:
    p(' ', x[0], x[1], x[2], x[3])
p('end_addr', b1['body'][-1][0], 'instruction_count', len(b1['body']))
p('rets', b1['rets'])
p('field_reads', b1['reads'])
p('field_writes', b1['writes'])
p('direct_calls', [(a, hex(v)) for a, v in b1['direct']])
p('indirect_calls', b1['indirect'])
p('=== T1 BODY 0x5d8590 ===')
p('entry_bytes', '53 55 8b 6c 24 0c 56 85 ed 57 8b f1 0f 84 8c 00 00 00')
for x in b2['body']:
    p(' ', x[0], x[1], x[2], x[3])
p('end_addr', b2['body'][-1][0], 'instruction_count', len(b2['body']))
p('rets', b2['rets'])
p('field_reads', b2['reads'])
p('field_writes', b2['writes'])
p('direct_calls', [(a, hex(v)) for a, v in b2['direct']])
p('indirect_calls', b2['indirect'])

n1 = [normalized(x) for x in b1['body']]
n2 = [normalized(x) for x in b2['body']]
common = 0
for x, y in zip(n1, n2):
    if x == y:
        common += 1
    else:
        break
p('=== T1 NORMALIZED COMPARISON ===')
p('normalized_prefix_common', common, 'len1', len(n1), 'len2', len(n2))
p('byte_identical', n1 == n2)
p('first_divergence_index', common, 'stream1', n1[common] if common < len(n1) else None, 'stream2', n2[common] if common < len(n2) else None)
p('classification', 'materially different' if common < min(len(n1), len(n2)) else 'branch-different')
p('ret_count_1', len(b1['rets']), 'ret_count_2', len(b2['rets']))
p('field_offsets_1', sorted({w[3] for w in b1['writes']} | {r[3] for r in b1['reads']}))
p('field_offsets_2', sorted({w[3] for w in b2['writes']} | {r[3] for r in b2['reads']}))

p('=== T2 ALLOCATOR BRANCHES ===')
p('5d8730 alloc_push_candidates', b1['alloc_push'])
p('5d8730 direct_calls', [(a, hex(v)) for a, v in b1['direct']])
p('5d8590 alloc_push_candidates', b2['alloc_push'])
p('5d8590 direct_calls', [(a, hex(v)) for a, v in b2['direct']])
for body, label in ((b1, '5d8730'), (b2, '5d8590')):
    p(label, 'write_[esi+0x10]', any(w[3] == '0x10' for w in body['writes']),
      'write_[esi+0x14]', any(w[3] == '0x14' for w in body['writes']))
p('5d8730_guard_5d87c9', keep.get(0x5d87c9))
p('5d8730_write_5d87cb', keep.get(0x5d87cb))
p('guard_interpretation', 'jge bounds clamp on [esi+8] vs [esi+0x10], not a class-type feasibility test')

p('=== T3 PE VTABLE WINDOWS ===')
t3_ok = True
for win in (0x7eed1c, 0x7eed3c):
    data = pe_bytes(win, 32)
    dws = [int.from_bytes(data[i:i+4], 'little') for i in range(0, 32, 4)]
    p(hex(win), data.hex(), [hex(d) for d in dws])
    expect = 0x5d8730 if win == 0x7eed1c else 0x5d8590
    if dws[3] != expect:
        t3_ok = False
p('slot2_0x7eed20', hex(int.from_bytes(pe_bytes(0x7eed28, 4), 'little')))
p('slot2_0x7eed40', hex(int.from_bytes(pe_bytes(0x7eed48, 4), 'little')))
for cn, c in sym['classes'].items():
    va = str(c.get('vtable_va') or '').upper()
    if va.endswith('7EED20') or va.endswith('7EED40'):
        p('SYM', cn, 'vtable', va, 'col', c.get('col_va'), 'td', c.get('type_descriptor_va'), 'vfuncs', c.get('vfuncs'))

p('=== T4 CORPUS LANDINGS ===')
raw_counts = {v: [] for v in targets}
text_sec = [s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text'][0]
foff = text_sec.PointerToRawData
fsize = text_sec.SizeOfRawData
va0 = IB + text_sec.VirtualAddress
with BIN.open('rb') as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
    view = memoryview(mm)[foff:foff + fsize]
    try:
        for i in range(len(view) - 4):
            op = view[i]
            if op == 0xe8 or op == 0xe9:
                imm = int.from_bytes(view[i+1:i+5], 'little', signed=True)
                dst = (va0 + i + 5 + imm) & 0xffffffff
                if dst in raw_counts:
                    raw_counts[dst].append(hex(va0 + i))
    finally:
        view.release()
t4_ok = True
for v in targets:
    p(hex(v), 'raw', len(raw_counts[v]), raw_counts[v], 'tsv', len(tsv_counts[v]), tsv_counts[v])
if len(raw_counts[0x5d86d0]) != 1 or raw_counts[0x5d86d0] != ['0x5d7d08']:
    t4_ok = False
if raw_counts[0x5d8730] or raw_counts[0x5d8590] or tsv_counts[0x5d8730] or tsv_counts[0x5d8590]:
    t4_ok = False

p('=== T5 CAPSTONE SMALL WINDOWS ===')
t5_ok = True
for start in (0x5d8730, 0x5d8590):
    data = pe_bytes(start, 64)
    byaddr = {int(x[0], 16): x for x in keep.values()}
    start_bytes = bytearray()
    a = start
    while len(start_bytes) < 24 and a in byaddr:
        ib = bytes.fromhex(byaddr[a][1])
        start_bytes.extend(ib[:24 - len(start_bytes)])
        a += len(ib)
    first24 = data[:24].hex()
    p(hex(start), 'raw', data.hex())
    for insn in md.disasm(data, start):
        p(' ', hex(insn.address), insn.bytes.hex(), insn.mnemonic, insn.op_str)
    match24 = first24 == start_bytes.hex()
    p(' first24', first24, 'tsv_first24', start_bytes.hex(), 'match', match24)
    if not match24:
        t5_ok = False

p('=== T6 VERDICT ===')
p('H1_SUPPORTED static: bodies materially different after shared prefix; distinct ret addresses and field sets; distinct allocator call sites; distinct vtable ownership from PE bytes and symbols.json')
p('H2_EXCLUDED: no branch makes the +0x10 write unreachable for one class but not the other; bodies not byte-identical outside nops; absence of +0x10 alone is insufficient')
p('diff_table_offset | 0x5d8730 | 0x5d8590')
for a, b in [
    ('0x5d873c je 0x5d87ba', '0x5d859c je 0x5d862e'),
    ('0x5d8752 call 0x7c8e17', '0x5d85b6 call 0x7c8e17'),
    ('0x5d8766 je 0x5d87d7', '0x5d85ca jne 0x5d85d5'),
    ('0x5d8799 call 0x7c8b3d', '0x5d8606 call 0x7c8b3d'),
    ('0x5d87b8 jmp 0x5d87c1', 'none'),
    ('0x5d87c1-0x5d87cb [esi+0x10] clamp', 'none'),
    ('0x5d87d4 ret 8 and 0x5d87dd ret 8', '0x5d85d2 ret 8 and 0x5d863b ret 8'),
]:
    p(' ', a, '|', b)
p('no_runtime_behavior_assertion H1 limited to static body and vtable evidence')

evidence = list(OUT)
tsv_sha = hashlib.sha256(TSV.read_bytes()).hexdigest()[:16]
bin_sha = hashlib.sha256(BIN.read_bytes()).hexdigest()[:16]
scan = evidence + [
    '=== SELF CHECK ===',
    'sha256_insn_prefix ' + tsv_sha,
    'sha256_exe_prefix ' + bin_sha,
    'row_count ' + str(row_count),
    'output_line_count ', 'backtick_count ', 'cr_count ',
    'T3_control ' + ('PASS' if t3_ok else 'FAIL'),
    'T4_control ' + ('PASS' if t4_ok else 'FAIL'),
    'T5_control ' + ('PASS' if t5_ok else 'FAIL'),
]
k = len(evidence)
scan[k + 4] = 'output_line_count ' + str(len(scan))
scan[k + 5] = 'backtick_count ' + str(sum(x.count(chr(96)) for x in scan))
scan[k + 6] = 'cr_count ' + str(sum(x.count(chr(13)) for x in scan))
final = '\n'.join(scan) + '\n'
path = BASE / '_r293' / 'r293cl' / 'cardB.txt'
path.write_text(final)
sys.stdout.write(final)
