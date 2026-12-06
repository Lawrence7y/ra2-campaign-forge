import hashlib
import json
import re
import struct
import sys

TSV = '_r281_lead/insn.tsv'
PE = 'ra2bench/gamemd.exe'
SYM = 'out/reverse/symbols.json'
OUT = '_r323j/cardB/result.txt'
SUM = '_r323j/cardB/SUMMARY_B.md'

EXPECT = {
    TSV: '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    PE: '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    SYM: '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}

STARTS = [
    ('MapSeedClass vfunc2', 0x597760),
    ('MapSeedClass vfunc1', 0x597a30),
    ('MapSeedClass vfunc4', 0x597d60),
    ('MultiplayerBattleTeam vfunc0', 0x5c10d0),
]
START_MAP = dict(STARTS)
ANCHORS = [0x597755, 0x597a2b, 0x597d5a, 0x5c13ca]
FAKE_START = 0x597756
FAKE_GLOBAL = 0x87cb90
VTARGETS = [
    (0x7ed8e4, 'MapSeedClass vtable'),
    (0x7ee258, 'MultiplayerBattleTeam vtable'),
    (0x7ed8e0, 'MapSeedClass vtable object'),
    (0x7ee254, 'MultiplayerBattleTeam vtable object'),
]
VTSET = {v for v, _ in VTARGETS}


def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def is_ret(m):
    return m == 'ret' or m == 'retn' or m.startswith('ret ')


def is_branch(m):
    return m.startswith('j') or m == 'call' or m.startswith('loop')


def hex_operands(o):
    return [int(x, 16) for x in re.findall(r'0x[0-9a-fA-F]+', o)]


def mem_operands(o):
    return re.findall(r'\b(?:byte|word|dword|qword) ptr \[([^\]]+)\]', o)


def parse_mem(mem):
    mm = re.match(r'\s*(eax|ebx|ecx|edx|esi|edi|ebp|esp)\s*(?:([+-])\s*0x([0-9a-fA-F]+))?', mem)
    if not mm:
        return None
    base = mm.group(1)
    sign = mm.group(2)
    val = int(mm.group(3), 16) if mm.group(3) else 0
    if sign == '-':
        val = -val
    return base, val


hashes = {p: sha(p) for p in (TSV, PE, SYM)}
L = []
A = L.append

A('R323J CARD B EVIDENCE')
A('task_id r323j_b')
A('')
A('CORPUS HASHES')
for p in (TSV, PE, SYM):
    A('%s sha256=%s expected=%s %s' % (p, hashes[p], EXPECT[p], 'OK' if hashes[p] == EXPECT[p] else 'MISMATCH'))
sym = json.load(open(SYM))
A('symbols image_base=%s' % sym.get('image_base'))
for name, addr in STARTS:
    vn = name.split()[-1]
    cls = name.split()[0]
    c = sym['classes'].get(cls)
    idx = int(vn.replace('vfunc', '')) - 1
    vf = c['vfuncs'][idx] if c else 'NA'
    A('symbol_map %s start=%08x vfunc_value=%s vtable_va=%s' % (name, addr, vf, c['vtable_va'] if c else 'NA'))
A('')

rows_total = 0
e8e9_total = 0
bodies = {k: [] for k, _ in STARTS}
active = {k: False for k, _ in STARTS}
special = {a: [] for a in ANCHORS + [FAKE_START]}
inbound = {k: [] for k, _ in STARTS}
fake_global_hits = []

with open(TSV, 'r', newline='\n') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) != 4:
            continue
        rows_total += 1
        addr = int(p[0], 16)
        b = bytes.fromhex(p[1])
        m = p[2]
        o = p[3]
        if addr in special and not special[addr]:
            special[addr] = [(b, m, o)]
        for k, s in STARTS:
            if addr == s and not active[k]:
                active[k] = True
            if active[k]:
                bodies[k].append((addr, b, m, o))
                if is_ret(m):
                    active[k] = False
        if len(b) >= 5 and b[0] in (0xe8, 0xe9):
            e8e9_total += 1
            rel = struct.unpack('<i', b[1:5])[0]
            target = (addr + len(b) + rel) & 0xffffffff
            for k, s in STARTS:
                if target == s:
                    inbound[k].append((addr, b, m, o))
        if not is_branch(m):
            for h in hex_operands(o):
                if h == FAKE_GLOBAL:
                    fake_global_hits.append((addr, b, m, o))

A('TSV rows=%d e8e9_scanned=%d' % (rows_total, e8e9_total))
A('')

# PE mapping
import pefile
pe = pefile.PE(PE, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    sections.append((s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))


def pe_bytes(va, n):
    rva = va - image_base
    for sva, vsize, praw, rawsize in sections:
        if sva <= rva < sva + max(vsize, rawsize):
            off = praw + (rva - sva)
            if off + n <= praw + rawsize:
                with open(PE, 'rb') as f:
                    f.seek(off)
                    return f.read(n)
    return None


A('PE image_base=%08x sections=%d' % (image_base, len(sections)))
A('')

body_meta = {}
for name, s in STARTS:
    body = bodies[name]
    if not body:
        A('BODY %s start=%08x REJECT no rows' % (name, s))
        continue
    first = body[0]
    last = body[-1]
    end = last[0]
    span = sum(len(b) for _, b, _, _ in body)
    ok = is_ret(last[2]) and first[0] == s
    A('BODY %s start=%08x end=%08x rows=%d byte_span=%d final_bytes=%s final_mnemonic=%s accepted=%s'
      % (name, first[0], end, len(body), span, last[1].hex(), last[2], 'YES' if ok else 'NO'))
    body_meta[name] = dict(first=first, last=last, end=end, span=span, accepted=ok)
A('')

for name, s in STARTS:
    body = bodies[name]
    A('=== BODY DETAIL %s ===' % name)
    A('-- dword immediate writes to stack/object slots --')
    immwrites = []
    for addr, b, m, o in body:
        if re.match(r'^mov\s+dword ptr \[(?:eax|ebx|ecx|edx|esi|edi|ebp|esp)(?:\s*[+-]\s*0x[0-9a-fA-F]+)?\],\s*0x[0-9a-fA-F]+$', o, re.I):
            immwrites.append((addr, b, m, o))
            A('%08x %s %s %s' % (addr, b.hex(), m, o))
    A('count=%d' % len(immwrites))
    A('-- absolute global references --')
    globs = []
    for addr, b, m, o in body:
        if is_branch(m):
            continue
        for h in hex_operands(o):
            if 0x400000 <= h < 0x80000000:
                globs.append((h, addr, b, m, o))
    for h, addr, b, m, o in globs:
        A('%08x global=%08x %s %s %s' % (addr, h, b.hex(), m, o))
    A('count=%d' % len(globs))
    A('-- direct call targets --')
    dcalls = []
    for addr, b, m, o in body:
        if m == 'call' and len(b) >= 5 and b[0] == 0xe8:
            rel = struct.unpack('<i', b[1:5])[0]
            target = (addr + len(b) + rel) & 0xffffffff
            dcalls.append((target, addr, b, o))
            A('%08x call_bytes=%s target=%08x operand=%s' % (addr, b.hex(), target, o))
    A('count=%d' % len(dcalls))
    A('-- indirect call or jmp sites --')
    ind = []
    for addr, b, m, o in body:
        if (m.startswith('call') or m.startswith('jmp')) and 'ptr [' in o:
            ind.append((addr, b, m, o))
            A('%08x %s %s %s' % (addr, b.hex(), m, o))
    A('count=%d' % len(ind))
    A('-- distinct stack offsets and object offsets --')
    stack = set()
    obj = set()
    for addr, b, m, o in body:
        parts = o.split(',')
        for i, part in enumerate(parts):
            for mem in mem_operands(part):
                pm = parse_mem(mem)
                if not pm:
                    continue
                base, off = pm
                rw = 'W' if i == 0 else 'R'
                if base in ('esp', 'ebp'):
                    stack.add((base, off, rw))
                else:
                    obj.add((base, off, rw))
    A('stack_offsets count=%d %s' % (len(stack), ' '.join('%s%+d:%s' % x for x in sorted(stack))))
    A('object_offsets count=%d %s' % (len(obj), ' '.join('%s%+d:%s' % x for x in sorted(obj))))
    A('distinct_abs_globals count=%d %s' % (len({h for h, *_ in globs}), ' '.join('%08x' % h for h in sorted({h for h, *_ in globs}))))
    A('distinct_direct_calls count=%d %s' % (len({t for t, *_ in dcalls}), ' '.join('%08x' % t for t in sorted({t for t, *_ in dcalls}))))
    A('-- vptr installation test --')
    vhits = 0
    for vt, label in VTARGETS:
        dec = []
        raw = []
        needle = struct.pack('<I', vt)
        for addr, b, m, o in body:
            if vt in hex_operands(o):
                dec.append((addr, b, m, o))
            idx = b.find(needle)
            while idx >= 0:
                raw.append((addr, b, idx, m, o))
                idx = b.find(needle, idx + 1)
        if dec or raw:
            vhits += len(dec) + len(raw)
            A('target=%08x label=%s decoded=%d raw=%d' % (vt, label, len(dec), len(raw)))
            for addr, b, m, o in dec:
                A('  DECODED %08x %s %s %s' % (addr, b.hex(), m, o))
            for addr, b, idx, m, o in raw:
                tag = 'RAW_ONLY' if not any(x[0] == addr for x in dec) else 'RAW'
                A('  %s %08x %s off=%d %s %s' % (tag, addr, b.hex(), idx, m, o))
        else:
            A('target=%08x label=%s decoded=0 raw=0' % (vt, label))
    A('vptr_hit_count=%d' % vhits)
    A('-- inbound exact direct transfers --')
    A('inbound_count=%d' % len(inbound[name]))
    for addr, b, m, o in inbound[name]:
        A('%08x %s %s %s' % (addr, b.hex(), m, o))
    if not inbound[name]:
        A('EMPTY: evidence of virtual-only or unnamed use; not proof of no runtime calls')
    A('')

A('=== PE BYTE CHECKS ===')
cited = matched = mismatched = 0
checks = []
for name, s in STARTS:
    bm = body_meta.get(name)
    if not bm:
        continue
    checks.append(('start', name, s, bm['first'][1]))
    checks.append(('end', name, bm['end'], bm['last'][1]))
for a in ANCHORS:
    if special[a]:
        checks.append(('anchor', 'nearby_anchor', a, special[a][0][0]))
for kind, name, va, expect in checks:
    cited += 1
    got = pe_bytes(va, len(expect))
    if got == expect:
        matched += 1
        A('MATCH %s %s %08x bytes=%s' % (kind, name, va, expect.hex()))
    else:
        mismatched += 1
        A('MISMATCH %s %s %08x expect=%s got=%s' % (kind, name, va, expect.hex(), got.hex() if got else 'NONE'))
A('cited=%d matched=%d mismatched=%d' % (cited, matched, mismatched))
A('')
A('=== NEARBY ANCHORS ===')
for a in ANCHORS:
    b, m, o = special[a][0]
    d = min(abs(a - s) for _, s in STARTS)
    A('anchor=%08x bytes=%s mnemonic=%s operands=%s distance_to_nearest_exact_start=%d' % (a, b.hex(), m, o, d))
A('')

# Controls
ctrl = {}
pa = all((pe_bytes(a, 3) or b'')[:2] == b'\xc2\x04' for a in ANCHORS[:3])
pa = pa and ((pe_bytes(ANCHORS[3], 1) or b'')[:1] == b'\xc3')
pa = pa and all((pe_bytes(s, 1) or b'')[0] not in (0xc3, 0xc2) for _, s in STARTS)
ctrl['positive_A'] = pa
pb = all(body_meta.get(n, {}).get('accepted', False) and is_ret(body_meta[n]['last'][2]) and pe_bytes(body_meta[n]['end'], len(body_meta[n]['last'][1])) == body_meta[n]['last'][1] for n, _ in STARTS)
ctrl['positive_B'] = pb
fake_rows = [1 for n, _ in STARTS for addr, _, _, _ in bodies[n] if addr == FAKE_START]
na = not special[FAKE_START] and not fake_rows and FAKE_START not in START_MAP.values()
ctrl['negative_A'] = na
nb = len(fake_global_hits) == 0
ctrl['negative_B'] = nb
A('=== CONTROLS ===')
for k in ('positive_A', 'positive_B', 'negative_A', 'negative_B'):
    A('%s %s' % (k, 'PASS' if ctrl[k] else 'FAIL'))
A('total_pass=%d total_controls=4' % sum(1 for v in ctrl.values() if v))
A('fake_global %08x decoded_refs=%d' % (FAKE_GLOBAL, len(fake_global_hits)))
A('')

# Verdict
vptr_total = 0
ind_map = {}
for name, s in STARTS:
    needle_hits = 0
    for vt, _ in VTARGETS:
        needle = struct.pack('<I', vt)
        for addr, b, m, o in bodies[name]:
            if vt in hex_operands(o):
                needle_hits += 1
            idx = b.find(needle)
            while idx >= 0:
                needle_hits += 1
                idx = b.find(needle, idx + 1)
    vptr_total += needle_hits
    ind_map[name] = [x for x in bodies[name] if (x[2].startswith('call') or x[2].startswith('jmp')) and 'ptr [' in x[3]]
uniq_field = [n for n in ind_map if len(ind_map[n]) > 0 and sum(1 for m in ind_map if ind_map[m]) == 1]
if vptr_total > 0 or uniq_field:
    verdict = 'H1'
    reason = 'vptr_hits=%d unique_field_indirect_bodies=%s' % (vptr_total, ','.join(uniq_field))
else:
    verdict = 'H2'
    reason = 'vptr_hits=0 field_indirect_counts=%s no stable field-level signature established from static bytes' % ','.join('%s=%d' % (n, len(ind_map[n])) for n, _ in STARTS)
A('=== VERDICT ===')
A('verdict=%s %s' % (verdict, reason))
A('scope: exact-entry bodies only; nearby anchors not promoted to entries; no runtime claims')
A('')

script_hash = sha(__file__)
A('=== FINAL HASHES ===')
A('script sha256=%s' % script_hash)
for p in (TSV, PE, SYM):
    A('%s sha256=%s' % (p, hashes[p]))
draft = '\n'.join(L) + '\n'
BTICK = chr(96)
A('result_cr_count=%d result_backtick_count=%d' % (draft.count('\r'), draft.count(BTICK)))
final = '\n'.join(L) + '\n'
with open(OUT, 'w', newline='\n') as f:
    f.write(final)
summary_lines = [
    'R323J CARD B SUMMARY',
    'task_id r323j_b',
    'verdict %s' % verdict,
    '%s' % reason,
    'controls_pass %d of 4' % sum(1 for v in ctrl.values() if v),
    'script_sha256 %s' % script_hash,
    'tsv_sha256 %s' % hashes[TSV],
    'pe_sha256 %s' % hashes[PE],
    'symbols_sha256 %s' % hashes[SYM],
    'exact_starts %s' % ' '.join('%08x' % s for _, s in STARTS),
    'vptr_hits %d' % vptr_total,
]
summary = '\n'.join(summary_lines) + '\n'
with open(SUM, 'w', newline='\n') as f:
    f.write(summary)
print('WROTE', OUT, SUM)
print('verdict', verdict, 'controls', sum(1 for v in ctrl.values() if v), 'script_sha256', script_hash)
for name, s in STARTS:
    bm = body_meta.get(name)
    print('BODY', name, 'start=%08x' % s, 'end=%08x' % (bm['end'] if bm else 0), 'rows', len(bodies[name]), 'span', bm['span'] if bm else 0, 'vptr', sum(1 for vt, _ in VTARGETS for addr, b, m, o in bodies[name] if vt in hex_operands(o)), 'indirect', len(ind_map[name]), 'inbound', len(inbound[name]))
print('PE_CHECK cited=%d matched=%d mismatched=%d' % (cited, matched, mismatched))
print('CR', final.count('\r'), 'BACKTICK', final.count(BTICK), 'SUMMARY_CR', summary.count('\r'), 'SUMMARY_BACKTICK', summary.count(BTICK))
