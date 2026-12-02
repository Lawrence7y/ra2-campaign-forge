#!/usr/bin/env python3
# R293Y card B -- scan insn.tsv for writes to 0x50-slot grid object offsets +0x04 / +0x4c.
# Authoritative raw bytes come from PE .text via pefile; TSV supplies boundaries/text.
# Streaming: one pass, no capstone md.detail=True anywhere.
import re, bisect, hashlib, pefile, json, os

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')

exe_sha = hashlib.sha256(open(EXE, 'rb').read()).hexdigest()
pe = pefile.PE(EXE)
sec = [s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text'][0]
BASE = pe.OPTIONAL_HEADER.ImageBase + sec.VirtualAddress
RAW = sec.PointerToRawData
blob = open(EXE, 'rb').read()

def rawbytes(va, n):
    off = RAW + (va - BASE)
    return blob[off:off+n].hex()

rows = []
with open(TSV) as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) >= 4:
            rows.append((int(p[0], 16), p[1].lower(), p[2].lower(), p[3]))
vas = [r[0] for r in rows]

def upstream(va, n=20):
    i = bisect.bisect_left(vas, va)
    return rows[max(0, i-n):i]

disp_re = re.compile(r'\[([^\]]+)\]')
def disp_of(op):
    m = disp_re.search(op)
    if not m:
        return None
    toks = re.findall(r'([+-])\s*(0x[0-9a-f]+|\d+)', m.group(1))
    if not toks:
        return 0
    val = 0
    for sign, num in toks:
        v = int(num, 16) if num.lower().startswith('0x') else int(num, 10)
        val += v if sign == '+' else -v
    return val

# Pass 1: mov writes with disp 4 / 0x4c
mov_writes = []
for va, hx, mn, op in rows:
    if not mn.startswith('mov'):
        continue
    if disp_of(op) not in (4, 0x4c):
        continue
    if '[' not in op.split(',')[0]:
        continue
    mov_writes.append((va, hx, mn, op, disp_of(op)))

# Pass 2: targeted -- abed10 or lea*5+shl4 chain in upstream 20
targeted = []
for w in mov_writes:
    va, hx, mn, op, d = w
    up = upstream(va, 20)
    refs = [r for r in up if 'abed10' in r[3].lower()]
    lea5 = [r for r in up if r[2] == 'lea' and re.search(r'\[\w+ \+ \w+\*4\]', r[3])]
    shl4 = [r for r in up if r[2] == 'shl' and r[3].strip().endswith(', 4')]
    if refs or (lea5 and shl4):
        targeted.append({'va': va, 'bytes': hx, 'raw': rawbytes(va, len(hx)//2),
                         'mn': mn, 'op': op, 'disp': d, 'hex_va': f'{va:08x}',
                         'refs': [f'{r[0]:08x} {r[3]}' for r in refs],
                         'lea5': [f'{r[0]:08x} {r[3]}' for r in lea5],
                         'shl4': [f'{r[0]:08x} {r[3]}' for r in shl4],
                         'upstream20': [f'{r[0]:08x} {r[1]} {r[2]} {r[3]}' for r in up]})

# Pass 3: grid-slot object writes -- base register derived from abed10+idx*0x50.
# Classify each targeted write by its destination base register and whether that
# register is the grid object base (lea x,[a+a*4]/shl x,4 then + [abed10]).
grid_slot_writes = []
for t in targeted:
    m = re.search(r'\[(\w+)', t['op'])
    base = m.group(1) if m else '?'
    up_lines = ' '.join(t['upstream20'])
    # grid object base pattern: abed10 load followed by lea*5/shl4 feeding the SAME base,
    # and NO intervening reload of that base from [esp]/[ebp] or unrelated struct.
    is_grid = False
    if t['refs']:
        # find the register holding abed10 value
        for r in t['refs']:
            rm = re.match(r'[0-9a-f]+ mov (\w+), dword ptr \[0xabed10\]', r)
            if not rm:
                continue
            holder = rm.group(1)
            if holder == base:
                is_grid = True
            # holder scaled by 5 then 4 into base?
            for l in t['lea5']:
                if re.search(r'\[' + holder + r' \+ ' + holder + r'\*4\]', l):
                    is_grid = True
    t['dest_base'] = base
    t['is_grid_slot_object_write'] = is_grid
    if is_grid:
        grid_slot_writes.append(t)

out = {'exe_sha256': exe_sha,
       'tsv_rows': len(rows),
       'mov_writes_disp4_or_4c_total': len(mov_writes),
       'targeted_candidates': targeted,
       'grid_slot_object_writes': grid_slot_writes}

print('EXE_SHA256', exe_sha)
print('TSV_ROWS', len(rows))
print('MOV_WRITES_DISP4_OR_4C_TOTAL', len(mov_writes))
print('TARGETED_CANDIDATES', len(targeted))
for t in targeted:
    print(f"  {t['hex_va']} {t['bytes']} {t['mn']} {t['op']} raw={t['raw']} disp={t['disp']:#x} "
          f"dest_base={t['dest_base']} grid={t['is_grid_slot_object_write']}")
    print('    refs=', t['refs'])
    print('    lea5=', t['lea5'], 'shl4=', t['shl4'])
print('GRID_SLOT_OBJECT_WRITES', len(grid_slot_writes))
for t in grid_slot_writes:
    print('  ', t['hex_va'], t['bytes'], t['op'])

json.dump(out, open(os.path.join(os.path.dirname(__file__), 'scan_result.json'), 'w'), indent=1)
