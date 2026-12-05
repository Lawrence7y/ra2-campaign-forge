#!/usr/bin/env python3
# R337 lead independent recomputation. Single TSV pass, bounded PE reads.
import os, sys, hashlib, re, pathlib
BASE = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
TSV = BASE / '_r281_lead/insn.tsv'
PE = BASE / 'ra2bench/gamemd.exe'
OUT = BASE / '_r337/lead_recompute.txt'
EXP_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'

def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

def pe_window(va, n=32, va_base=0x401000, raw_base=0x1000):
    off = raw_base + (va - va_base)
    with open(PE, 'rb') as f:
        f.seek(off)
        b = f.read(n)
    return off, b

lines_out = []
def emit(s=''):
    lines_out.append(str(s))

tsv_sha = sha(TSV)
pe_sha = sha(PE)
emit('TSV_SHA ' + tsv_sha + ' MATCH ' + str(tsv_sha == EXP_TSV))
emit('PE_SHA ' + pe_sha + ' MATCH ' + str(pe_sha == EXP_PE))

# Single TSV pass
g94 = []   # refs to b78b94
gver = []  # refs to b781d0/cc/c8
g98 = []   # refs to b78b98 or b78b9c
rows = {}
targets = {0x7cf739, 0x7cf70c, 0x7cf735, 0x7cf743, 0x7cf74b, 0x7cf751,
           0x7cd835, 0x7cd84d, 0x7cd858, 0x7cd861}
physical = 0
parse_fail = 0
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        physical += 1
        parts = line.rstrip('\n').split('\t')
        if len(parts) < 4:
            parse_fail += 1
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            parse_fail += 1
            continue
        b, mnem, ops = parts[1], parts[2], parts[3]
        rec = (addr, b, mnem, ops)
        if addr in targets:
            rows[addr] = rec
        low = ops.lower()
        if 'b78b94' in low:
            g94.append(rec)
        if any(x in low for x in ('b781d0', 'b781cc', 'b781c8')):
            gver.append(rec)
        if 'b78b98' in low or 'b78b9c' in low:
            g98.append(rec)

emit('PHYSICAL_LINES ' + str(physical))
emit('PARSE_FAILURES ' + str(parse_fail))
emit('G94_COUNT ' + str(len(g94)))
for r in g94:
    emit('G94 ' + '\t'.join(str(x) for x in r))
emit('GVER_COUNT ' + str(len(gver)))
for r in gver:
    emit('GVER ' + '\t'.join(str(x) for x in r))
emit('G98_COUNT ' + str(len(g98)))
for r in g98:
    emit('G98 ' + '\t'.join(str(x) for x in r))
emit('TARGET_ROWS ' + str(len(rows)))
for a in sorted(rows):
    emit('TARGET ' + '\t'.join(str(x) for x in rows[a]))

# PE anchors
for va in [0x7cf739, 0x7cf70c, 0x7cf735, 0x7cf743, 0x7cf74b, 0x7cf751,
           0x7cd835, 0x7cd84d, 0x7cd858, 0x7cd861]:
    off, b = pe_window(va)
    emit('PEWIN %x off=0x%x sha=%s bytes=%s' % (va, off, hashlib.sha256(b).hexdigest(), b.hex()))

# Raw byte anchors in .text
with open(PE, 'rb') as f:
    text = f.read(0x1000 + 0x3e0000)
for pat in ['a3948bb700', 'a3988bb700', 'a39c8bb700', '8d700c', '83c614',
            '890dd081b700', '890dcc81b700', 'a3c881b700']:
    needle = bytes.fromhex(pat)
    offs = []
    start = 0
    while True:
        i = text.find(needle, start)
        if i < 0:
            break
        offs.append(i)
        start = i + 1
    emit('RAW %s count=%d offs=%s' % (pat, len(offs), ','.join('0x%x' % o for o in offs[:20])))

# Controls
emit('CTRL_ROWS_MATCH ' + str(physical == 1392706))
emit('CTRL_HASHES_MATCH ' + str(tsv_sha == EXP_TSV and pe_sha == EXP_PE))
emit('CTRL_TARGETS_FOUND ' + str(len(rows)))

with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(lines_out) + '\n')
print('wrote', OUT, 'lines', len(lines_out))
PY
