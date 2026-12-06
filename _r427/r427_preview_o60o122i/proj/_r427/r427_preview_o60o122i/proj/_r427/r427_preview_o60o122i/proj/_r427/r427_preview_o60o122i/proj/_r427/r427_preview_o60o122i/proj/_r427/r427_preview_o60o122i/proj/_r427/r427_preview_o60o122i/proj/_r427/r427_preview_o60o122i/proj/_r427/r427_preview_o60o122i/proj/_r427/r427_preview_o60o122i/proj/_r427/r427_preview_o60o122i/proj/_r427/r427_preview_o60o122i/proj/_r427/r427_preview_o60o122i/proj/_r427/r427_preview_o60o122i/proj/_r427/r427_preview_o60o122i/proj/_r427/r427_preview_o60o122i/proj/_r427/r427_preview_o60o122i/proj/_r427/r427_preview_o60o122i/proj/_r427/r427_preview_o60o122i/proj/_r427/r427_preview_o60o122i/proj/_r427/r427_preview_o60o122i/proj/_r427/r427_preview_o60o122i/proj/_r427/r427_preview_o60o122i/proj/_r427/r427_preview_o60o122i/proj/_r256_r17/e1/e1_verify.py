#!/usr/bin/env python3
"""R256-E1 independent recomputation. Writes only under _r256_r17/e1/."""
import hashlib
import json
import os
import random
import re
import time

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
TABS = os.path.join(ROOT, '_r255_r17', 'm7.json')
OUT = os.path.dirname(os.path.abspath(__file__))
CHUNK = 0x10000

raw = open(EXE, 'rb').read()
pe = pefile.PE(EXE, fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
sections = {s.Name.rstrip(b'\0').decode(): s for s in pe.sections}
text = sections['.text']
rdata = sections['.rdata']
text_va = ib + text.VirtualAddress
text_code = raw[text.PointerToRawData:text.PointerToRawData + text.Misc_VirtualSize]
rdata_va = ib + rdata.VirtualAddress
rdata_code = raw[rdata.PointerToRawData:rdata.PointerToRawData + rdata.Misc_VirtualSize]
tabs = json.load(open(TABS, encoding='utf-8'))
vset = {t['V'] for t in tabs}
nz = [t for t in tabs if t['voff'] != 0]
z = [t for t in tabs if t['voff'] == 0]

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False

mem_re = re.compile(r'^(?:dword ptr )?\[(?:dword ptr )?([a-z]{3}|0x[0-9a-fA-F]+)(?: ([+-]) (0x[0-9a-fA-F]+|\d+))?\]$')
decimal_re = re.compile(r'\[[^]]+ \d+\]')


def mem(s):
    m = mem_re.match(s.strip())
    if not m:
        return None
    base = m.group(1)
    disp = 0
    if m.group(3):
        disp = int(m.group(3), 0) * (1 if m.group(2) in (None, '+') else -1)
    return base, disp


def sweep(chunk):
    insns = []
    text_addrs = []
    pos = 0
    invalid = 0
    boundary_rejump = 0
    n = len(text_code)
    started = time.time()
    while pos < n:
        end = min(pos + chunk, n)
        last_end = None
        got = False
        for i in md.disasm(text_code[pos:end], text_va + pos):
            if chunk == len(text_code):
                text_addrs.append(i.address)
            else:
                insns.append((i.address, i.mnemonic, i.op_str, i.bytes.hex()))
            last_end = i.address + i.size - text_va
            got = True
        if got and last_end > pos:
            if last_end < end:
                boundary_rejump += 1
            pos = last_end
        else:
            invalid += 1
            pos += 1
    if chunk == len(text_code):
        return None, text_addrs, invalid, boundary_rejump, round(time.time() - started, 1)
    return insns, None, invalid, boundary_rejump, round(time.time() - started, 1)


def collect_stores(insns, targets):
    reg = []
    absolute = []
    other = []
    for a, m, o, b in insns:
        if m != 'mov':
            continue
        p = [x.strip() for x in o.split(',', 1)]
        if len(p) != 2 or not p[1].lower().startswith('0x'):
            continue
        v = int(p[1], 16)
        if v not in targets:
            continue
        mm = mem(p[0])
        if not mm:
            continue
        if '[' not in p[0] or ']' not in p[0]:
            continue
        if mm[0].startswith('0x'):
            absolute.append((a, mm[0], v, b, p[0]))
        else:
            reg.append((a, mm[0], mm[1], v, b, p[0]))
    return reg, absolute, other


lines = []
def out(*args):
    s = ' '.join(str(x) for x in args)
    lines.append(s)
    print(s)


out('sha256 exe', hashlib.sha256(raw).hexdigest())
out('sha256 m7', hashlib.sha256(open(TABS, 'rb').read()).hexdigest())
out('input tables', len(tabs), 'voff0', len(z), 'voffNZ', len(nz), 'Vset', len(vset))

_, whole_addrs, inv_w, rej_w, sec_w = sweep(len(text_code))
chunked, _, inv_c, rej_c, sec_c = sweep(CHUNK)
out('A1 whole insns', len(whole_addrs), 'invalid', inv_w, 'secs', sec_w)
out('A1 64KB insns', len(chunked), 'invalid', inv_c, 'boundary_rejump', rej_c, 'secs', sec_c)
out('A1 64KB addresses equal whole', set(a for a, _, _, _ in chunked) == set(whole_addrs))
insns = chunked

stores, abs_stores, _ = collect_stores(insns, vset)
esp = sum(1 for s in stores if s[1] == 'esp')
non_esp = len(stores) - esp
out('A1 reg-base stores', len(stores), 'esp', esp, 'non_esp', non_esp)
out('A1 absolute-address stores', len(abs_stores))
out('A1 all simple memory stores', len(stores) + len(abs_stores))
out('A2 decimal-disp reg stores', sum(1 for s in stores if decimal_re.search(s[5])))
out('A2 sample', [(hex(s[0]), s[5]) for s in stores if decimal_re.search(s[5])][:8])
open(os.path.join(OUT, 'stores.jsonl'), 'w', encoding='utf-8').write(
    ''.join('%s|%s|%d|0x%x|%s|%s\n' % (hex(a), r, d, v, b, o) for a, r, d, v, b, o in stores))
open(os.path.join(OUT, 'abs_stores.jsonl'), 'w', encoding='utf-8').write(
    ''.join('%s|%s|0x%x|%s|%s\n' % (hex(a), addr, v, b, o) for a, addr, v, b, o in abs_stores))

def hit(t, d):
    return any(s[3] == t['V'] and s[2] == d for s in stores)

out('A3 cover', sum(1 for t in nz if hit(t, t['voff'])), '/', len(nz))
for t in nz:
    if not hit(t, t['voff']):
        sites = [(hex(s[0]), s[1], s[2], s[5], s[4]) for s in stores if s[3] == t['V']]
        out('A3 MISS', hex(t['V']), t['voff'], sites)

# A4: last preceding lea whose destination equals the store base register.
index = {a: i for i, (a, _, _, _) in enumerate(insns)}
out('A4 composite lea evidence')
for v in [0x7e2288, 0x7eb03c, 0x7f5200, 0x7f5c54]:
    table_hit = False
    out(' A4 TARGET', hex(v))
    for a, m, o, b in insns:
        if m != 'mov':
            continue
        p = [x.strip() for x in o.split(',', 1)]
        if len(p) != 2 or not p[1].lower().startswith('0x') or int(p[1], 16) != v:
            continue
        mm = mem(p[0])
        if not mm or mm[1] != 0 or mm[0].startswith('0x'):
            continue
        base = mm[0]
        k = index[a]
        lea = None
        for aa, mn, oo, bb in reversed(insns[max(0, k - 60):k]):
            if mn != 'lea':
                continue
            q = [x.strip() for x in oo.split(',', 1)]
            if len(q) != 2 or q[0] != base:
                continue
            lm = mem(q[1])
            if lm and lm[1] == 4:
                lea = (aa, mn, oo, bb)
                break
        if lea:
            table_hit = True
        out('  store', hex(a), o, b, 'base', base, 'lea+4',
            None if not lea else (hex(lea[0]), lea[1], lea[2], lea[3]))
    out(' A4 table_hit', hex(v), table_hit)

out('A5 cover', sum(1 for t in z if hit(t, 0)), '/', len(z))

shuffles = []
for seed in range(10):
    random.seed(seed)
    vo = [t['voff'] for t in nz]
    random.shuffle(vo)
    h = sum(1 for t, d in zip(nz, vo) if hit(t, d))
    shuffles.append(h)
out('A6 shuffle seeds 0-9', shuffles, 'range', min(shuffles), max(shuffles),
    'pct %.2f-%.2f' % (100.0 * min(shuffles) / len(nz), 100.0 * max(shuffles) / len(nz)))
for delta in [1, 2, 4, 8, -4]:
    h = sum(1 for t in nz if hit(t, t['voff'] + delta))
    out('A6 delta', delta, h, '%.2f%%' % (100.0 * h / len(nz)))

refs = [(a, m, o, b) for a, m, o, b in insns if '0x5518' in o]
out('A7 refs', len(refs))
for a, m, o, b in refs:
    out(' REF', hex(a), m, o, b)

def fileoff(va):
    return text.PointerToRawData + (va - text_va)

for v in [0x7e195c, 0x7edfac, 0x7f108c, 0x7e1fbc]:
    slot0 = int.from_bytes(raw[fileoff(v):fileoff(v) + 4], 'little')
    out('A8 slot0', hex(v), hex(slot0))

for start, size in [(0x6d1770, 0x84), (0x4c9150, 4)]:
    out('A8 disasm', hex(start), 'bytes', raw[fileoff(start):fileoff(start) + size].hex())
    for i in md.disasm(raw[fileoff(start):fileoff(start) + size], start):
        out(' ', hex(i.address), i.mnemonic, i.op_str, '|', i.bytes.hex())

addrset = {rdata_va + i for i in range(0, len(rdata_code) - 3, 4)}
wordset = {int.from_bytes(rdata_code[i:i + 4], 'little') for i in range(0, len(rdata_code) - 3, 4)}
out('A9 target sizes addrset', len(addrset), 'wordset', len(wordset))
for label, targets in [('aligned_VAs', addrset), ('aligned_dword_values', wordset)]:
    reg9, abs9, other9 = collect_stores(insns, targets)
    esp9 = sum(1 for s in reg9 if s[1] == 'esp')
    out('A9', label, 'reg', len(reg9), 'esp', esp9, 'non_esp', len(reg9) - esp9,
        'abs', len(abs9), 'other', len(other9), 'total', len(reg9) + len(abs9) + len(other9))

open(os.path.join(OUT, 'summary.txt'), 'w', encoding='utf-8').write('\n'.join(lines) + '\n')
