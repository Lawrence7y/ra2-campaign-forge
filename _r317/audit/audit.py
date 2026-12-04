#!/usr/bin/env python3
# R317 independent static audit: PE + decoded TSV only.
import hashlib
import os
import re
import struct

ROOT = '/home/t628/projects/ra2-campaign-forge'
PE_PATH = ROOT + '/ra2bench/gamemd.exe'
TSV_PATH = ROOT + '/_r281_lead/insn.tsv'
SYM_PATH = ROOT + '/out/reverse/symbols.json'
OUT = ROOT + '/_r317/audit/result.txt'

EXPECT_HASH = {
    'pe': '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    'tsv': '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    'sym': '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}
EXPECT_ROWS = 1392706
EXPECT_IMAGE_BASE = 0x400000

out = []
def emit(s=''):
    out.append(str(s))

def mark(cond):
    return 'PASS' if cond else 'FAIL'

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

def find_all(data, pat):
    res = []
    i = 0
    while True:
        j = data.find(pat, i)
        if j < 0:
            break
        res.append(j)
        i = j + 1
    return res

# ---------- controls ----------
emit('=== CONTROL: SHA256 ===')
controls = []
for tag, path in [('pe', PE_PATH), ('tsv', TSV_PATH), ('sym', SYM_PATH)]:
    got = sha256(path)
    ok = got == EXPECT_HASH[tag]
    controls.append(ok)
    emit('%s %s measured=%s expected=%s %s' % (tag, os.path.basename(path), got, EXPECT_HASH[tag], mark(ok)))

emit('')
emit('=== CONTROL: TSV shape ===')
rows = 0
field_dist = {}
with open(TSV_PATH, encoding='utf-8', errors='replace') as f:
    for line in f:
        rows += 1
        k = line.count('\t') + 1
        field_dist[k] = field_dist.get(k, 0) + 1
row_ok = rows == EXPECT_ROWS and set(field_dist) == {4}
controls.append(row_ok)
emit('rows measured=%d expected=%d field_dist=%s %s' % (rows, EXPECT_ROWS, repr(field_dist), mark(row_ok)))

emit('')
emit('=== CONTROL: PE image base and sections ===')
try:
    import pefile
    pe = pefile.PE(PE_PATH)
    ib = pe.OPTIONAL_HEADER.ImageBase
    sections = []
    for s in pe.sections:
        sections.append((s.Name.decode('latin1').rstrip('\x00'), s.VirtualAddress,
                         s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))
except Exception as exc:
    ib = None
    sections = []
    emit('pefile error: %r' % (exc,))
ib_ok = ib == EXPECT_IMAGE_BASE
controls.append(ib_ok)
emit('ImageBase measured=%s expected=%s %s' % (hex(ib) if ib is not None else 'None', hex(EXPECT_IMAGE_BASE), mark(ib_ok)))
for n, va, vs, pr, rs in sections:
    emit('SECTION %-8s RVA=0x%x VSize=0x%x RawPtr=0x%x RawSize=0x%x' % (n, va, vs, pr, rs))

def off_to_va(off):
    for n, va, vs, pr, rs in sections:
        if pr <= off < pr + rs:
            return va + (off - pr) + EXPECT_IMAGE_BASE, n
    return None, None

def va_backed(va, want='.data'):
    rva = va - EXPECT_IMAGE_BASE
    for n, sva, vs, pr, rs in sections:
        if sva <= rva < sva + vs:
            roff = pr + (rva - sva)
            return (n == want) and (pr <= roff < pr + rs), n, roff
    return False, None, None

# ---------- single streaming TSV pass ----------
emit('')
emit('=== STREAM PASS ===')
WATCH_HEX = [
    '0x87cb98', '0x87cb9c', '0x87cba4', '0x87cb99', '0x87cb9d', '0x87cba5',
    '0xb782c4', '0xb782c8', '0xb782c5', '0xb782c9',
    '0x7d06be', '0x7d06e8', '0x7c8e17', '0x7c8e18', '0x7c8e16',
]
WATCH = {}
for a in WATCH_HEX:
    WATCH[a] = {'re': re.compile(r'0x' + a[2:] + r'(?![0-9a-fA-F])', re.I), 'hits': []}

starts = set()
rowmap = {}
body = []
max_below = None
min_above = None
out_of_order = 0
prev_addr = -1
# byte-level E8/E9 direct targets, measured independently of mnemonic/operand text
byte_e8 = {}
byte_e9 = {}
be_byte = 0
entry_callers = []
call_7d06e8 = []
cmp_b782c4 = []
out_of_order_rows = 0

with open(TSV_PATH, encoding='utf-8', errors='replace') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        astr, bstr, mnem, ops = p[0], p[1], p[2], p[3]
        a = int(astr, 16)
        if a < prev_addr:
            out_of_order_rows += 1
        prev_addr = a
        starts.add(a)
        rowmap[a] = (astr, bstr, mnem, ops)
        for k, v in WATCH.items():
            if v['re'].search(ops):
                v['hits'].append((astr, bstr, mnem, ops))
        if len(bstr) >= 10:
            try:
                bb = bytes.fromhex(bstr)
            except ValueError:
                bb = b''
            if len(bb) >= 5 and bb[0] in (0xE8, 0xE9):
                disp = struct.unpack('<i', bb[1:5])[0]
                tgt = a + 5 + disp
                if bb[0] == 0xE8:
                    byte_e8[tgt] = byte_e8.get(tgt, 0) + 1
                else:
                    byte_e9[tgt] = byte_e9.get(tgt, 0) + 1
                if tgt == 0x7d06be:
                    be_byte += 1
        if mnem in ('call', 'jmp') and WATCH['0x7d06be']['re'].search(ops):
            pass
        if mnem == 'call' and re.search(r'0x595ce0(?![0-9a-fA-F])', ops, re.I):
            entry_callers.append((astr, bstr, mnem, ops))
        if mnem == 'call' and WATCH['0x7d06e8']['re'].search(ops):
            call_7d06e8.append((astr, bstr, mnem, ops))
        if mnem == 'cmp' and WATCH['0xb782c4']['re'].search(ops):
            cmp_b782c4.append((astr, bstr, mnem, ops))
        if 0x595cd3 <= a < 0x595fa7:
            body.append((astr, bstr, mnem, ops))
        if a < 0x595cd3:
            if max_below is None or a > int(max_below[0], 16):
                max_below = (astr, bstr, mnem, ops)
        if a >= 0x595fa7:
            if min_above is None or a < int(min_above[0], 16):
                min_above = (astr, bstr, mnem, ops)

emit('rows=%d instruction_starts=%d out_of_order_rows=%d' % (rows, len(starts), out_of_order_rows))
emit('byte_direct_E8_to_0x7c8e17=%d byte_direct_E9_to_0x7c8e17=%d' %
     (byte_e8.get(0x7c8e17, 0), byte_e9.get(0x7c8e17, 0)))
emit('byte_direct_E8E9_to_0x7d06be=%d' % be_byte)
emit('operand_call_0x7d06e8_total=%d %s' % (len(call_7d06e8), repr([r[0] for r in call_7d06e8])))
emit('operand_cmp_0xb782c4_total=%d %s' % (len(cmp_b782c4), repr([r[0] for r in cmp_b782c4])))

data = open(PE_PATH, 'rb').read()

def is_read(hit):
    astr, bstr, mnem, ops = hit
    if ',' in ops:
        dest = ops[:ops.index(',')]
        for a in WATCH_HEX:
            if WATCH[a]['re'].search(dest):
                return False
    return True

# ---------- CARD A ----------
emit('')
emit('=== CARD A ===')
cardA = []
for addr, exp_hits in [('0x87cb98', 4), ('0x87cb9c', 4), ('0x87cba4', 3)]:
    hits = WATCH[addr]['hits']
    nr = sum(1 for h in hits if is_read(h))
    nw = len(hits) - nr
    pat = struct.pack('<I', int(addr, 16))
    offs = find_all(data, pat)
    at_start = 0
    vas = []
    for o in offs:
        va, sec = off_to_va(o)
        vas.append(hex(va) if va else None)
        if va in starts:
            at_start += 1
    backed, secname, roff = va_backed(int(addr, 16))
    ok = (len(hits) == exp_hits and nr == exp_hits and nw == 0 and
          len(offs) == exp_hits and at_start == 0 and backed)
    cardA.append(ok)
    emit('%s operand_hits=%d exp=%d reads=%d writes=%d raw_LE32=%d exp=%d '
         'LE32_at_instruction_start=%d LE32_VAs=%s raw_backed_%s=%s(raw_off=%s) %s' %
         (addr, len(hits), exp_hits, nr, nw, len(offs), exp_hits, at_start, repr(vas),
          '.data', backed, hex(roff) if roff is not None else None, mark(ok)))
    for h in hits:
        emit('   HIT %s %s %s %s' % h)
for addr in ['0x87cb99', '0x87cb9d', '0x87cba5']:
    n = len(WATCH[addr]['hits'])
    raw = len(find_all(data, struct.pack('<I', int(addr, 16))))
    ok = n == 0 and raw == 0
    cardA.append(ok)
    emit('FAKE %s operand_hits=%d raw_LE32=%d %s' % (addr, n, raw, mark(ok)))

# ---------- CARD B ----------
emit('')
emit('=== CARD B ===')
cardB = []
be_hits = len(WATCH['0x7d06be']['hits'])
be_raw = len(find_all(data, struct.pack('<I', 0x7d06be)))
ok = be_hits == 0 and be_byte == 0 and be_raw == 0
cardB.append(ok)
emit('0x7d06be operand_token_hits=%d byte_E8E9_direct_xrefs=%d raw_LE32=%d %s' %
     (be_hits, be_byte, be_raw, mark(ok)))
for calladdr, cmpaddr in [('0x7d1063', '0x7d1059'), ('0x7d33df', '0x7d33d5')]:
    cr = rowmap.get(int(calladdr, 16))
    gr = rowmap.get(int(cmpaddr, 16))
    c_ok = bool(cr and cr[2] == 'call' and cr[1].lower().startswith('e8') and
                WATCH['0x7d06e8']['re'].search(cr[3]))
    g_ok = bool(gr and gr[2] == 'cmp' and WATCH['0xb782c4']['re'].search(gr[3]) and
                re.search(r',\s*0$', gr[3].strip()))
    ok = c_ok and g_ok
    cardB.append(ok)
    emit('%s direct_E8_call_to_0x7d06e8=%s row=%s ; gate %s cmp [0xb782c4],0=%s row=%s %s' %
         (calladdr, c_ok, repr(cr), cmpaddr, g_ok, repr(gr), mark(ok)))
hits = WATCH['0xb782c8']['hits']
writes = [h for h in hits if not is_read(h)]
write_addrs = [h[0] for h in writes]
ok = len(hits) == 4 and len(writes) == 1 and write_addrs == ['7d06d2']
cardB.append(ok)
emit('0xb782c8 operand_hits=%d exp=4 writes=%d write_addrs=%s %s' %
     (len(hits), len(writes), repr(write_addrs), mark(ok)))
for h in hits:
    emit('   HIT %s %s %s %s read=%s' % (h[0], h[1], h[2], h[3], is_read(h)))
for addr in ['0xb782c5', '0xb782c9']:
    n = len(WATCH[addr]['hits'])
    raw = len(find_all(data, struct.pack('<I', int(addr, 16))))
    ok = n == 0 and raw == 0
    cardB.append(ok)
    emit('FAKE %s operand_hits=%d raw_LE32=%d %s' % (addr, n, raw, mark(ok)))

# ---------- CARD C ----------
emit('')
emit('=== CARD C ===')
cardC = []
push_rows = [r for r in body if r[2] == 'push' and r[1].lower() == '6840010000' and '0x140' in r[3]]
ok = len(push_rows) == 3 and [r[0] for r in push_rows] == ['595d04', '595d78', '595ddb']
cardC.append(ok)
emit('body push_0x140_count=%d exp=3 addrs=%s %s' %
     (len(push_rows), repr([r[0] for r in push_rows]), mark(ok)))
for pa in ['595d04', '595d78', '595ddb']:
    idx = [i for i, r in enumerate(body) if r[0] == pa]
    found = None
    if idx:
        i = idx[0]
        for j in range(i + 1, min(i + 4, len(body))):
            r = body[j]
            if (r[2] == 'call' and r[1].lower().startswith('e8') and
                    re.search(r'0x7c8e17(?![0-9a-fA-F])', r[3], re.I)):
                found = (j - i, r)
                break
    ok = found is not None
    cardC.append(ok)
    emit('push %s followed_by_E8_call_0x7c8e17=%s dist=%s next_rows=%s %s' %
         (pa, ok, found[0] if found else None,
          repr(body[idx[0]:idx[0] + 3]) if idx else None, mark(ok)))
emit('body rows=%d exp=257 first=%s last=%s %s' %
     (len(body), repr(body[0] if body else None), repr(body[-1] if body else None),
      mark(len(body) == 257 and body[0][0] == '595cd3' and body[-1][0] == '595fa4')))
prev_ret = bool(max_below and max_below[2].startswith('ret'))
above_ret = bool(min_above and min_above[2].startswith('ret'))
ok = prev_ret and above_ret
cardC.append(ok)
emit('ret_delimited prev=%s prev_is_ret=%s next=%s next_is_ret=%s %s' %
     (repr(max_below), prev_ret, repr(min_above), above_ret, mark(ok)))
ec = entry_callers
ok = len(ec) == 1 and ec[0][0] == '596274' and ec[0][1].lower().startswith('e8')
cardC.append(ok)
emit('body_entry_0x595ce0 direct_E8_callers=%d exp=1 callers=%s %s' %
     (len(ec), repr([r[0] for r in ec]), mark(ok)))
e8 = byte_e8.get(0x7c8e17, 0)
e9 = byte_e9.get(0x7c8e17, 0)
opcall = len(WATCH['0x7c8e17']['hits'])
ok = e8 + e9 == 2832 and e9 == 0 and opcall == 2832
cardC.append(ok)
emit('0x7c8e17 exact_byte_E8=%d E9=%d total=%d exp=2832 operand_call_hits=%d %s' %
     (e8, e9, e8 + e9, opcall, mark(ok)))
for addr in ['0x7c8e18', '0x7c8e16']:
    op = len(WATCH[addr]['hits'])
    bc = byte_e8.get(int(addr, 16), 0) + byte_e9.get(int(addr, 16), 0)
    ok = op == 0 and bc == 0
    cardC.append(ok)
    emit('FAKE target %s operand_call_hits=%d byte_E8E9_direct=%d %s' % (addr, op, bc, mark(ok)))

emit('')
emit('=== OVERALL AGREEMENT ===')
for name, checks in [('A', cardA), ('B', cardB), ('C', cardC)]:
    emit('CARD %s: %s (%d/%d numeric/control checks passed)' %
         (name, 'AGREE' if all(checks) else 'DISAGREE', sum(1 for c in checks if c), len(checks)))
emit('CONTROLS: %s (%d/%d)' % ('PASS' if all(controls) else 'FAIL',
                              sum(1 for c in controls if c), len(controls)))

os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(out) + '\n')
print('wrote', OUT, 'lines', len(out))
