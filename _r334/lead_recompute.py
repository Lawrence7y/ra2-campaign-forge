#!/usr/bin/env python3
"""R334 lead independent recomputation. Streaming TSV, one pefile read. No Capstone detail."""
import hashlib
import json
import os
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = ROOT + '/_r281_lead/insn.tsv'
PEP = ROOT + '/ra2bench/gamemd.exe'
SYM = ROOT + '/out/reverse/symbols.json'
A = ROOT + '/_r334/a/result.txt'
B = ROOT + '/_r334/b/result.txt'

CHECKS = []
def chk(name, actual, expected, extra=''):
    ok = actual == expected
    CHECKS.append((name, ok, actual, expected, extra))
    print(('PASS' if ok else 'FAIL'), name, 'actual=', repr(actual), 'expected=', repr(expected), extra)

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

def u32(bs, off):
    return int.from_bytes(bs[off:off+4], 'little')

# hashes
chk('corpus_sha256', sha256(TSV), '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
chk('pe_sha256', sha256(PEP), '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')

# PE data
pe = pefile.PE(PEP, fast_load=True)
IMAGE = pe.OPTIONAL_HEADER.ImageBase
chk('image_base', hex(IMAGE), '0x400000')

def rva_to_raw_rva(rva):
    for s in pe.sections:
        va = s.VirtualAddress
        vs = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if va <= rva < va + vs:
            off = rva - va + s.PointerToRawData
            if off < s.PointerToRawData + s.SizeOfRawData:
                return off, rva, s.Name.rstrip(b'\x00').decode('ascii', 'replace')
    return None, None, None

def raw_at(va, n=8):
    rva = va - IMAGE
    off, rr, sec = rva_to_raw_rva(rva)
    if off is None:
        return None, sec
    data = pe.get_data(rva, n)
    return data.hex(), sec

# size-class table: stride 8 values and pointer field at index 12
tab_va = 0x87cba8
tab_end = 0x87cc38
raw_tab, sec = raw_at(tab_va, tab_end - tab_va)
chk('table_section', sec, '.data')
entries = []
for i in range(18):
    a = tab_va + 8*i
    d = pe.get_data(a - IMAGE, 8)
    entries.append((a, u32(d, 0), u32(d, 4), d.hex()))
chk('entry_count', len(entries), 18)
chk('entry_index12_va', hex(entries[12][0]), '0x87cc08')
chk('entry_index12_size', hex(entries[12][1]), '0x1c')
chk('entry_index12_ptr', hex(entries[12][2]), '0x7f99cc')
chk('entry_index12_bytes', entries[12][3], '1c000000cc997f00')
chk('size_class_list', ','.join('%x' % e[1] for e in entries),
    '2,8,9,a,10,11,12,13,18,19,1a,1b,1c,78,79,7a,fc,ff')

# decode the string pointer at 0x7f99cc: 48 raw bytes and a C string
pw, psec = raw_at(0x7f99cc, 48)
chk('ptr_7f99cc_section', psec, '.rdata')
raw_ptr = pe.get_data(0x7f99cc - IMAGE, 48)
cstr = raw_ptr.split(b'\x00', 1)[0]
print('INFO pointer_0x7f99cc raw48=', pw, 'cstring=', cstr)
chk('pointer_0x7f99cc_cstring_nonempty', bool(cstr), True)
chk('pointer_0x7f99cc_cstring_value', cstr, b'R6028\r\n- unable to initialize heap\r\n')
chk('pointer_0x7f99cc_looks_error_message', b'R6028' in cstr and b'unable to initialize heap' in cstr, True)
# also decode the pointer used by the 0xfc class, 0x822050, as a control
rw, rsec = raw_at(0x822050, 48)
if rw:
    rstr = pe.get_data(0x822050 - IMAGE, 48).split(b'\x00', 1)[0]
    print('INFO pointer_0x822050 raw48=', rw, 'cstring=', rstr, 'section=', rsec)
else:
    print('INFO pointer_0x822050 NOT_MAPPED section=', rsec)

# PE anchors for B and A
for va, expected in ((0x87c584, 'f803000000000000'), (0x7cf778, 'a384c5870058c368'),
                     (0x7cf6ca, 'a39c8bb7007415e8'), (0x7cf6b1, '33c06a0039442408'),
                     (0x7cf776, '6a01a384c5870058')):
    got, sec = raw_at(va, 8)
    chk('pe_anchor_%x' % va, got, expected)

# symbols.json exact address-line checks
sym_text = open(SYM, 'r', encoding='utf-8', errors='replace').read()
sym_lines = sym_text.splitlines()
for q in ('0x7cf6ca', '0x7cf6b1', '0x7cf778', '0x7cf776', '0x87c584', '0xb78b9c'):
    hits = [i+1 for i, l in enumerate(sym_lines) if q in l.lower().replace('`', '')]
    chk('sym_hits_' + q, hits, [])

# streaming corpus pass
physical = 0
failures = 0
tbl_refs = []
fake_refs = []
body_7d5f31 = []
body_7cf6b1 = []
body_7cf776 = []
skip = False
call_7d1386 = []
call_into_7cf6b1 = []
all_rows_at = {}
for line in open(TSV, 'r', encoding='ascii', errors='replace'):
    physical += 1
    p = line.rstrip('\r\n').split('\t')
    if len(p) < 4:
        failures += 1
        continue
    try:
        a = int(p[0], 16)
    except ValueError:
        failures += 1
        continue
    row = (a, p[1], p[2], p[3])
    ops = p[3].lower()
    if '0x87cba8' in ops or '0x87cc38' in ops:
        tbl_refs.append(row)
    if '0x87cb00' in ops:
        fake_refs.append(row)
    for x in (0x7d5f31, 0x7cf6b1, 0x7cf776, 0x7cf6ca, 0x7cf778, 0x7d5f59):
        if a == x:
            all_rows_at[x] = row
    if p[2].lower() == 'call' and '0x7d1386' in ops:
        call_7d1386.append(row)
    if p[2].lower() == 'call' and ('0x7cf6b1' in ops or '7cf6b1' in ops):
        call_into_7cf6b1.append(row)
    if 0x7d5f31 <= a <= 0x7d6083:
        body_7d5f31.append(row)
    if 0x7cf6b1 <= a <= 0x7cf6e8:
        body_7cf6b1.append(row)
    if 0x7cf776 <= a <= 0x7cf77e:
        body_7cf776.append(row)

chk('physical_rows', physical, 1392706)
chk('parse_failures', failures, 0)
chk('table_refs', len(tbl_refs), 6)
chk('fake_87cb00_refs', len(fake_refs), 2, str([('%x' % r[0], r[2], r[3]) for r in fake_refs]))
chk('fake_ref_addresses', [hex(r[0]) for r in fake_refs], ['0x7d515e', '0x7d5258'])
chk('body_7d5f31_rows', len(body_7d5f31), 100)
chk('body_7cf6b1_rows', len(body_7cf6b1), 17)
chk('body_7cf776_rows', len(body_7cf776), 4)
chk('body_7cf6b1_first_last', (hex(body_7cf6b1[0][0]), hex(body_7cf6b1[-1][0])), ('0x7cf6b1', '0x7cf6e8'))
chk('body_7cf776_first_last', (hex(body_7cf776[0][0]), hex(body_7cf776[-1][0])), ('0x7cf776', '0x7cf77e'))
chk('call_7d1386_count', len(call_7d1386), 1)
chk('call_7d1386_site', hex(call_7d1386[0][0]), '0x7cd87a')
chk('call_into_7cf6b1_count', len(call_into_7cf6b1), 1)
chk('call_into_7cf6b1_site', hex(call_into_7cf6b1[0][0]), '0x7cd868')

# key row exact operand checks
chk('writer_7cf6ca_row', '%x\t%s\t%s\t%s' % all_rows_at[0x7cf6ca],
    '7cf6ca\ta39c8bb700\tmov\tdword ptr [0xb78b9c], eax')
chk('writer_7cf778_row', '%x\t%s\t%s\t%s' % all_rows_at[0x7cf778],
    '7cf778\ta384c58700\tmov\tdword ptr [0x87c584], eax')
chk('table_cmp_row', '%x\t%s\t%s\t%s' % all_rows_at[0x7d5f59],
    '7d5f59\t3b96a8cb8700\tcmp\tedx, dword ptr [esi + 0x87cba8]')

# output hygiene
for path in (A, B):
    d = open(path, 'rb').read()
    chk('hygiene_cr_' + os.path.basename(os.path.dirname(path)), d.count(b'\r'), 0)
    chk('hygiene_backtick_' + os.path.basename(os.path.dirname(path)), d.count(b'`'), 0)

pos = sum(1 for _, ok, _, _, _ in CHECKS if ok)
neg = sum(1 for _, ok, _, _, _ in CHECKS if not ok)
print('LEAD_RECOMPUTE_TOTAL', len(CHECKS), 'PASS', pos, 'FAIL', neg)
if neg:
    raise SystemExit('LEAD_RECOMPUTE_FAILED')
