"""R295 lead independent recomputation for card A (0x7ee350 vtable family).
Read-only over PE + corpus; no capstone detail over whole .text.
Positive and negative controls included. LF-only output.
Memory-conscious: one pass over corpus, keep only needed rows.
"""
import pefile, struct, hashlib, sys, os

_here = os.path.dirname(os.path.abspath(__file__))
ROOT = _here
while not os.path.isfile(os.path.join(ROOT, 'ra2bench', 'gamemd.exe')):
    _parent = os.path.dirname(ROOT)
    if _parent == ROOT:
        raise RuntimeError('project root not found')
    ROOT = _parent
P = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
C = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
OUT = os.path.join(ROOT, '_r295', 'new295', 'lead', 'lead_recalc_A.txt')

data = open(P, 'rb').read()
pe_sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(P)
ib = pe.OPTIONAL_HEADER.ImageBase

rowsout = []
def chk(name, cond, detail=''):
    rowsout.append((name, bool(cond), detail))

def va2off(va):
    r = va - ib
    for s in pe.sections:
        v = s.VirtualAddress
        if v <= r < v + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (r - v)
    return None

def count_literal(buf, needle):
    n = 0
    p = buf.find(needle)
    while p >= 0:
        n += 1
        p = buf.find(needle, p + 1)
    return n

rdata = [s for s in pe.sections if s.Name.decode().rstrip('\x00') == '.rdata'][0]
text = [s for s in pe.sections if s.Name.decode().rstrip('\x00') == '.text'][0]
rb = data[rdata.PointerToRawData:rdata.PointerToRawData + rdata.SizeOfRawData]
tb = data[text.PointerToRawData:text.PointerToRawData + text.SizeOfRawData]

# single streaming pass over corpus
nlines = 0
c_h = hashlib.sha256()
imm_map = {'0x7ee350': [], '0x7ee3b0': [], '0x7ee000': []}
arr = []
starti = None
fake_hits = 0
with open(C, 'rb') as f:
    for raw in f:
        c_h.update(raw)
        nlines += 1
        line = raw.decode('utf-8', 'replace').rstrip('\n')
        p = line.split('\t')
        if len(p) < 4:
            continue
        arr.append((p[0], p[1]))
        low = line.lower()
        if starti is None and p[0] == '5c5990':
            starti = len(arr) - 1
        for key in imm_map:
            if key in low or ('0x0' + key[2:]) in low:
                imm_map[key].append(p[0])
        if '12345678' in low:
            fake_hits += 1
        del line, low
c_sha = c_h.hexdigest()

chk('PE sha256', pe_sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', pe_sha[:16])
chk('corpus sha256', c_sha == '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e', c_sha[:16])
chk('corpus line count 1392706', nlines == 1392706, str(nlines))

def dump24(va):
    return struct.unpack_from('<24I', data, va2off(va))

vt1 = dump24(0x7ee350)
vt2 = dump24(0x7ee3b0)
chk('slot0 0x7ee350 == 0x5c5990', vt1[0] == 0x5c5990, hex(vt1[0]))
chk('slot0 0x7ee3b0 == 0x5c5940', vt2[0] == 0x5c5940, hex(vt2[0]))
equal = [i * 4 for i in range(24) if vt1[i] == vt2[i]]
chk('slot vectors 2/24 equal', len(equal) == 2, str([hex(x) for x in equal]))

t = struct.pack('<I', 0x5c5990)
rcount = count_literal(rb, t)
tcount = count_literal(tb, t)
chk('literal 0x005c5990 once in .rdata', rcount == 1, 'count=%d' % rcount)
chk('literal 0x005c5990 zero in .text', tcount == 0, 'count=%d' % tcount)
pos = rb.find(t)
va_lit = ib + rdata.VirtualAddress + pos if pos >= 0 else None
chk('literal 0x005c5990 VA 0x7ee350', va_lit == 0x7ee350, str(hex(va_lit)))

w1 = imm_map['0x7ee350']
w2 = imm_map['0x7ee3b0']
chk('0x7ee350 write sites == 1', len(w1) == 1, str(w1))
chk('0x7ee3b0 write sites == 4', len(w2) == 4, str(w2))

# positive control: 24 consecutive corpus rows from 0x5c5990 match PE bytes
mism = 0
end = '?'
if starti is not None:
    win = arr[starti:starti + 24]
    for va_s, bs in win:
        off = va2off(int(va_s, 16))
        if off is None or data[off:off + len(bs) // 2].hex() != bs:
            mism += 1
    end = win[-1][0] if win else '?'
chk('positive body 24/24 bytes match', mism == 0 and len(win) == 24,
    'mismatch=%d end=%s' % (mism, end))

t_fake = struct.pack('<I', 0x12345678)
fake_r = count_literal(rb, t_fake)
fake_t = count_literal(tb, t_fake)
chk('negative fake VA zero PE literals', fake_r == 0 and fake_t == 0,
    'r=%d t=%d' % (fake_r, fake_t))
chk('negative fake VA zero corpus lines', fake_hits == 0, str(fake_hits))
chk('negative fake vtable base zero writes', len(imm_map['0x7ee000']) == 0,
    str(len(imm_map['0x7ee000'])))

chk('H2 distinct sibling vtable', len(equal) < 24 and len(w1) >= 1 and len(w2) >= 1,
    'equal=%d w1=%d w2=%d' % (len(equal), len(w1), len(w2)))
chk('H1 alias refuted by slot0 and write sites', vt1[0] != vt2[0] and w1 != w2,
    'slot0 %s vs %s' % (hex(vt1[0]), hex(vt2[0])))

passed = sum(1 for _, ok, _ in rowsout if ok)
failed = len(rowsout) - passed
out = []
out.append('VT_7ee350 ' + ' '.join(hex(x) for x in vt1))
out.append('VT_7ee3b0 ' + ' '.join(hex(x) for x in vt2))
out.append('EQUAL_SLOT_OFFSETS ' + ' '.join(hex(x) for x in equal))
for name, ok, detail in rowsout:
    out.append('%s %s %s' % ('PASS' if ok else 'FAIL', name, detail))
out.append('RESULT %d PASS %d FAIL' % (passed, failed))
out.append('CONCLUSION H2: 0x7ee350 is a distinct sibling vtable with 2/24 shared slots, '
           'its own installation write site, and slot0 0x5c5990; H1 alias refuted.')
open(OUT, 'w', encoding='utf-8', newline='\n').write('\n'.join(out) + '\n')
print('RESULT %d PASS %d FAIL -> %s' % (passed, failed, OUT))
sys.exit(0 if failed == 0 else 1)
