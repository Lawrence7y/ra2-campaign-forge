"""R295 round12 lead rule-D recomputation. Read-only, no gamemd launch, no whole-text detail disasm."""
import os, sys, re, hashlib, json
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r295')
from lib295 import Corpus

ROOT = '/home/t628/projects/ra2-campaign-forge'
PE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
COR = os.path.join(ROOT, '_r281_lead/insn.tsv')
EXPECT_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_COR = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
FUNCS = [0x5d05f0, 0x5d0660, 0x5d06c0, 0x5d07e0, 0x5d07f0, 0x5d0ae0, 0x5d0d40, 0x5d1460]
EXPECT_END = [0x5d0609, 0x5d066a, 0x5d06ca, 0x5d07ea, 0x5d0836, 0x5d0b13, 0x5d0d73, 0x5d1493]
EXPECT_INSN = [10, 4, 4, 4, 35, 26, 26, 26]

P = F = 0
def chk(cond, label, detail=''):
    global P, F
    if cond:
        P += 1; print('PASS', label, detail)
    else:
        F += 1; print('FAIL', label, detail)

def sha(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()

print('== input integrity ==')
chk(sha(PE) == EXPECT_PE, 'PE_SHA', sha(PE))
chk(sha(COR) == EXPECT_COR, 'CORPUS_SHA', sha(COR))
c = Corpus()
chk(c.N == 1392706, 'CORPUS_LINES', str(c.N))

print('== per-function TSV recompute ==')
for k, s in enumerate(FUNCS):
    e = c.fend(s)
    body = c.body(s, e)
    calls = [(hex(a), mn, op) for a, bs, mn, op in body if mn in ('call', 'jmp')]
    disp = []
    for a, bs, mn, op in body:
        for m in re.finditer(r'\[(?:esp|ebp|ecx|edx)\s*(?:[+-]\s*0x[0-9a-f]+)?\]', op):
            disp.append((hex(a), op))
    chk(e == EXPECT_END[k], 'F%d_END' % k, 'got=%#x exp=%#x' % (e, EXPECT_END[k]))
    chk(len(body) == EXPECT_INSN[k], 'F%d_INSN' % k, 'got=%d exp=%d' % (len(body), EXPECT_INSN[k]))
    chk(calls == [], 'F%d_TSV_CALLS_ZERO' % k, str(calls))
    print('  F%d %#x disp_refs=%d' % (k, s, len(disp)))

print('== deliverable file integrity ==')
artifacts = {
    'a/evidence_a.py': 'eb753c378388f18cb7028fba',
    'a/result_a.txt': '436fc1c819f0ed8c57694cef',
    'b/evidence_b.py': '38cbf703b3f2b8af5d2c7facc6331dd2ed9f1694342e2f940856765d31e3537f',
    'b/result_b.txt': '6c3b7e079e6fdff4882deab7fb84ee223af86e4893a95a7aeaa5f0552f874721',
}
for rel, pre in artifacts.items():
    fp = os.path.join(ROOT, '_r295/round12', rel)
    got = sha(fp)
    chk(got.startswith(pre[:24]), 'SHA_' + rel.replace('/', '_'), got)

# Card B SUMMARY_B self-report versus actual hash: precision check.
sb = os.path.join(ROOT, '_r295/round12/b/SUMMARY_B.md')
actual = sha(sb)
txt = open(sb, encoding='utf-8', errors='replace').read()
m = re.search(r'SUMMARY_B\.md\s+([0-9a-f]{64})', txt)
chk(m is not None, 'B_SUMMARY_HAS_HASH_LINE')
if m:
    chk(m.group(1) == actual, 'B_SUMMARY_HASH_SELF_CONSISTENT', 'reported=%s actual=%s' % (m.group(1), actual))

# SUMMARY verdict lines
for d, token in [('a', 'HELPER_VERDICT=H1'), ('b', 'CALLGRAPH_VERDICT=H1')]:
    fp = os.path.join(ROOT, '_r295/round12/%s/SUMMARY_%s.md' % (d, d.upper()))
    txt = open(fp, encoding='utf-8', errors='replace').read()
    chk(token in txt, 'VERDICT_' + d, token)
    chk('`' not in txt, 'NO_BACKTICK_' + d)

print('== positive and negative controls recomputed from TSV ==')
# 0x5d0611 -> 0x7c8b3d
r = c.at(0x5d0626)
chk(r is not None and r[2] == 'call' and r[3] == '0x7c8b3d', 'NEGCTRL_CALL_5d0626', str(r))
r = c.at(0x528c13)
chk(r is not None and r[2] == 'call' and r[3] == '0x7b5440', 'POSCTRL_CALL_528c13', str(r))

print('== table mapping recompute (raw PE dwords) ==')
import pefile
pe = pefile.PE(PE)
data = open(PE, 'rb').read()
sections = [(s.VirtualAddress, s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData), s.PointerToRawData) for s in pe.sections]
def va2off(va):
    rva = va - 0x400000
    for lo, hi, raw in sections:
        if lo <= rva < hi:
            return raw + rva - lo
    return None
def dword(va):
    o = va2off(va)
    if o is None:
        return None
    return int.from_bytes(data[o:o+4], 'little')
def in_text(va):
    return 0x401000 <= va <= 0x7e038d
tables = []
for va in range(0x7ee800, 0x7eec00, 4):
    col = dword(va - 4)
    if col is None or not in_text(col):
        continue
    slots = [dword(va + 4 * i) for i in range(7)]
    if all(x is not None and in_text(x) for x in slots):
        tables.append((va, col, slots))
chk(len(tables) >= 23, 'TABLE_COUNT_AT_LEAST_23', str(len(tables)))
print('  note: loose filter counts 63; strict COL-chain + seven-slot rule from round11 reported 23, family not closed')
for va, col, slots in tables:
    for s in FUNCS:
        if s in slots:
            idx = slots.index(s)
            exp_pair = {
                0x5d05f0: 6, 0x5d0660: 6, 0x5d06c0: 6, 0x5d07e0: 6,
                0x5d07f0: 1, 0x5d0ae0: 1, 0x5d0d40: 1, 0x5d1460: 1,
            }[s]
            chk(idx == exp_pair, 'SLOT_%x_AT_%x' % (s, va), 'got=%d exp=%d' % (idx, exp_pair))
sib = dword(0x7eeaf4 + 4)
sib6 = dword(0x7eeaf4 + 24)
chk(sib == 0x5d1460, 'FOURTH_SIB_SLOT1', hex(sib or 0))
chk(sib6 == 0x5d07e0, 'FOURTH_SIB_SLOT6', hex(sib6 or 0))

print('== SUMMARY ==')
print('LEAD_RECOMPUTE %d PASS %d FAIL' % (P, F))
print('DONE')
