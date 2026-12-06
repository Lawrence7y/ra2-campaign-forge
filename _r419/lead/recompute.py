#!/usr/bin/env python3
"""R419 lead independent recomputation. Read-only. All numbers measured from disk."""
import hashlib, os, re, struct, subprocess
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
R14 = ROOT / 'lead/next_re_20261117_r14'
CARD_A = ROOT / '_r419/S419-R419-A/EVIDENCE.md'
CARD_B = ROOT / '_r419/S419-R419-B/EVIDENCE.md'
CHECK = R14 / 'check_disc.py'
PTR = R14 / 'FACT_INDEX_CURRENT.md'
V657 = R14 / 'R17_R131_FACTINDEX_V657/FACT_INDEX.tsv'
V658 = R14 / 'R17_R131_FACTINDEX_V658/FACT_INDEX.tsv'
OK = FAIL = 0

def ck(name, cond, got=None):
    global OK, FAIL
    if cond:
        OK += 1
        print('PASS', name, '' if got is None else got)
    else:
        FAIL += 1
        print('FAIL', name, got)

def sha(b):
    return hashlib.sha256(b).hexdigest()

# ---------- Inputs and section table ----------
raw = EXE.read_bytes()
ck('EXE_SHA', sha(raw) == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', sha(raw))
ck('EXE_SIZE', len(raw) == 4825360, len(raw))
pe = pefile.PE(str(EXE), fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
secs = {}
for s in pe.sections:
    name = s.Name.rstrip(b'\0').decode(errors='replace')
    secs[name] = (ib + s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData)
ck('IMAGE_BASE', ib == 0x400000, hex(ib))
exp_sec = {
    '.text': (0x401000, 0x3df38d, 0x1000, 0x3e0000),
    '.rdata': (0x7e1000, 0x30074, 0x3e1000, 0x31000),
    '.data': (0x812000, 0x367be4, 0x412000, 0x6c000),
}
for n, v in exp_sec.items():
    ck('SECTION_' + n, secs.get(n) == v, secs.get(n))
def off(va):
    for a, vs, po, rs in secs.values():
        if a <= va < a + vs and va - a < rs:
            return po + (va - a)
    raise KeyError(hex(va))
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
def dis(va, size):
    o = off(va)
    return list(md.disasm(raw[o:o+size], va))
def ins(va):
    return next(i for i in dis(va, 16) if i.address == va)

# ---------- Card A: three constructor writes and misanchors ----------
for va, h, op in [
    (0x4019a6, 'c706b0167e00', 'dword ptr [esi], 0x7e16b0'),
    (0x4019ba, 'c70668167e00', 'dword ptr [esi], 0x7e1668'),
    (0x401953, 'c70668167e00', 'dword ptr [esi], 0x7e1668'),
]:
    i = ins(va)
    got = bytes(i.bytes).hex(), i.mnemonic, i.op_str
    ck('CTOR_WRITE_%x' % va, got[0] == h and got[1] == 'mov' and got[2].replace(' ', '').lower() == op.replace(' ', '').lower(), got)
def slots(va, n=18):
    o = off(va)
    return [struct.unpack_from('<I', raw, o + 4*k)[0] for k in range(n)]
for va in (0x7e16b1, 0x7e1669):
    arr = slots(va, 6)
    valid = 0
    for v in arr:
        if not (0x401000 <= v < 0x7e038d or 0x802000 <= v <= 0x802fff):
            break
        valid += 1
    ck('MISANCHOR_%x' % va, valid <= 2, (valid, [hex(x) for x in arr]))
ck('RANDOM_RDATA_WRITEPOINTS', raw.find(b'\xc7\x06' + struct.pack('<I', 0x7e1000), off(0x401000), off(0x401000)+0x3e0000) < 0, None)

# ---------- Card A: ten targeted write sites ----------
A_W = [0x473a12, 0x473a4f, 0x473a9b, 0x535a76, 0x75951e]
B_W = [0x47a9e3, 0x47aa10, 0x47aa3c, 0x535a8a, 0x759532]
VAL_A, VAL_B = 0x7e16b0, 0x7e1668
exp_group = {0x473a12: (VAL_A, 0x4739f0), 0x473a4f: (VAL_A, 0x473a30), 0x473a9b: (VAL_A, 0x473a80),
             0x535a76: (VAL_A, 0x535a70), 0x75951e: (VAL_A, 0x759510),
             0x47a9e3: (VAL_B, 0x47a9d0), 0x47aa10: (VAL_B, 0x47aa00), 0x47aa3c: (VAL_B, 0x47aa30),
             0x535a8a: (VAL_B, 0x535a70), 0x759532: (VAL_B, 0x759510)}
for va, (val, entry) in exp_group.items():
    i = ins(va)
    ck('TARGET_WRITE_%x' % va, bytes(i.bytes).hex() == 'c706' + struct.pack('<I', val).hex() and i.op_str.endswith(hex(val)), (bytes(i.bytes).hex(), i.op_str))
    win = dis(entry, 0x200)
    first_ret = next(x.address for x in win if x.mnemonic == 'ret')
    ck('WINDOW_RET_%x' % va, first_ret in (0x473a27, 0x473a73, 0x473aab, 0x535a96, 0x75953e, 0x47a9f1, 0x47aa26, 0x47aa45), hex(first_ret))
    writes = [x for x in win if x.address <= first_ret and bytes(x.bytes).hex().startswith('c706') and x.op_str.startswith('dword ptr [esi]')]
    ck('ESI_WRITE_%x' % va, any(x.address == va for x in writes), [hex(x.address) for x in writes])

# Function entry direct E8 callers, full .text.
text_va, text_vs, text_po, text_rs = secs['.text']
tb = raw[text_po:text_po+text_rs]
def e8_callers(target):
    # Card A counts E8 call sites by decoded target, not by raw displacement bytes.
    out = []
    o = text_po
    view = memoryview(raw)[o:o+text_rs]
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    for i in decoder.disasm(view, text_va):
        if i.mnemonic == 'call' and i.op_str == hex(target):
            out.append(i.address)
    return out
exp_entries = {0x4739f0: 15, 0x473a30: 0, 0x473a80: 0, 0x47a9d0: 0, 0x47aa00: 0,
               0x47aa30: 0, 0x535a70: 0, 0x759510: 0}
for entry, n in exp_entries.items():
    got = e8_callers(entry)
    ck('ENTRY_CALLERS_%x' % entry, len(got) == n, len(got))
    ck('MISANCHOR_CALLERS_%x' % (entry+1), len(e8_callers(entry+1)) == 0, len(e8_callers(entry+1)))
for target in A_W + B_W:
    ck('WRITEADDR_DIRECT_CALLERS_%x' % target, len(e8_callers(target)) == 0, len(e8_callers(target)))
# Cross-group call chain: three A-group entries each call 0x47aa30.
for entry in (0x4739f0, 0x473a30, 0x473a80):
    win = dis(entry, 0x100)
    has = any(x.mnemonic == 'call' and x.op_str == '0x47aa30' for x in win)
    ck('A_ENTRY_CALL_B_%x' % entry, has, None)
# Shared constructor pattern: same-si writes A then B in 0x535a70 / 0x759510.
for entry in (0x535a70, 0x759510):
    win = dis(entry, 0x100)
    img = []
    for x in win:
        if x.mnemonic == 'ret':
            break
        h = bytes(x.bytes).hex()
        if h.startswith('c706'):
            img.append((x.address, int(x.op_str.rsplit(',', 1)[1], 16)))
    expect = [(0x535a76 if entry == 0x535a70 else 0x75951e, VAL_A), (0x535a8a if entry == 0x535a70 else 0x759532, VAL_B)]
    ck('A_THEN_B_%x' % entry, img == expect, [(hex(a), hex(v)) for a, v in img])
# Byte-range immediate hits in four card windows.
ranges = {
    0x473a00: (0x473b00, {0x473a12: VAL_A, 0x473a4f: VAL_A, 0x473a9b: VAL_A}),
    0x47a980: (0x47aa80, {0x47a9e3: VAL_B, 0x47aa10: VAL_B, 0x47aa3c: VAL_B}),
    0x535a60: (0x535ad0, {0x535a76: VAL_A, 0x535a8a: VAL_B}),
    0x759500: (0x759580, {0x75951e: VAL_A, 0x759532: VAL_B}),
}
for start, (end, expect) in ranges.items():
    hit = []
    for va in range(start, end):
        try:
            i = ins(va)
        except StopIteration:
            continue
        if i.mnemonic == 'mov' and bytes(i.bytes).hex().startswith('c706') and i.op_str.startswith('dword ptr [esi]'):
            hit.append((va, int(i.op_str.rsplit(',', 1)[1], 16)))
    ck('RANGE_WRITES_%x' % start, hit == sorted(expect.items()), [(hex(a), hex(v)) for a, v in hit])

# ---------- Card B: pointer/version/gate state ----------
ptr_b = PTR.read_bytes(); ck('PTR_SHA', sha(ptr_b) == 'f766fb19d1a7e45d7768fe85a00a8b15512cde2650d32753d99d453c1b255bab', sha(ptr_b))
s657 = V657.read_bytes(); s658 = V658.read_bytes()
ck('V657_SHA', sha(s657) == '54ba09d84e44136f661a5d904a11ddd864629cd3302176f8bff8621babd0c1ef', sha(s657))
ck('V658_SHA', sha(s658) == '55b3474984efeed914e915f39eda4a208a9e45e725b4ee7dfec04f9da5ef6dac', sha(s658))
ck('V657_BYTES', len(s657) == 571709, len(s657))
ck('V658_BYTES', len(s658) == 572925, len(s658))
ck('V657_LF', s657.count(b'\n') == 75, s657.count(b'\n'))
ck('V658_LF', s658.count(b'\n') == 75, s658.count(b'\n'))
ck('CR_ZERO_ALL', all(x.count(b'\r') == 0 for x in (ptr_b, s657, s658)), None)
l657 = s657.decode('utf-8', 'replace').splitlines(); l658 = s658.decode('utf-8', 'replace').splitlines()
diffidx = [i for i, (a, b) in enumerate(zip(l657, l658)) if a != b]
ck('SINGLE_DIFF_LINE', diffidx == [1], [i+1 for i in diffidx])
f657 = l657[1].split('\t'); f658 = l658[1].split('\t')
ck('DIFF_FACT_ID', f657[0] == f658[0] == 'F01', (f657[0], f658[0]))
ck('DIFF_GRADE_SAME', f657[2] == f658[2] == '[已证]', (f657[2], f658[2]))
ck('NO_D7_KEYWORDS', all(k not in l658[1] for k in ('D7', '逐 fid', '逐fid', '底数')), None)
ck('V658_ONLY_ONE_FILE', sorted(p.name for p in V658.parent.iterdir()) == ['FACT_INDEX.tsv'], [p.name for p in V658.parent.iterdir()])
ck('V657_ONLY_ONE_FILE', sorted(p.name for p in V657.parent.iterdir()) == ['FACT_INDEX.tsv'], [p.name for p in V657.parent.iterdir()])
ck('V658_R294_APPEND', all(k in l658[1] for k in ('R294', '0x5d7ce0', 'e8e5b10a00')), None)
src = CHECK.read_text(errors='replace')
ck('C20_BLIND_SPOT_DECL', '已知盲区' in src and 'os.listdir' in src, None)
res = subprocess.run(['python3', str(CHECK)], cwd=str(R14), capture_output=True, text=True, timeout=120)
lines = res.stdout.splitlines()
fails = [x for x in lines if x.strip().startswith('FAIL')]
ck('GATE_EXIT_1', res.returncode == 1, res.returncode)
ck('GATE_TWO_FAIL', len(fails) == 2 and all('C16' in x for x in fails), fails)
ck('GATE_C19_C20_OK', any('C19 fact-layer link: ok' in x for x in lines) and any('C20 three-way ledger path: ok' in x for x in lines), None)

# ---------- Evidence file sanity ----------
ev_a = CARD_A.read_text(errors='replace'); ev_b = CARD_B.read_text(errors='replace')
ck('EVIDENCE_A_VERDICT', 'H2 优先' in ev_a and 'H3' in ev_a, None)
ck('EVIDENCE_B_VERDICT', '维持 V657' in ev_b and 'C20' in ev_b, None)

print('TOTAL', OK + FAIL, 'PASS', OK, 'FAIL', FAIL)
raise SystemExit(1 if FAIL else 0)
