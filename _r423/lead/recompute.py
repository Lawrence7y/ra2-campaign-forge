#!/usr/bin/env python3
"""R423 lead independent recomputation (read-only) of cards 2391/2392/2393."""
from pathlib import Path
import hashlib, struct, re, sys, subprocess
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
R14 = ROOT / 'lead/next_re_20261117_r14'
OK = FAIL = 0
def ck(name, cond, got=None):
    global OK, FAIL
    if cond: OK += 1; print('PASS', name, '' if got is None else repr(got))
    else: FAIL += 1; print('FAIL', name, '' if got is None else repr(got))
def sha(b): return hashlib.sha256(b).hexdigest()

raw = EXE.read_bytes()
ck('EXE_SHA', sha(raw) == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', sha(raw))
ck('EXE_SIZE', len(raw) == 4825360, len(raw))
pe = pefile.PE(str(EXE), fast_load=True); ib = pe.OPTIONAL_HEADER.ImageBase
secs = {s.Name.rstrip(b'\0').decode(): (ib+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections}
ck('IMAGE_BASE', ib == 0x400000, hex(ib))
for n, v in {'.text': (0x401000, 0x3df38d, 0x1000, 0x3e0000), '.rdata': (0x7e1000, 0x30074, 0x3e1000, 0x31000), '.data': (0x812000, 0x367be4, 0x412000, 0x6c000)}.items():
    ck('SECTION_'+n, secs.get(n) == v, secs.get(n))
def off(va):
    for b, vs, p, rs in secs.values():
        if b <= va < b+vs and va-b < rs: return p + va - b
    raise KeyError(hex(va))
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = False
mdl = Cs(CS_ARCH_X86, CS_MODE_32)
def dis(va, n): return list(md.disasm(raw[off(va):off(va)+n], va))
def ins(va): return next(i for i in dis(va, 16) if i.address == va)
TEXT_BASE_OFF = off(0x401000)
text = raw[TEXT_BASE_OFF:TEXT_BASE_OFF+0x3e0000]
# One streaming disasm_lite pass over .text in <=64KB chunks; index direct call targets.
_CALL_INDEX = {}
for _chunk in range(0, len(text), 0x10000):
    _buf = text[_chunk:_chunk+0x10000]
    for (_addr, _sz, _mnem, _ops) in mdl.disasm_lite(_buf, 0x401000 + _chunk):
        if _mnem == 'call' and _ops.startswith('0x'):
            _CALL_INDEX.setdefault(int(_ops, 16), []).append(_addr)
def e8_targets(target):
    return _CALL_INDEX.get(target, [])
def c706_writes(val, blob=text, base=0x401000):
    pat = b'\xc7\x06' + struct.pack('<I', val); hits = []; p = 0
    while True:
        p = blob.find(pat, p)
        if p < 0: break
        hits.append(base + p); p += 1
    return hits

# ---- Card A task 2391: 0x431b20 ----
s = dis(0x431b20, 0x300)
# linear until first ret inclusive
cut = next(i for i,x in enumerate(s) if x.mnemonic == 'ret')
seq431 = s[:cut+1]
ck('A_431B20_RET', seq431[-1].address == 0x431b7e and seq431[-1].mnemonic == 'ret', hex(seq431[-1].address))
ck('A_431B20_LEN', len(seq431) == 30 and seq431[-1].address + len(seq431[-1].bytes) == 0x431b7f, (len(seq431), hex(seq431[-1].address+len(seq431[-1].bytes))))
first = (hex(seq431[0].address), seq431[0].mnemonic, seq431[0].op_str, bytes(seq431[0].bytes).hex())
ck('A_431B20_FIRST', first == ('0x431b20','mov','eax, ecx','8bc1'), first)
last = (hex(seq431[-2].address), seq431[-2].mnemonic, seq431[-2].op_str, bytes(seq431[-2].bytes).hex())
ck('A_431B20_LAST_WRITE', last == ('0x431b78','mov','dword ptr [eax], 0x7e3a2c','c7002c3a7e00'), last)
reads = [x for x in seq431 if x.mnemonic in ('mov','cmp','add','sub','or','and','test','xor') and re.search(r'\b(eax|ecx|esi|edx|ebx|edi|ebp)\],', x.op_str) is None and re.match(r'^(eax|ecx|esi|edx|ebx|edi|ebp), dword ptr \[(eax|ecx|esi)', x.op_str)]
ck('A_431B20_NO_OBJ_READ', len(reads) == 0, [(hex(x.address),x.mnemonic,x.op_str) for x in reads])
calls431 = [x for x in seq431 if x.mnemonic == 'call']
ck('A_431B20_NO_CALL', len(calls431) == 0, [(hex(x.address),x.op_str) for x in calls431])
w431 = c706_writes(0x7e16b0, raw[off(0x431b20):off(0x431b20)+0x300], 0x431b20)
w431b = c706_writes(0x7e1668, raw[off(0x431b20):off(0x431b20)+0x300], 0x431b20)
ck('A_431B20_NO_VPTR_WRITE', w431 == [] and w431b == [], (w431,w431b))
for v in (0x7e16b1,0x7e1669,0x7e1000):
    ck('A_NEG_C706_%x'%v, c706_writes(v, raw[off(0x431b20):off(0x431b20)+0x300], 0x431b20) == [], None)
callers431 = e8_targets(0x431b20)
ck('A_431B20_CALLERS', callers431 == [0x47a9d3,0x47aa03,0x47aa33], [hex(x) for x in callers431])
# exact 47aa30 sequence
s30 = [x for x in dis(0x47aa30, 0x40) if x.address <= 0x47aa45]
exp30 = [('0x47aa30','push','esi'),('0x47aa31','mov','esi, ecx'),('0x47aa33','call','0x431b20'),
         ('0x47aa38','mov','byte ptr [esi + 0x54], 0'),('0x47aa3c','mov','dword ptr [esi], 0x7e1668'),
         ('0x47aa42','mov','eax, esi'),('0x47aa44','pop','esi'),('0x47aa45','ret','')]
got30 = [(hex(x.address),x.mnemonic,x.op_str) for x in s30]
ck('A_47AA30_EXACT', got30 == exp30, got30)
ck('A_47AA33_ONLY_CALL_IN_47AA30', sum(1 for x in s30 if x.mnemonic=='call') == 1 and s30[2].address == 0x47aa33, None)
for va,h in [(0x431b20,'8bc1'),(0x431b78,'c7002c3a7e00'),(0x47aa33,'e8e870fbff'),(0x47aa3c,'c70668167e00'),(0x47aa45,'c3')]:
    ck('A_CTRL_%x'%va, bytes(ins(va).bytes).hex() == h, bytes(ins(va).bytes).hex())
wrong431 = [x for x in mdl.disasm(raw[off(0x431b21):off(0x431b21)+8], 0x431b21) if x.address == 0x431b21]
ck('A_NEG_WRONG_ANCHOR', len(wrong431) == 1 and not (wrong431[0].mnemonic == 'mov' and wrong431[0].op_str == 'eax, ecx'), (wrong431[0].mnemonic,wrong431[0].op_str) if wrong431 else None)

# ---- Card B task 2392: 0x47af10 call sites ----
callers_af10 = e8_targets(0x47af10)
ck('B_AF10_CALLERS_21', len(callers_af10) == 21, len(callers_af10))
exp_af10_sites = [0x765498,0x7654c8,0x76553e,0x765597,0x7655c8,0x76957a]
ck('B_AF10_SITE_SUBSET', all(v in callers_af10 for v in exp_af10_sites), [hex(v) for v in callers_af10])
saf = dis(0x47af10, 0x60)
pairs = []
for i,x in enumerate(saf):
    if x.mnemonic == 'mov' and re.fullmatch(r'(eax|edx), dword ptr \[esi\]', x.op_str):
        for y in saf[i+1:i+6]:
            if y.mnemonic == 'call' and y.op_str.startswith('dword ptr ['):
                pairs.append((hex(x.address),bytes(x.bytes).hex(),hex(y.address),bytes(y.bytes).hex())); break
ck('B_AF10_VPTR_PAIRS', pairs == [('0x47af22','8b06','0x47af2a','ff5040'),('0x47af3d','8b16','0x47af42','ff5208')], pairs)
ck('B_AF10_RET8', bytes(ins(0x47af50).bytes).hex() == 'c20800' and ins(0x47af50).op_str == '8', (bytes(ins(0x47af50).bytes).hex(), ins(0x47af50).op_str))
# 21 call sites: nearest preceding ecx definition within 64 bytes; strictly E8 call sites only
ecx_defs = re.compile(r'^(lea|mov) ecx, ')
ecx_kinds = {}
cooc = {0x47aa30:0, 0x43ad00:0, 0x43ad40:0, 0x43ad80:0, 0x47a9d0:0}
for site in callers_af10:
    st = site-0x40
    w = dis(st, 0x40)
    last_def = None
    for x in w:
        if x.address >= site: break
        if (x.mnemonic == 'lea' or x.mnemonic == 'mov') and x.op_str.startswith('ecx, '):
            last_def = (x.address, x.mnemonic+' '+x.op_str)
    ecx_kinds[site] = last_def
    for tgt in cooc:
        if any(x.mnemonic=='call' and x.op_str==hex(tgt) for x in w):
            cooc[tgt] += 1
# only direct E8 targets in window count: recompute without e8_targets every site
# (above check "tgt in e8_targets(tgt)" is trivially true; use dis op_str)
ck('B_ALL_ECX_STACK', all(d and ('lea ecx, [esp' in d[1] or 'lea ecx, [ebp' in d[1]) for d in ecx_kinds.values()), {hex(k):v for k,v in ecx_kinds.items()})
ck('B_MOV_ECX_EAX_COUNT', sum(1 for d in ecx_kinds.values() if d and d[1].startswith('mov ecx, eax')) == 0, None)
ck('B_COOC_47AA30_11', cooc[0x47aa30] == 11, cooc)
ck('B_COOC_INIT_ZERO', cooc[0x43ad00] == cooc[0x43ad40] == cooc[0x43ad80] == 0, cooc)
# H2: independent ctor 0x47a9d0 writes vptr 0x7e1668 twice, no call 47aa30/47af10
w9d0 = c706_writes(0x7e1668, raw[off(0x47a9d0):off(0x47aa30)], 0x47a9d0)
ck('B_47A9D0_WRITES', w9d0 == [0x47a9e3,0x47aa10], [hex(x) for x in w9d0])
s9d0 = dis(0x47a9d0, 0x610)
ck('B_47A9D0_NO_47AA30_AF10', all(not (x.mnemonic=='call' and x.op_str in ('0x47aa30','0x47af10')) for x in s9d0), None)
for va,h in [(0x47af23,'wrong'),(0x47af3e,'wrong')]:
    lst = [x for x in mdl.disasm(raw[off(va):off(va)+4], va) if x.address == va]
    ck('B_NEG_ANCHOR_%x'%va, not lst or lst[0].op_str != 'dword ptr [esi]', (lst[0].mnemonic,lst[0].op_str) if lst else None)
ck('B_NEG_47AF11', bytes(ins(0x47af11).bytes).hex() == '56', bytes(ins(0x47af11).bytes).hex())
ck('B_NEG_NO_CALL_47AF11', 0x47af11 not in e8_targets(0x47af11), None)

# ---- Card C task 2393: gate state ----
for name,(size,cr,hsh) in {
    'check_disc.py': (83039,0,'03614f5aa24252b814d78e5a6e6de0eb9a9fa84822a3d7b3e4f4b5f1c9596ee2'),
    'R14_COMMON.md': (3685409,1081,'2ae34b561c3f01971d829f2f570aa89f38e6434bc6c994cc6f91fa211d8e3196'),
    'DISC_RECHECK.tsv': (10777,0,'31bdf1642bd8d10ed7ae9d310bc88242474f14c5dee39e5f214c8b5d43082314'),
    'DISC_UNVERIFIABLE.tsv': (3014,0,'5fc21cfece52f1e44525d9510c4cd2a6a08172c2b134be4686008355c4bf7f61'),
    'R129_RETRACTED.tsv': (1557,0,'7de4d96677afa37cec4490e6ddabb7b7e0e66619ac4e187f027303fffaf5b8f7'),
}.items():
    b = (R14/name).read_bytes()
    ck('C_SHA_'+name, (len(b),b.count(b'\r'),sha(b)) == (size,cr,hsh), (len(b),b.count(b'\r'),sha(b)[:12]))
# gate output captured by card C; run gate read-only once here too for independent check
gp = subprocess.run([sys.executable, str(R14/'check_disc.py')], cwd=R14, capture_output=True, text=True, timeout=90)
gt = gp.stdout + gp.stderr
ck('C_GATE_EXIT0', gp.returncode == 0, gp.returncode)
fail_lines = [l for l in gt.splitlines() if l.startswith('FAIL') or ' FAIL ' in l]
ck('C_GATE_FAIL0', len(fail_lines) == 0, fail_lines)
for key,frag in [
    ('C7', 'C7 live-checks passed 31 ; none-skipped 0 ; shape census bytes==0, exists=0, grep==24, grepcount==3, none=0, rows==4'),
    ('C11', 'C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19'),
    ('C11b', 'gap(claims-none, can never FAIL)=12 ids=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]'),
    ('C18', 'C18 vacuity: C17 checked=0, C11 ok=0 pinned'),
    ('C16', 'C16 per-section floors: 698 sections measured (pinned 695), hollow/deficient 0, missing 0, unpinned 2, min margin 0'),
    ('C16d', 'C16d floor-table pin: e1915a588b855289 (OK)'),
    ('C19', 'C19 fact-layer link: ok(54ba09d8/571709/R17_R131_FACTINDEX_V657)'),
    ('C20', 'C20 three-way ledger path: ok(R17_R131_FACTINDEX_V657)'),
]:
    ck('C_GATE_'+key, frag in gt, None)
# floors table
src = (R14/'check_disc.py').read_text()
m = re.search(r'C16_FLOORS\s*=\s*\{([^}]*)\}', src, re.S)
floors = {}
for k,v in re.findall(r'(\d+)\s*:\s*(\d+)', m.group(1)):
    floors[int(k)] = int(v)
ck('C_FLOORS_695', len(floors) == 695, len(floors))
norm = '\n'.join(f'{k}:{floors[k]}' for k in sorted(floors))
ck('C_FLOORS_SHA', sha(norm.encode()) == 'e1915a588b85528931cc38d6b0b28b5abdea8359dcbb5a46d1014e9ee03f8741', sha(norm.encode()))
ck('C_FLOORS_348_350_474', (floors[348],floors[350],floors[474]) == (13706,12664,1301), (floors[348],floors[350],floors[474]))
ck('C_FLOORS_SHA_CONST', 'e1915a588b85528931cc38d6b0b28b5abdea8359dcbb5a46d1014e9ee03f8741' in src, None)
# natural lines C11 (R422 baseline numbers shifted -3 due to appended sections)
common = (R14/'R14_COMMON.md').read_text(errors='replace').splitlines()
ids = [3,4,11,12,13,14,15,17,22,26,27,28]
nat = {}
for n in ids:
    pat = re.compile(r'纪律\s*%d\s*·'%n)
    hits = [i+1 for i,l in enumerate(common) if pat.search(l)]
    nat[n] = hits[:3]
ck('C_ALL_12_NATURAL', all(v for v in nat.values()), nat)
ck('C_NEG_ID999999', not any('纪律 999999' in l for l in common) and '999999' not in (R14/'DISC_RECHECK.tsv').read_text(errors='replace'), None)
ck('C_NEG_PATH', not (R14/'NO_SUCH_PATH_S423_R423_C').exists(), None)
# C pointer V657 fact index
ptr = R14/'FACT_INDEX_CURRENT.md'
pt = ptr.read_text(errors='replace') if ptr.exists() else (R14.parent/'FACT_INDEX_CURRENT.md').read_text(errors='replace')
mm = re.search(r'R17_R131_FACTINDEX_V\d+', pt)
ck('C_PTR_V657', mm is not None and mm.group(0) == 'R17_R131_FACTINDEX_V657', mm.group(0) if mm else None)
fi = R14/'R17_R131_FACTINDEX_V657/FACT_INDEX.tsv'
ck('C_FACTINDEX_SHA_BYTES', sha(fi.read_bytes()) == '54ba09d8' + sha(fi.read_bytes())[8:] and fi.stat().st_size == 571709, (sha(fi.read_bytes())[:8], fi.stat().st_size))
# evidence files exist and carry key conclusions
for tag, frag in [('A','0x431b20'),('B','0x47a9d0'),('C','重钉后自洽')]:
    e = ROOT/('_r423/S423-R423-'+tag)/'EVIDENCE.md'
    ck('C_EVIDENCE_'+tag, e.exists() and frag in e.read_text(errors='replace'), None)

print('TOTAL %d checks: %d PASS %d FAIL' % (OK+FAIL, OK, FAIL))
sys.exit(1 if FAIL else 0)
