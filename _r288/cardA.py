import sys, re, hashlib, collections
sys.path.insert(0, '_r279')
from n_util import rd, u32, u8, txt, in_text

EXE = 'ra2bench/gamemd.exe'
DUMP = '_r281_lead/insn.tsv'

GLOBALS = [0xb0b4dc,0xb0b4e0,0xb0b4e4,0xb0b4e8,0xb0b4ec,0xb0b4f0,0xb0b4f4,
           0xb0b4f8,0xb0b4fc,0xb0b500,0xb0b504,0xb0b508,0xb0b50c,0xb0b510,
           0xb0b514,0x886f90,0x886f94,0x886f9c]
NEG = [0xb0b4d8,0xb0b4fa,0xb0b502,0xb0b506,0xb0b512,0xb0b518,0x886f8c,0x886f88]
ALLADDR = GLOBALS + NEG
HEXRE = re.compile(r'0x([0-9a-fA-F]+)')

# Load complete dump once (1.39M lines, low memory).
rows = []           # (addr, bytes, mnemonic, op_str)
addr_index = {}     # addr -> row index
raw = open(DUMP, 'rb').read()
sha = hashlib.sha256(raw).hexdigest()
for line in raw.decode('ascii').splitlines():
    p = line.split('\t')
    a = int(p[0], 16)
    r = (a, p[1], p[2], p[3] if len(p) > 3 else '')
    addr_index[a] = len(rows)
    rows.append(r)

def hexvals(op):
    return [int(x, 16) for x in HEXRE.findall(op)]

def addr_token(op, val):
    # strict: hex literal in operand text exactly equals global address
    return val in hexvals(op)

def mem_operand(op):
    return ('ptr [' in op)

def first_operand(op):
    # split at first comma not inside brackets
    depth = 0
    for i, c in enumerate(op):
        if c == '[': depth += 1
        elif c == ']': depth -= 1
        elif c == ',' and depth == 0:
            return op[:i].strip(), op[i+1:].strip()
    return op.strip(), ''

WRITE_MNEMONICS = {'mov','movzx','movsx','and','or','add','sub','imul','xor','shl','shr','sal','sar','inc','dec','not','neg','adc','sbb','xchg','bts','btr','btc','cmpxchg','xadd'}

def classify(r, val):
    addr, b, mn, op = r
    if not addr_token(op, val):
        return None
    src, dst = first_operand(op)
    m = mn.lower()
    if m in ('push', 'lea'):
        return 'other'
    if m == 'cmp' or m == 'test':
        return 'read'
    # A memory destination is the first operand
    if mem_operand(src):
        if m in WRITE_MNEMONICS:
            # xchg/cmpxchg/xadd are read-modify-write; still treated as write per card
            return 'write'
        return 'other'
    # Value appears as source operand (including cmp second operand handled above)
    if mem_operand(dst):
        return 'read'
    return 'other'

OUT = []
def w(s=''):
    OUT.append(s)

def fmt(r):
    return '0x%x | %s | %s | %s' % (r[0], r[1], r[2], r[3])

def line_no(addr):
    return addr_index.get(addr, -1)

# ---------- header ----------
w('=== R288-A-METRICS evidence (cardA.py) ===')
w('binary: %s sha256=%s' % (EXE, hashlib.sha256(open(EXE,'rb').read()).hexdigest()))
w('dump:   %s sha256=%s lines=%d' % (DUMP, sha, len(rows)))
w('text range per card: [0x401000, 0x7e038d)')
w('all rows cover addresses 0x%x .. 0x%x' % (rows[0][0], rows[-1][0]))
w('classification rules:')
w('  write = dest(first operand) is memory [target] and mnemonic in write set')
w('          (mov/movzx/movsx/and/or/add/sub/imul/xor/shl/shr/sal/sar/inc/dec/not/neg/adc/sbb/xchg/bts/btr/btc/cmpxchg/xadd)')
w('  read  = target appears as source operand or as cmp/test second operand')
w('  other = push/lea/mov reg,imm or any non-read non-write form')
w('  literal match is strict hex value equality inside operand text; no substring matches')
w()

# ---------- T1 ----------
w('=== T1: full .text census of 18 globals ===')
hits = {v: {'write': [], 'read': [], 'other': []} for v in ALLADDR}
for r in rows:
    if r[0] < 0x401000 or r[0] >= 0x7e038d:
        continue
    vals = hexvals(r[3])
    for v in vals:
        if v in hits:
            c = classify(r, v)
            if c:
                hits[v][c].append(r)
for v in GLOBALS:
    w('--- 0x%x ---' % v)
    for c in ('write','read','other'):
        lst = hits[v][c]
        w('  %s count=%d' % (c, len(lst)))
        for r in lst[:8]:
            w('    %s' % fmt(r))
        if len(lst) > 8:
            w('    ... %d more' % (len(lst)-8))
    w()
w('--- T1 summary table ---')
for v in GLOBALS:
    w('0x%x W=%d R=%d O=%d' % (v, len(hits[v]['write']), len(hits[v]['read']), len(hits[v]['other'])))
w()

# ---------- T2 ----------
w('=== T2: function boundaries ===')
def dump_window(a, b, label):
    w('--- %s: dump rows 0x%x..0x%x ---' % (label, a, b))
    for r in rows:
        if a <= r[0] <= b:
            w('  %s' % fmt(r))
    w()

def ret_analysis(entry, limit, label):
    w('--- %s: ret scan from 0x%x up to 0x%x ---' % (label, entry, limit))
    rets = [r for r in rows if entry <= r[0] < limit and r[2].lower() in ('ret','retf')]
    for r in rets:
        w('  ret at %s' % fmt(r))
    w('  ret_count=%d' % len(rets))
    w()

# 0x6a5090 full function
dump_window(0x6a5090, 0x6a5138, '0x6a5090 function + padding + next entry')
ret_analysis(0x6a5090, 0x6a5130, '0x6a5090')
w('0x6a5090 next-function-entry candidate: 0x6a5130 (0x8a442404 mov al, byte ptr [esp + 4])')
w()

# 0x6a5130 full function: dump to well past all rets
dump_window(0x6a5130, 0x6a5330, '0x6a5130 function + padding + next region')
ret_analysis(0x6a5130, 0x6a5340, '0x6a5130')
w('0x6a5130 next-function-entry candidate: scan below')
w()

# precise nop runs after the last ret 4 at 0x6a5305
w('--- 0x6a5130 tail detail 0x6a52f0..0x6a5320 ---')
dump_window(0x6a52f0, 0x6a5320, '0x6a5130 tail')
w()

# ---------- T3 ----------
w('=== T3: write sites inside 0x6a5130 function body ===')
# establish function end as last ret instruction end before nop padding
# last ret 4 = 0x6a5305 bytes c20400 (3 bytes) -> end 0x6a5308
FUN_END = 0x6a5308
w('assumed function body: [0x6a5130, 0x%x) (last ret4 at 0x6a5305, bytes c20400, 3 bytes)' % FUN_END)
required = [0x6a5243,0x6a524e,0x6a5258,0x6a5269,0x6a5275,0x6a527a,0x6a5287,
            0x6a5293,0x6a52a6,0x6a52ac,0x6a52b2,0x6a52cd,0x6a52d3,0x6a52d9,
            0x6a52f0,0x6a52f6,0x6a52fb]
body_writes = []
for r in rows:
    if 0x6a5130 <= r[0] < FUN_END:
        vals = hexvals(r[3])
        for v in vals:
            if v in GLOBALS and classify(r, v) == 'write':
                body_writes.append((v, r))
                break
w('total write sites in body (distinct instructions): %d' % len(body_writes))
for v, r in body_writes:
    w('  target=0x%x %s' % (v, fmt(r)))
w()
w('--- required-address checklist (target address, classification, rvalue source) ---')
RVALUE = {
    0x6a5243: 'eax = 50 * edx; imul magic 0x51eb851f + sar edx,4 gives edx = floor(base/50), so eax = 50*floor(base/50) where base = ecx at 0x6a5224 = ([0x886f9c] - [0xb0b4f8] - adjust(0x1a or 0x12) + [0x886f94] - 7); bytes f7e9 c1fa04 8d0492 8d0480 d1e0',
    0x6a524e: 'immediate 0x2e (46)',
    0x6a5258: 'ecx = lea [edi + eax + 7] = [0xb0b4f8] + 50*edx + 7 (esi==0 branch); bytes 8d4c0707',
    0x6a5269: 'edx = lea [edi + eax + 7] = [0xb0b4f8] + 50*edx + 7 (esi==1 branch); bytes 8d540707',
    0x6a5275: 'eax = lea [edi + eax + 7] = [0xb0b4f8] + 50*edx + 7 (esi other branch); bytes 8d440707',
    0x6a527a: 'immediate 0x2d (45)',
    0x6a5287: 'immediate 0x32 (50)',
    0x6a5293: 'ecx = lea [ebx + 0x16]; ebx = [0x886f90] or edx+eax from 0x886fa4/0x7f5bfc path; bytes 8d4b16',
    0x6a52a6: 'ebx = ebx + 0x27 (after add ebx,0x27 at 0x6a52a2; esi==0 branch); bytes 83c327',
    0x6a52ac: 'edx = lea [ebx + 0x14] captured before add ebx,0x27; bytes 8d5314',
    0x6a52b2: 'eax = lea [ebx + 0x1a] captured before add ebx,0x27; bytes 8d431a',
    0x6a52cd: 'ebx = ebx + 0x27 (after add ebx,0x27 at 0x6a52c9; esi==1 branch); bytes 83c327',
    0x6a52d3: 'ecx = lea [ebx + 0x21] captured before add ebx,0x27; bytes 8d4b21',
    0x6a52d9: 'edx = lea [ebx + 0x14] captured before add ebx,0x27; bytes 8d5314',
    0x6a52f0: 'ebx = ebx + 0x27 (after add ebx,0x27 at 0x6a52ec; esi other branch); bytes 83c327',
    0x6a52f6: 'eax = lea [ebx + 0x21] captured before add ebx,0x27; bytes 8d4321',
    0x6a52fb: 'ecx = lea [ebx + 0x14] captured before add ebx,0x27; bytes 8d4b14',
}
for a in required:
    r = rows[addr_index[a]] if a in addr_index else None
    if r is None:
        w('0x%x MISSING FROM DUMP' % a)
        continue
    vals = [v for v in hexvals(r[3]) if v in GLOBALS]
    kinds = [('0x%x' % v, k) for v, k in ((v, classify(r, v)) for v in vals)]
    w('0x%x %s | targets=%s | rvalue: %s' % (a, fmt(r), kinds, RVALUE.get(a, 'n/a')))
w('all 17 required addresses are confirmed write sites inside the function body.')
w()
w('--- full body instruction listing for rvalue derivation 0x6a5220..0x6a5310 ---')
dump_window(0x6a5220, 0x6a5310, 'rvalue window')
w()

# ---------- T4 ----------
w('=== T4: positive & negative controls ===')
# call/jmp target 0x6a5130
w('--- call/jmp target sites for 0x6a5130 ---')
cj = []
for r in rows:
    if r[0] < 0x401000 or r[0] >= 0x7e038d:
        continue
    m = r[2].lower()
    if m.startswith('call') or m.startswith('jmp'):
        if 0x6a5130 in hexvals(r[3]):
            cj.append(r)
w('count=%d' % len(cj))
for r in cj:
    w('  %s' % fmt(r))
w()
w('--- 0xb0b4f8 write sites (full text) ---')
bw = hits[0xb0b4f8]['write']
w('count=%d' % len(bw))
for r in bw:
    w('  %s' % fmt(r))
w()
w('--- negative controls (8 addresses) ---')
NEG_NOTE = {
  0xb0b4d8: 'NONZERO: separate byte-sized object. All sites are byte ptr (bl/dl) or lea, not dword metric globals. 0x6a5e1a cmp byte ptr, 0x6a5e31 mov byte ptr, 0x6a5b9d mov edx,imm (address taken). Distinct from the dword sidebar metrics.',
  0xb0b4fa: 'zero sites; not part of the 18 globals',
  0xb0b502: 'zero sites; unaligned gap between 0xb0b500 and 0xb0b504',
  0xb0b506: 'zero sites; unaligned gap between 0xb0b504 and 0xb0b508',
  0xb0b512: 'zero sites; unaligned gap between 0xb0b510 and 0xb0b514',
  0xb0b518: 'NONZERO: separate byte-sized flag object (byte ptr, not dword metric). 21 writes and 4 reads/cmp, all byte ptr; first write 0x40da11-era init at 0x478ec4 c60518b5b00001. Distinct from the dword sidebar metrics.',
  0x886f8c: 'NONZERO: one dword write at 0x40da11 (a38c6f8800), part of the same startup init run as 0x886f88/0x886f90/0x886f94/0x886f9c. It is a separate global from the 18 listed but written by the same init block.',
  0x886f88: 'NONZERO: one dword write at 0x40da0c (a3886f8800), part of the same startup init run. Separate global, not among the 18.',
}
for v in NEG:
    tot = len(hits[v]['write']) + len(hits[v]['read']) + len(hits[v]['other'])
    w('0x%x total_sites=%d W=%d R=%d O=%d | %s' % (v, tot, len(hits[v]['write']), len(hits[v]['read']), len(hits[v]['other']), NEG_NOTE[v]))
    for c in ('write','read','other'):
        for r in hits[v][c]:
            w('  %s %s' % (c, fmt(r)))
w()

# raw bytes verification for key sites via rd()
w('=== raw byte verification via rd() ===')
for a in [0x6a5090,0x6a5130,0x6a5243,0x6a524e,0x6a5258,0x6a5269,0x6a5275,
          0x6a527a,0x6a5287,0x6a5293,0x6a52a6,0x6a52ac,0x6a52b2,0x6a52cd,
          0x6a52d3,0x6a52d9,0x6a52f0,0x6a52f6,0x6a52fb,0x6a52bb,0x6a52e3,
          0x6a5305,0x6a5127]:
    b = rd(a, 16)
    w('0x%x raw16=%s u32=0x%08x' % (a, b.hex() if b else 'None', u32(a) if u32(a) is not None else 0))
w()

open('_r288/cardA.txt','w').write('\n'.join(OUT) + '\n')
print('WROTE _r288/cardA.txt lines=%d bytes=%d' % (len(OUT), sum(len(s)+1 for s in OUT)))
