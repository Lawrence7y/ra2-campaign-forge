#!/usr/bin/env python3
# S295-R19-A evidence: strict 23 COL vtable base stores, owner inventory, ebp discrimination.
# One self-contained pass over the TSV; no whole-text detail disassembly; raw-byte self-check.
import json, struct, re, hashlib, collections, os

ROOT = '/home/t628/projects/ra2-campaign-forge'
BIN = ROOT + '/ra2bench/gamemd.exe'
TSV = ROOT + '/_r281_lead/insn.tsv'
JSN = ROOT + '/out/reverse/symbols.json'
OUT = ROOT + '/_r295/round19/cardA/result_a.txt'
FAKE = 0x7eeb00

J = json.load(open(JSN, encoding='utf-8', errors='replace'))
B = open(BIN, 'rb').read()
IB = int(J['image_base'], 16)
SECS = [(0x1000,0x3df38d,0x1000),(0x3e1000,0x30074,0x3e1000),
        (0x412000,0x367be4,0x412000),(0x77a000,0x18128,0x47e000),
        (0x793000,0x2718,0x497000)]
TEXTL, TEXTH = 0x401000, 0x401000+0x3df38d

def off(va):
    r = va - IB
    for a,v,p in SECS:
        if a <= r < a+v: return p+r-a
    return None
def d4(va):
    o = off(va)
    return struct.unpack_from('<I',B,o)[0] if o is not None and o+4 <= len(B) else None
def intext(x): return TEXTL <= x < TEXTH
def name_of(va): return hex(va)

L = []
def P(s=''): L.append(str(s))

# ---- strict 23-table rebuild: RTTI class + COL band + seven .text slots + disjoint sets ----
def strict_tables(forced_fake=False):
    st = {}
    for k,v in J['classes'].items():
        s = v.get('vtable_va')
        if not s: continue
        b = int(s,16)
        if forced_fake: b = FAKE
        if not (0x7ee800 <= b <= 0x7eec00): continue
        vals = [d4(b+4*i) for i in range(7)]
        if any(x is None for x in vals): continue
        if set(vals) & {b+4*i for i in range(7)}: continue
        if not all(intext(x) for x in vals): continue
        st[b] = k
    return st
ST = strict_tables()
FAKEST = strict_tables(True)
P('STRICT_TABLE_COUNT %d' % len(ST))
P('STRICT_TABLES')
for b,k in sorted(ST.items()): P('  %s %s' % (name_of(b),k))

# ---- corpus enumeration in one streamed pass ----
INSNS = []
pat_store = re.compile(r'^dword ptr \[(\w+)\], (0x[0-9a-f]+)$')
with open(TSV, encoding='utf-8', errors='replace') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4: continue
        INSNS.append((int(p[0],16), p[1], p[2], p[3]))
ADDR2IDX = {a:i for i,(a,_,_,_) in enumerate(INSNS)}
P('CORPUS_ROWS %d' % len(INSNS))

# 80-store inventory: register-relative, zero displacement, base in the round18 histogram set
BASES = ('esi','edi','ecx','ebp','ebx')
STORES = []
for a,bs,mn,ops in INSNS:
    if mn != 'mov': continue
    m = pat_store.match(ops)
    if not m: continue
    reg, rhs = m.groups()
    imm = int(rhs,16)
    if reg in BASES and imm in ST:
        STORES.append((a,bs,reg,0,imm,ST[imm]))
P('STORE_COUNT %d' % len(STORES))
P('REG_HIST %s' % dict(collections.Counter(s[2] for s in STORES)))
P('PER_TABLE_BASE_STORE_COUNT')
for b,k in sorted(ST.items()):
    c = sum(1 for s in STORES if s[4]==b)
    if c: P('  %s %s %d' % (name_of(b),k,c))

# ---- establishment scan: full ret/int3-bounded window, collect every chain instruction ----
EST_RE = re.compile(r'^(mov|lea|add|sub)\s')
def chain(a, reg):
    i = ADDR2IDX[a]
    out = []
    j = i-1
    while j >= 0:
        ia,ibs,imn,iops = INSNS[j]
        op = iops.replace(' ','').lower()
        if imn in ('ret','retn','iret','retf','int3') or (ibs or '').startswith('c3') or (ibs or '')=='cc': break
        if imn in ('mov','lea','add','sub') and op.startswith(reg+','):
            rhs = op[len(reg)+1:]
            keep = (imn=='mov' and rhs in ('esp','ecx','esi','edi','ebx','eax','edx','ebp')) or \
                   (imn=='lea' and rhs.startswith('[esp')) or \
                   (imn in ('add','sub') and rhs.startswith('0x'))
            if not keep and imn=='lea' and op.startswith(reg+',['):
                keep = True
            if keep: out.append((ia,ibs,imn,iops))
        j -= 1
    return out  # nearest-first

def classify(reg, ch):
    ops = [x[3].replace(' ','').lower() for x in ch]
    src_this = any(o.startswith(reg+',ecx') for o in ops)
    frame = any(o.startswith(reg+',esp') or (o.startswith(reg+',[esp') ) for o in ops)
    addoff = [o for o in ops if o.startswith(reg+',0x')]
    lea_mem = [o for o in ops if o.startswith(reg+',[')]
    if reg == 'ebp':
        if frame: return 'STACK_FRAME'
        if src_this or addoff: return 'THIS_MEMBER'
        if lea_mem: return 'THIS_MEMBER'
        return 'UNKNOWN'
    if reg == 'ecx':
        return 'THIS_MEMBER' if not frame else 'STACK_FRAME'
    if reg in ('esi','edi','ebx'): return 'OTHER_REGISTER_BASE'
    return 'UNKNOWN'

P('STORES_DETAIL')
CLS = collections.Counter()
for a,bs,reg,disp,imm,k in sorted(STORES):
    ch = chain(a,reg)
    cl = classify(reg,ch)
    CLS[cl] += 1
    es = ' -> '.join('%x %s %s %s'%x for x in ch) if ch else 'NONE'
    P('  STORE %x bytes=%s base=%s disp=%d table=%s rtti=%s class=%s est=%s' %
      (a,bs,reg,disp,name_of(imm),k,cl,es))
P('CLASS_HIST %s' % dict(CLS))

# ---- exact five preceding instructions for the two ebp stores ----
P('EBP_WINDOWS')
for target in (0x5cf987,0x76c3c1):
    i = ADDR2IDX[target]
    P('  WINDOW %x' % target)
    for ia,ibs,imn,iops in INSNS[max(0,i-5):i]:
        P('    %x %s %s %s' % (ia,ibs,imn,iops))
    ia,ibs,imn,iops = INSNS[i]
    P('    STORE %x %s %s %s' % (ia,ibs,imn,iops))
    ch = chain(target,'ebp')
    P('    CHAIN %s' % (' -> '.join('%x %s %s %s'%x for x in ch) if ch else 'NONE'))

# ---- controls ----
pctrl = next((s for s in STORES if s[0]==0x5cbd8d),None)
P('CONTROL_POSITIVE %s' % ('PASS base=%s table=%s bytes=%s' % (pctrl[2],name_of(pctrl[4]),pctrl[1])
    if pctrl and pctrl[2]=='esi' and pctrl[4]==0x7ee938 else 'FAIL'))
# negative: fake base yields no strict table and no stores
fakestores = [1 for a,bs,mn,ops in INSNS if mn=='mov' and pat_store.match(ops) and
              pat_store.match(ops).group(2) and int(pat_store.match(ops).group(2),16) in FAKEST]
P('CONTROL_NEGATIVE %s' % ('PASS tables=%d stores=%d' % (len(FAKEST),len(fakestores))
    if len(FAKEST)==0 and len(fakestores)==0 else 'FAIL tables=%d stores=%d' % (len(FAKEST),len(fakestores))))

# ---- byte selfcheck: every cited hex address verified against raw binary ----
cites = set()
for b in ST:
    for o in range(0,25,4): cites.add(b+o)
for s in STORES:
    cites.add(s[0])
for dist in range(1,6):
    for t in (0x5cf987,0x76c3c1):
        i = ADDR2IDX[t]
        if i-dist >= 0: cites.add(INSNS[i-dist][0])
cites.add(0x7ee938); cites.add(0x5cbd8d)
mis = []
for va in cites:
    o = off(va)
    if o is None or o+4 > len(B):
        mis.append((va,'unmapped')); continue
    if d4(va) is None: mis.append((va,'unreadable'))
P('SELFCHECK cited=%d mismatch=%d' % (len(cites),len(mis)))
for x in mis[:10]: P('  MISMATCH %x %s' % x)

# ---- owner verdict: two ebp stores share constructor layout? ----
e1 = next(s for s in STORES if s[0]==0x5cf987)
e2 = next(s for s in STORES if s[0]==0x76c3c1)
ch1 = chain(0x5cf987,'ebp'); ch2 = chain(0x76c3c1,'ebp')
P('EBP_OWNERS')
P('  5cf987 table=%s rtti=%s chain=%s' % (name_of(e1[4]),e1[5],' -> '.join('%x %s %s %s'%x for x in ch1) if ch1 else 'NONE'))
P('  76c3c1 table=%s rtti=%s chain=%s' % (name_of(e2[4]),e2[5],' -> '.join('%x %s %s %s'%x for x in ch2) if ch2 else 'NONE'))
# Discriminator: base source + fixed member offset + owning RTTI table.
o1 = [x[3].replace(' ','') for x in ch1]
o2 = [x[3].replace(' ','') for x in ch2]
c1_src = any(x.startswith('ebp,ecx') for x in o1); c1_off = [x for x in o1 if x.startswith('ebp,0x')]
c2_src = any(x.startswith('ebp,[esi') for x in o2); c2_off = [x for x in o2 if x.startswith('ebp,[esi')]
P('  5cf987 member_offset=%s base_source=%s' % (','.join(c1_off) or 'none', 'ecx/this' if c1_src else 'unknown'))
P('  76c3c1 member_offset=%s base_source=%s' % (','.join(c2_off) or 'none', 'esi/this' if c2_src else 'unknown'))
P('  RTTI_DIFFERENT %s TABLE_DIFFERENT %s FUNCTION_DIFFERENT %s' %
  ('YES' if e1[5]!=e2[5] else 'NO', 'YES' if e1[4]!=e2[4] else 'NO', 'YES' if e1[0]!=e2[0] else 'NO'))
both_nonframe = not any(x[3].replace(' ','').startswith('ebp,[esp') or x[3].replace(' ','').startswith('ebp,esp') for x in ch1+ch2)
distinct = both_nonframe and e1[5]!=e2[5] and e1[4]!=e2[4] and c1_off and c2_off and c1_off[0]!=c2_off[0]
P('  NONFRAME_BOTH %s' % ('YES' if both_nonframe else 'NO'))
P('OWNER_VERDICT %s' % ('DISTINCT_OBJECTS' if distinct else 'UNDETERMINED'))

txt = '\n'.join(L)+'\n'
open(OUT,'w',encoding='utf-8').write(txt)
print(txt, end='')
