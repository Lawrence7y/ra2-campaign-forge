#!/usr/bin/env python3
# R278-A cardA: VPTR-WRITER CENSUS (read-only static analysis)
# Ledger: _r281_lead/insn.tsv (addr_hex, bytes_hex, mnemonic, op_str; lowercase)
# Question: any reachable path writing 0x7e16b0 / 0x7e1668 into 0xa8d58c
#           (or 0xa8d58c + small offset)?
import re, hashlib, bisect
from collections import Counter, defaultdict, deque

TSV = '_r281_lead/insn.tsv'
B0, B68, A8 = '0x7e16b0', '0x7e1668', '0xa8d58c'
REGS = ('eax','ebx','ecx','edx','esi','edi','ebp','esp')

def classify_dst(d):
    m = re.fullmatch(r'dword ptr \[esp(?: \+ (0x[0-9a-f]+|[0-9]+))?\]', d)
    if m: return ('stack_esp', m.group(1) or '0x0')
    m = re.fullmatch(r'dword ptr \[0x([0-9a-f]+)\]', d)
    if m: return ('imm_global', '0x' + m.group(1))
    m = re.fullmatch(r'dword ptr \[([a-z]{3}) \+ (0x[0-9a-f]+)\]', d)
    if m: return ('reg_disp', (m.group(1), m.group(2)))
    m = re.fullmatch(r'dword ptr \[([a-z]{3})\]', d)
    if m: return ('reg_plain', m.group(1))
    if d in REGS: return ('register_load', d)
    return ('other', d)

# ---- pass 1 ----
const_sites, a8_refs = [], []
all_rows = 0; sha = hashlib.sha256()
with open(TSV, 'rb') as f:
    for raw in f:
        sha.update(raw); all_rows += 1
        q = raw.rstrip(b'\n').decode('ascii','replace').split('\t')
        if len(q) < 4: continue
        a,b,m,o = q[0],q[1],q[2],q[3]
        if m == 'mov' and ',' in o:
            d,s = [x.strip() for x in o.split(',',1)]
            if s in (B0,B68):
                cat,det = classify_dst(d)
                const_sites.append((a,b,m,o,s,cat,det))
        if A8 in o: a8_refs.append((a,b,m,o))

print('=== LEDGER ==='); print('rows',all_rows); print('sha256',sha.hexdigest())
print('const-direct-mov count',len(const_sites),'B0',sum(1 for x in const_sites if x[4]==B0),'B68',sum(1 for x in const_sites if x[4]==B68))
print('categories',dict(Counter(x[5] for x in const_sites)))

stores = [x for x in const_sites if x[5] != 'register_load']
regloads = [x for x in const_sites if x[5] == 'register_load']
cat_count = Counter(x[5] for x in stores)

# ---- A1 ----
print('\n=== A1: vptr-constant memory-store sites ===')
print('total memory-store sites',len(stores))
print('by category',dict(cat_count))
print('A1_TABLE_BEGIN')
for a,b,m,o,s,cat,det in stores:
    print('%s\t%s\t%s\t%s\t%s\t%s' % (a,b,o,s,cat,det))
print('A1_TABLE_END')
print('register-load (deferred-store) sites',len(regloads))
print('REGLOAD_TABLE_BEGIN')
for a,b,m,o,s,cat,det in regloads: print('%s\t%s\t%s\t%s'%(a,b,o,s))
print('REGLOAD_TABLE_END')

# ---- A2 ----
ig = [x for x in stores if x[5]=='imm_global']
print('\n=== A2: immediate-global destinations ===')
print('count',len(ig)); print('globals',sorted(set(x[6] for x in ig)))
print('any equals 0xa8d58c:', any(x[6]==A8 for x in ig))

# ---- A3: provenance within +/-16 instructions ----
# Build lightweight index: addr -> line (only nearby lookups needed; store list is small)
addr_index = {}
with open(TSV) as f:
    for line in f:
        q = line.rstrip('\n').split('\t')
        if len(q) >= 4: addr_index[int(q[0],16)] = (q[0],q[1],q[2],q[3])
addrs = sorted(addr_index)
def ctx(a, before=16, after=16):
    i = bisect.bisect_left(addrs,a)
    return [addr_index[x] for x in addrs[max(0,i-before):min(len(addrs),i+after+1)]]
def prov_before(reg, rows, target_addr):
    hits=[]
    for aa,bb,mm,oo in rows:
        aa = int(aa,16)
        if aa>=target_addr: break
        if mm=='mov' and ',' in oo:
            d,s=[x.strip() for x in oo.split(',',1)]
            if d==reg:
                if s.startswith('0x'): hits.append(('imm',s))
                elif re.fullmatch(r'dword ptr \[0x[0-9a-f]+\]',s): hits.append(('load_global',s))
                elif s.startswith('dword ptr [esp'): hits.append(('load_stack',s))
                elif s in REGS: hits.append(('mov_reg',s))
                else: hits.append(('other',s))
        elif mm in ('lea','add','sub') and ',' in oo:
            d,s=[x.strip() for x in oo.split(',',1)]
            if d==reg: hits.append((mm,s))
    return hits[-1] if hits else ('unknown','-')

print('\n=== A3: register-addressed store provenance ===')
print('A3_STORE_BEGIN')
for a,b,m,o,s,cat,det in stores:
    if cat not in ('reg_plain','reg_disp'): continue
    reg = det if cat=='reg_plain' else det[0]
    pv = prov_before(reg, ctx(int(a,16),16,0), int(a,16))
    cand = {'imm':'STACK/HEAP-or-imm?','load_global':pv[1],'load_stack':'stack only',
            'mov_reg':'traced via '+pv[1],'unknown':'function parameter / unknown'}
    print('%s\t%s\treg=%s\tprov=%s:%s\tcandidate=%s'%(a,o,reg,pv[0],pv[1],cand.get(pv[0],'?')))
print('A3_STORE_END')

print('A3_DEFERRED_BEGIN')
for a,b,m,o,s,cat,det in regloads:
    reg=det
    after=[r for r in ctx(int(a,16),0,16) if int(r[0],16)>int(a,16)]
    uses=[]
    for aa,bb,mm,oo in after:
        if mm=='mov' and ',' in oo:
            d,ss=[x.strip() for x in oo.split(',',1)]
            dm=re.fullmatch(r'dword ptr \[([a-z]{3})(?: \+ (0x[0-9a-f]+))?\]',d)
            if dm and dm.group(1)==reg: uses.append((aa,oo))
    pv=('imm_load',s)
    print('%s\t%s\treg=%s\tprov=imm:%s\tstores=%s'%(a,o,reg,s,uses))
print('A3_DEFERRED_END')

# ---- A4 ----
a8_imms=[x for x in a8_refs if re.match(r'^(eax|ebx|ecx|edx|esi|edi|ebp),\s*0xa8d58c$',x[3])]
print('\n=== A4: mov reg,0xa8d58c then offset-then-store ===')
print('a8 immediate-to-register loads',len(a8_imms))
print('A4_CTX_BEGIN')
for x in a8_imms:
    la=int(x[0],16)
    reg=re.match(r'^([a-z]{3}),',x[3]).group(1)
    after=[r for r in ctx(la,0,8) if int(r[0],16)>la]
    seq=[]
    for aa,bb,mm,oo in after:
        seq.append('%s:%s %s'%(aa,mm,oo))
        dm=re.fullmatch(r'(add|sub|lea)\s+([a-z]{3}),\s*(.+)',oo) if mm in ('add','sub','lea') else None
        if mm in ('add','sub','lea') and ',' in oo:
            d,ss=[t.strip() for t in oo.split(',',1)]
            if d==reg:
                sm=re.fullmatch(r'dword ptr \[([a-z]{3})(?: \+ (0x[0-9a-f]+))?\],',oo)
                seq.append('OFFSET_REG %s %s %s'%(mm,d,ss))
    print('%s\t%s\treg=%s\tnext=%s'%(x[0],x[3],reg,' | '.join(seq[:6])))
print('A4_CTX_END')
# direct anchored write scan
ANCH=('c705','a3','a2','c605','890d','8915','891d','8935','893d','892d','66a3')
anchor=[]
with open(TSV) as f:
    for line in f:
        q=line.rstrip('\n').split('\t')
        if len(q)>=4 and any(ab in q[1] for ab in ANCH) and ('a8d58c' in q[1] or 'a8d58c' in q[3]):
            anchor.append(q)
print('a8 write-anchor hits',len(anchor),anchor[:10])

# ---- A5/A6 ----
print('\n=== A5: conclusion ===')
print('memory-store sites',len(stores),'imm_global',len(ig),'stack',cat_count.get('stack_esp',0),
      'reg_addressed',cat_count.get('reg_plain',0)+cat_count.get('reg_disp',0))
print('a8 write-anchor hits',len(anchor))
print('\n=== A6: controls ===')
print('positive 0x473a12',any(x[0]=='473a12' and x[4]==B0 for x in const_sites))
print('positive 0x4014ac',any(x[0]=='4014ac' and x[4]==B0 for x in const_sites))
print('negative 0x7e16b4',sum(1 for x in const_sites if x[4]=='0x7e16b4'))
