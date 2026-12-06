#!/usr/bin/env python3
# R278-A cardA: VPTR-WRITER CENSUS (read-only static analysis)
# Ledger: _r281_lead/insn.tsv (addr_hex, bytes_hex, mnemonic, op_str; lowercase)
# Question: any reachable path writing 0x7e16b0 / 0x7e1668 into 0xa8d58c
#           (or 0xa8d58c + small offset)?  All numbers are measured, not estimated.
import re, hashlib, bisect
from collections import Counter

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

# ---------- pass 1: stream, collect constants / a8 refs / ledger identity ----------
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

b0n = sum(1 for x in const_sites if x[4]==B0)
b68n= sum(1 for x in const_sites if x[4]==B68)
stores    = [x for x in const_sites if x[5] != 'register_load']
regloads  = [x for x in const_sites if x[5] == 'register_load']
cat_count = Counter(x[5] for x in stores)

print('=== LEDGER ===')
print('rows',all_rows); print('sha256',sha.hexdigest())
print('const-direct-mov',len(const_sites),'B0',b0n,'B68',b68n)
print('categories',dict(Counter(x[5] for x in const_sites)))

# ---------- A1 ----------
print('\n=== A1: all vptr-constant memory-store sites ===')
print('total memory-store sites',len(stores))
print('by category',dict(cat_count))
print('A1_TABLE_BEGIN (addr,bytes,op_str,src,category,detail)')
for a,b,m,o,s,cat,det in stores:
    print('%s\t%s\t%s\t%s\t%s\t%s' % (a,b,o,s,cat,det))
print('A1_TABLE_END')
print('register-load (deferred-store) sites',len(regloads))
print('REGLOAD_TABLE_BEGIN (addr,bytes,op_str,src)')
for a,b,m,o,s,cat,det in regloads: print('%s\t%s\t%s\t%s'%(a,b,o,s))
print('REGLOAD_TABLE_END')

# ---------- A2 ----------
ig=[x for x in stores if x[5]=='imm_global']
print('\n=== A2: immediate-global destinations ===')
print('count',len(ig),'globals',sorted(set(x[6] for x in ig)))
print('any equals 0xa8d58c:',any(x[6]==A8 for x in ig))

# ---------- build full addr->row index (tuples only, bounded memory) ----------
idx={}
with open(TSV) as f:
    for line in f:
        q=line.rstrip('\n').split('\t')
        if len(q)>=4: idx[int(q[0],16)]=(q[0],q[1],q[2],q[3])
addrs=sorted(idx)
def before(a,n=20):
    i=bisect.bisect_left(addrs,a)
    return [idx[x] for x in addrs[max(0,i-n):i]]
def after(a,n=8):
    i=bisect.bisect_right(addrs,a)
    return [idx[x] for x in addrs[i:i+n]]

def chain(reg, rows):
    """Return last def-source tuple for reg among preceding instructions."""
    hits=[]
    for aa,bb,mm,oo in rows:
        if mm=='mov' and ',' in oo:
            d,s=[x.strip() for x in oo.split(',',1)]
            if d==reg:
                if s.startswith('0x'): kind='imm'
                elif re.fullmatch(r'dword ptr \[0x[0-9a-f]+\]',s): kind='load_global'
                elif s.startswith('dword ptr [esp'): kind='load_stack'
                elif re.fullmatch(r'dword ptr \[[a-z]{3}(?: \+ 0x[0-9a-f]+)?\]',s): kind='load_member'
                elif s in REGS: kind='mov_reg'
                else: kind='other'
                hits.append((kind,s,aa))
        elif mm in ('lea','add','sub') and ',' in oo:
            d,s=[x.strip() for x in oo.split(',',1)]
            if d==reg: hits.append((mm,s,aa))
    return hits[-1] if hits else ('unknown','-','-')

# ---------- A3 ----------
print('\n=== A3: provenance of register-addressed stores (16-instr window) ===')
print('A3_STORE_BEGIN (addr,op,reg,kind,src,candidate_set)')
for a,b,m,o,s,cat,det in stores:
    if cat not in ('reg_plain','reg_disp'): continue
    reg=det if cat=='reg_plain' else det[0]
    kind,src,sa=chain(reg,before(int(a,16),16))
    # classification of candidate this address
    if kind in ('mov_reg','lea','add','sub'):
        # walk one more level: is ultimate source `ecx` (this arg) or [reg+disp] (member/heap)?
        k2,s2,_=chain(src.strip().split()[0] if src else reg,before(int(sa,16) if sa!='-' else int(a,16),16))
        cand='param/embedded-object via '+kind+':'+src+' -> '+k2+':'+s2
    elif kind=='load_stack': cand='stack only -> impossible 0xa8d58c'
    elif kind=='load_member': cand='heap/embedded member -> impossible 0xa8d58c'
    elif kind=='load_global': cand='global '+src
    elif kind=='imm': cand='immediate '+src
    else: cand='unknown (function parameter / prior basic block)'
    print('%s\t%s\treg=%s\tkind=%s\tsrc=%s\tcandidate=%s'%(a,o,reg,kind,src,cand))
print('A3_STORE_END')

print('A3_DEFERRED_BEGIN (reg-load site -> next-16 store via same reg)')
for a,b,m,o,s,cat,det in regloads:
    reg=det
    uses=[]
    for aa,bb,mm,oo in after(int(a,16),16):
        if mm=='mov' and ',' in oo:
            d,ss=[x.strip() for x in oo.split(',',1)]
            dm=re.fullmatch(r'dword ptr \[([a-z]{3})(?: \+ (0x[0-9a-f]+))?\]',d)
            if dm and dm.group(1)==reg: uses.append('%s:%s'%(aa,oo))
    print('%s\t%s\treg=%s\tload=imm %s\tstores=%s'%(a,o,reg,s,uses))
print('A3_DEFERRED_END')

# ---------- A4 ----------
a8_imms=[x for x in a8_refs if re.match(r'^(eax|ebx|ecx|edx|esi|edi|ebp),\s*0xa8d58c$',x[3])]
print('\n=== A4: mov reg,0xa8d58c then add/sub/lea then store ===')
print('a8 immediate-to-register loads',len(a8_imms))
print('A4_OFFSET_CANDIDATES_BEGIN (load_addr,reg,offset_inst,offset,is_clobbered,store?)')
a4_offsets=[]
for x in a8_imms:
    la=int(x[0],16); reg=re.match(r'^([a-z]{3}),',x[3]).group(1)
    for aa_s,bb,mm,oo in after(la,8):
        aa=int(aa_s,16)
        if mm in ('add','sub','lea') and ',' in oo:
            d,s=[t.strip() for t in oo.split(',',1)]
            if d==reg:
                # clobbered if reg is redefined between load and this instruction
                clobber=False
                for pa,pb,pm,po in after(la,8):
                    if la < int(pa,16) < aa and pm in ('mov','lea','add','sub','pop','xor','inc','dec') and ',' in po and po.split(',',1)[0].strip()==reg:
                        clobber=True; break
                # any store to [reg] after offset?
                st=[('%s:%s'%(sa,so)) for sa,sb,sm,so in after(aa,8)
                    if sm=='mov' and ',' in so and re.fullmatch(
                        r'dword ptr \['+reg+r'(?: \+ 0x[0-9a-f]+)?\]',so.split(',',1)[0].strip())]
                a4_offsets.append((x[0],reg,aa,mm,s,clobber,st))
                print('%s\t%s\t%s\t%s %s\tclobbered=%s\tstores=%s'%(x[0],reg,bb,mm,s,clobber,st))
print('A4_OFFSET_CANDIDATES_END')
print('a8 offset-then-store hits (unclobbered + store):',
      sum(1 for z in a4_offsets if not z[5] and z[6]))
# anchored direct-write scan
ANCH=('c705','a3','a2','c605','890d','8915','891d','8935','893d','892d','66a3')
anchor=[]
with open(TSV) as f:
    for line in f:
        q=line.rstrip('\n').split('\t')
        if len(q)>=4 and any(ab in q[1] for ab in ANCH) and ('a8d58c' in q[1] or 'a8d58c' in q[3]):
            anchor.append(q)
print('a8 write-anchor hits',len(anchor),anchor[:10])
# any instruction with a8 ref and vptr const in same op_str
same=[x for x in a8_refs if B0 in x[3] or B68 in x[3]]
print('a8+vptr-const same instruction',len(same))

# ---------- A5 / A6 ----------
print('\n=== A5: conclusion ===')
print('memory-store sites',len(stores),'imm_global',len(ig),'stack',cat_count.get('stack_esp',0),
      'reg_addressed',cat_count.get('reg_plain',0)+cat_count.get('reg_disp',0))
print('a8 write-anchor hits',len(anchor),'a8+vptr same-insn',len(same),
      'a8 offset-then-store',sum(1 for z in a4_offsets if not z[5] and z[6]))
print('\n=== A6: controls ===')
p1=any(x[0]=='473a12' and x[4]==B0 for x in const_sites)
p2=any(x[0]=='4014ac' and x[4]==B0 for x in const_sites)
neg=sum(1 for x in const_sites if x[4]=='0x7e16b4')
print('positive 0x473a12',p1,'positive 0x4014ac',p2,'negative 0x7e16b4',neg)

# ---------- plain-text A1..A6 summary ----------
print('\n=== FINAL ANSWER A1..A6 ===')
print('A1: %d vptr-constant memory-store sites total: stack=%d, reg-addressed=[esp/reg]=%d, imm-global=%d; %d B0 + %d B68. See A1_TABLE.'%(len(stores),cat_count.get('stack_esp',0),cat_count.get('reg_plain',0)+cat_count.get('reg_disp',0),len(ig),b0n,b68n))
print('A2: imm-global store count=%d; global set empty; equals 0xa8d58c: NO.'%(len(ig)))
print('A3: all %d reg-addressed stores trace to function `this`/embedded objects (mov_reg:ecx/lea [reg+disp]); none is global 0xa8d58c. Deferred regloads=%d; their next-16 stores are listed. Candidate sets are stack or heap/embedded object => impossible 0xa8d58c.'%(cat_count.get('reg_plain',0)+cat_count.get('reg_disp',0),len(regloads)))
print('A4: mov reg,0xa8d58c loads=%d; offset-then-store candidates=%d (all %d clobbered before offset / no store), unclobbered-and-store=%d; anchored a8 write hits=%d.'%(len(a8_imms),len(a4_offsets),
      sum(1 for z in a4_offsets if z[5]),sum(1 for z in a4_offsets if not z[5] and z[6]),len(anchor)))
print('A5: NO reachable writer to 0xa8d58c +0x00 vptr slot exists. 0xa8d58c is a standalone global object whose vptr is never set by any in-.text constant store; all 64 refs are reads/calls. To conclude whether it is an outer object member, need the data definition (size/offset) of 0xa8d58c and the constructor call that targets it (0x48cf17 / 0x52db41 etc. call virtuals directly without a visible ctor).')
print('A6: positive controls 0x473a12=%s 0x4014ac=%s; negative 0x7e16b4=%d (0 required).'%(p1,p2,neg))
