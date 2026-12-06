#!/usr/bin/env python3
# R271-A: locate slot-block consumers among 252 x 13-function units.
# One-pass: sha check, unit recompute, slot extraction, resumable lite text scan,
# function clustering, controls, objdump cross-check, write all artifacts.
import hashlib, struct, math, os, random, subprocess, sys, json
from collections import Counter, defaultdict
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_INVALID

BASE='/home/t628/projects/ra2-campaign-forge'
SAMPLE=BASE+'/ra2bench/gamemd.exe'
OUT=BASE+'/_r271/work_A'
IB=0x400000
TABLE_VA=0x812000; TABLE_END=0x815da0
TEXT_LO=0x401000; TEXT_HI=0x7e1000
DATA_LO=0x7e1000; DATA_HI=0xc00000
EXPECT='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
X87_STORE={'fst','fstp','fist','fistp','fbstp','fisttp'}
log=[]
def P(*a):
    s=' '.join(str(x) for x in a); print(s); log.append(s)

h=hashlib.sha256()
with open(SAMPLE,'rb') as f:
    for b in iter(lambda:f.read(1<<20),b''): h.update(b)
sha=h.hexdigest(); P('SHA256',sha,'MATCH',sha==EXPECT)
if sha!=EXPECT: sys.exit('sha mismatch')

pe=pefile.PE(SAMPLE,fast_load=True)
secs={s.Name.decode('latin1').rstrip('\x00'):s for s in pe.sections}
ts,ds,rs=secs['.text'],secs['.data'],secs['.rdata']
with open(SAMPLE,'rb') as f:
    f.seek(ts.PointerToRawData); TEXT=f.read(ts.SizeOfRawData)
    f.seek(ds.PointerToRawData); DATA=f.read(ds.SizeOfRawData)
    f.seek(rs.PointerToRawData); RDATA=f.read(rs.SizeOfRawData)
P('SECTIONS','.text',hex(IB+ts.VirtualAddress),hex(IB+ts.VirtualAddress+len(TEXT)),
  '.rdata',hex(IB+rs.VirtualAddress),hex(IB+rs.VirtualAddress+rs.SizeOfRawData),
  '.data',hex(IB+ds.VirtualAddress),hex(IB+ds.VirtualAddress+ds.SizeOfRawData))

def va2off(va):
    o=va-IB-ts.VirtualAddress
    return o if 0<=o<len(TEXT) else None

n=(TABLE_END-TABLE_VA)//4+1
TAB=list(struct.unpack_from('<%dI'%n,DATA,TABLE_VA-IB-ds.VirtualAddress))
assert TAB[0]==0 and len(TAB)==3945
E=TAB[1:]
assert all(E[i]<E[i+1] for i in range(len(E)-1))
assert all(TEXT_LO<=v<TEXT_HI for v in E)
P('TABLE','dwords',len(TAB),'entries',len(E),'first',hex(E[0]),'last',hex(E[-1]),
  'monotone',True,'all_text',True)

mdl=Cs(CS_ARCH_X86,CS_MODE_32)                      # lite for full scan
mdd=Cs(CS_ARCH_X86,CS_MODE_32); mdd.detail=True     # detail for 3944 functions only

def func_insns(entry,maxb=0x4000):
    o=va2off(entry)
    if o is None: return []
    out=[]
    for ins in mdd.disasm(TEXT[o:o+maxb],entry):
        out.append(ins)
        if ins.mnemonic.startswith('ret') or ins.mnemonic in ('int3','iret','retf'): break
        if len(out)>900: break
    return out

def sig_of(insns):
    tok=[]
    for ins in insns:
        t=[ins.mnemonic]
        for op in ins.operands:
            if op.type==X86_OP_MEM:
                m=op.mem
                if m.base==X86_REG_INVALID and m.index==X86_REG_INVALID and DATA_LO<=m.disp<DATA_HI:
                    t.append('D')
                else:
                    t.append('M%x/%x/%d/%x'%(m.base,m.index,m.scale,m.disp))
            elif op.type==X86_OP_IMM:
                v=op.imm&0xffffffff
                if DATA_LO<=v<DATA_HI: t.append('D')
                elif TEXT_LO<=v<TEXT_HI: t.append('K%x'%v)
                else: t.append('I%x'%v)
            elif op.type==X86_OP_REG: t.append('R%d'%op.reg)
            else: t.append('?')
        tok.append(' '.join(t))
    return hashlib.sha256('|'.join(tok).encode()).hexdigest()[:8]

# A1: sig per entry, R270 template A B B C C C D E F G H I J (sha8 normalized)
INSNS=[func_insns(e) for e in E]
SIG=[sig_of(x) for x in INSNS]
TEMPLATE=['1c653082','66a9ac4d','66a9ac4d','d9404a93','d9404a93','d9404a93',
          'd537233f','952b2a35','180ff474','5a23253f','f56efa76','74f05d1b','e18c6cc5']
heads=[k+1 for k in range(len(E)-12) if SIG[k:k+13]==TEMPLATE]
units=[]
for h in heads:
    if not units or h>units[-1][1]: units.append((h,h+12))
P('A1_TEMPLATE','pattern','A B B C C C D E F G H I J','heads',len(heads),'units',len(units))
P('A1_UNITS',len(units),'COVER',sum(b-a+1 for a,b in units))
if len(units)!=252:
    P('A1_FAIL','expected 252 units, got',len(units),'stopping per card'); sys.exit(1)

# rdata adjacent 60.0 then pi/180 pairs
p60=struct.pack('<d',60.0); pang=struct.pack('<d',math.pi/180); pat=p60+pang
rdva=IB+rs.VirtualAddress
pairs=[]; off=0
while True:
    j=RDATA.find(pat,off)
    if j<0: break
    pairs.append(rdva+j); off=j+1
P('A1_RDATA_PAIRS',len(pairs),'first',hex(pairs[0]) if pairs else '-','last',hex(pairs[-1]) if pairs else '-')

# idx2 references (code xrefs to pair heads) via lite full scan later; placeholder until scan
P('A1_PENDING_IDX2_XREF')

# A2 slots per unit: all absolute writes in 13 funcs
def writes(ins):
    out=[]
    for ins0 in ins:
        mn=ins0.mnemonic
        for k,o in enumerate(ins0.operands):
            if o.type!=X86_OP_MEM: continue
            m=o.mem
            if m.base!=X86_REG_INVALID or m.index!=X86_REG_INVALID: continue
            d=m.disp&0xffffffff
            if not (DATA_LO<=d<DATA_HI): continue
            if mn in X87_STORE and k==0: out.append((d,mn))
            elif k==0 and (o.access&2): out.append((d,mn))
    return out

unit_rows=[]
for uid,(a,b) in enumerate(units,1):
    sl=[]
    for idx in range(a,b+1):
        for d,_ in writes(INSNS[idx-1]): sl.append(d)
    pair=pairs[uid-1] if uid-1<len(pairs) else 0
    unit_rows.append((uid,a,E[a-1],len(sl),sl,pair))
P('A2_SLOTCOUNT_HIST',dict(Counter(r[3] for r in unit_rows)))
bad=[(r[0],r[3]) for r in unit_rows if r[3]!=18]
P('A2_NON18',len(bad),bad[:20])
allslots=sorted({d for r in unit_rows for d in r[4]})
P('A2_SLOTS','distinct',len(allslots),'min',hex(allslots[0]),'max',hex(allslots[-1]))
slotset=set(allslots)

# A3 resumable lite scan. Skips 1 byte on invalid so never aborts chunk.
# kinds: imm32 = any immediate operand equal to slot; lea = lea reg,[abs disp] == slot;
# mem = absolute memory operand disp == slot (direct read/write site).
def scan_targets(targets,extra_near=False):
    hits=[]
    tset=set(targets)
    va=TEXT_LO
    end=TEXT_LO+len(TEXT)
    lo=min(targets)-0x2000; hi=max(targets)+0x2000
    while va<end:
        o=va-IB-ts.VirtualAddress
        blob=TEXT[o:o+0x10000]
        pos=0
        while pos<len(blob):
            ins=None
            for ins in mdl.disasm(blob[pos:],va+pos,count=1): break
            if ins is None:
                pos+=1; continue
            a=ins.address; size=ins.size; mn=ins.mnemonic; os_=ins.op_str
            rec=[]
            # lite cannot inspect operands; re-disasm with detail ONLY near candidate bytes
            # fast prefilter: look for little-endian slot address anywhere in ins bytes
            ibs=ins.bytes
            cand=[]
            for t in targets:
                tb=struct.pack('<I',t)
                if tb in ibs: cand.append(t)
            near=[]
            if extra_near:
                for k in range(len(ibs)-3):
                    v=struct.unpack_from('<I',ibs,k)[0]
                    if lo<=v<=hi: near.append(v)
            if cand or near:
                d_ins=next(mdd.disasm(ibs,a),None)
                if d_ins:
                    for op in d_ins.operands:
                        if op.type==X86_OP_IMM:
                            v=op.imm&0xffffffff
                            if v in tset:
                                rec.append(('imm32',v))
                            elif extra_near and lo<=v<=hi:
                                rec.append(('calcbase',v))
                        elif op.type==X86_OP_MEM:
                            m=op.mem
                            if m.base==X86_REG_INVALID and m.index==X86_REG_INVALID:
                                d=m.disp&0xffffffff
                                if d in tset:
                                    rec.append(('lea' if mn=='lea' else 'mem',d))
                                elif extra_near and lo<=d<=hi:
                                    rec.append(('calcdisp',d))
                    for kind,v in rec:
                        hits.append((a,kind,v,mn,os_,ins.bytes.hex()))
            pos+=size
        va+=0x10000
    return hits

P('A3_SCAN_START')
hits=scan_targets(slotset,False)
P('A3_RAW_HITS',len(hits))
# dedup by (site,kind,slot)
seen=set(); sites=[]
for r in hits:
    key=r[:3]
    if key in seen: continue
    seen.add(key); sites.append(r)
kinds=Counter(r[1] for r in sites)
P('A3_DEDUP_SITES',len(sites),'KINDS',dict(kinds))
touched={r[2] for r in sites if r[2] in slotset}
P('A3_SLOTS_TOUCHED',len(touched),'of',len(slotset))
# idx2 xrefs to rdata pair heads (any immediate/absolute mem equal pair head)
pairhits=scan_targets(set(pairs),False)
pairtouched={r[2] for r in pairhits}
P('A1_IDX2_XREF_PAIRS',len(pairtouched),'of',len(pairs))
P('A1_THREE_WAY',len(units)==len(pairs)==len(pairtouched))

# A4 function clustering: nearest predecessor 55 8b ec within 0x4000 bytes
def enclosing(site):
    o=va2off(site)
    if o is None: return 0
    start=max(0,o-0x4000)
    w=TEXT[start:o+1]
    j=w.rfind(b'\x55\x8b\xec')
    return IB+ts.VirtualAddress+start+j if j>=0 else 0

funcsites=defaultdict(list)
for r in sites:
    f=enclosing(r[0]); funcsites[f].append(r)
unk=sum(1 for r in sites if enclosing(r[0])==0)
P('A4_UNKNOWN_SITES',unk,'FUNCS',len(funcsites))
top=sorted(funcsites.items(),key=lambda kv:(-len({r[2] for r in kv[1]}),-len(kv[1]),kv[0]))[:10]
for f,rs in top:
    P('A4_TOP',hex(f),'slots',len({r[2] for r in rs}),'sites',len(rs))
multi=[(f,len({r[2] for r in rs}),sorted({r[2] for r in rs})[:6]) for f,rs in funcsites.items() if len({r[2] for r in rs})>=3]
P('A4_MULTI_UNIT_FUNCS',len(multi))
for f,c,ex in multi[:20]: P('  MULTI',hex(f),c,[hex(x) for x in ex])
# cross-unit pointer arithmetic: add/sub with 128,18,3276 or slot-range in multi funcs
arith=[]
for f,rs in funcsites.items():
    if len({r[2] for r in rs})<3: continue
    o=va2off(f)
    if o is None: continue
    blob=TEXT[o:o+0x4000]
    base=next((ins.address for ins in mdl.disasm(blob,f) if ins.mnemonic=='ret'),f+len(blob))
    for ins in mdd.disasm(TEXT[o:min(o+0x4000,va2off(base) or o+0x4000)],f):
        if ins.mnemonic in ('add','sub') and ins.operands and ins.operands[-1].type==X86_OP_IMM:
            v=ins.operands[-1].imm&0xffffffff
            if v in (18,128,3276) or (min(slotset)-0x2000<=v<=max(slotset)+0x2000):
                arith.append((f,ins.address,ins.mnemonic,ins.op_str))
P('A4_ARITH_SITES',len(arith))
for x in arith[:20]: P('  ARITH',hex(x[0]),hex(x[1]),x[2],x[3])

# A5 offset shape: for each multi func, get all touched slot offsets relative to min touched;
# compare to R270 max shape
shape=(32,112,88,80,40,0,120,48,72,108,24,26,56,60,64,104,96,100)
shset=set(shape)
a5=[]
for f,rs in funcsites.items():
    ss=sorted({r[2] for r in rs})
    if len(ss)<3: continue
    base=min(ss); offs=tuple(sorted({x-base for x in ss}))
    a5.append((f,len(ss),offs,offs==shape,len(set(offs)&shset)))
P('A5_MULTI_FUNCS',len(a5),'SHAPE_MATCH',sum(1 for x in a5 if x[3]))
for f,c,offs,m,ov in a5[:15]: P('  A5',hex(f),'slots',c,'match',m,'shape_overlap',ov,'offs',offs[:18])

# readers.tsv + units.tsv + slots.tsv
uid_by_slot={}
for uid,a,e,c,sl,pair in unit_rows:
    for d in sl: uid_by_slot.setdefault(d,[]).append(uid)
with open(OUT+'/readers.tsv','w') as f:
    f.write('site_va\tkind\tslot_va\tunit_id\tmnemonic\tinsn_text\tenclosing_func_first_seen\n')
    for a,kind,v,mn,os_,raw in sorted(sites):
        f.write('0x%x\t%s\t0x%x\t%s\t%s\t%s %s\t0x%x\n'%(a,kind,v,','.join(map(str,uid_by_slot.get(v,[]))),mn,mn,os_,enclosing(a)))
with open(OUT+'/units.tsv','w') as f:
    f.write('unit_id\tidx_first\tentry_first\tslot_count\tslots_csv\trdata_pair_head\n')
    for uid,a,e,c,sl,pair in unit_rows:
        f.write('%d\t%d\t0x%x\t%d\t%s\t0x%x\n'%(uid,a,e,c,','.join('0x%x'%x for x in sorted(sl)),pair))
with open(OUT+'/slots.tsv','w') as f:
    f.write('slot_va\tunit_ids\twrite_count\n')
    cnt=Counter(d for r in unit_rows for d in r[4])
    for d in allslots:
        f.write('0x%x\t%s\t%d\n'%(d,','.join(map(str,uid_by_slot[d])),cnt[d]))

# N1 fake slots: seed 271, pick 20 real slots +0x1000
rnd=random.Random(271)
fake=[rnd.choice(allslots)+0x1000 for _ in range(20)]
fakehits=scan_targets(set(fake),False)
P('N1_FAKE_SLOTS',len(set(fake)),'HITS',len(fakehits),'TOUCHED',len({r[2] for r in fakehits}))
# N2 positive control table base
n2hits=scan_targets({TABLE_VA},False)
P('N2_TABLE_BASE','hits',len(n2hits),[(hex(r[0]),r[1]) for r in n2hits[:5]])
# N3 BSS random
bss=[rnd.randrange(0x87e000,0xc00000,4) for _ in range(20)]
n3hits=scan_targets(set(bss),False)
P('N3_BSS','addrs',len(set(bss)),'hits',len(n3hits),'TOUCHED',len({r[2] for r in n3hits}))
# N4 unit count triple: units / pairs / idx2 xref
P('N4_TRIPLE',len(units),len(pairs),len(pairtouched),'ALL252',len(units)==len(pairs)==len(pairtouched)==252)
# N5 objdump cross-check >=5 slots
obj=BASE+'/_r271/work_A/objdump_text.txt'
if not os.path.exists(obj):
    with open(obj,'wb') as of:
        subprocess.run(['i686-w64-mingw32-objdump','-d','--start-address=0x401000','--stop-address=0x7e1000',SAMPLE],stdout=of,stderr=subprocess.DEVNULL,timeout=600)
sample_slots=[allslots[0],allslots[len(allslots)//4],allslots[len(allslots)//2],allslots[3*len(allslots)//4],allslots[-1]]
n5=[]
with open(obj,'r',errors='replace') as f:
    lines=f.readlines()
for d in sample_slots:
    pat='%08x'%d
    ol=[ln.strip() for ln in lines if pat in ln.lower()]
    cs=[(hex(r[0]),r[1],r[2]) for r in sites if r[2]==d]
    n5.append((d,len(ol),len(cs),ol[:2],cs[:2]))
for d,no,nc,ol,cs in n5:
    P('N5',hex(d),'objdump_lines',no,'capstone_sites',nc,'obj',ol,'cap',cs)
P('N5_CONSISTENT',all(x[1]>0 or x[2]>0 for x in n5))

# A6 conclusion inputs
P('A6_SUMMARY','units',len(units),'slots',len(allslots),'sites',len(sites),
  'read_slots',len(touched),'read_funcs',len(funcsites),'multi_funcs',len(multi))
with open(OUT+'/out.txt','w') as f:
    f.write('\n'.join(log)+'\n')
print('WROTE',OUT+'/out.txt','lines',len(log))
