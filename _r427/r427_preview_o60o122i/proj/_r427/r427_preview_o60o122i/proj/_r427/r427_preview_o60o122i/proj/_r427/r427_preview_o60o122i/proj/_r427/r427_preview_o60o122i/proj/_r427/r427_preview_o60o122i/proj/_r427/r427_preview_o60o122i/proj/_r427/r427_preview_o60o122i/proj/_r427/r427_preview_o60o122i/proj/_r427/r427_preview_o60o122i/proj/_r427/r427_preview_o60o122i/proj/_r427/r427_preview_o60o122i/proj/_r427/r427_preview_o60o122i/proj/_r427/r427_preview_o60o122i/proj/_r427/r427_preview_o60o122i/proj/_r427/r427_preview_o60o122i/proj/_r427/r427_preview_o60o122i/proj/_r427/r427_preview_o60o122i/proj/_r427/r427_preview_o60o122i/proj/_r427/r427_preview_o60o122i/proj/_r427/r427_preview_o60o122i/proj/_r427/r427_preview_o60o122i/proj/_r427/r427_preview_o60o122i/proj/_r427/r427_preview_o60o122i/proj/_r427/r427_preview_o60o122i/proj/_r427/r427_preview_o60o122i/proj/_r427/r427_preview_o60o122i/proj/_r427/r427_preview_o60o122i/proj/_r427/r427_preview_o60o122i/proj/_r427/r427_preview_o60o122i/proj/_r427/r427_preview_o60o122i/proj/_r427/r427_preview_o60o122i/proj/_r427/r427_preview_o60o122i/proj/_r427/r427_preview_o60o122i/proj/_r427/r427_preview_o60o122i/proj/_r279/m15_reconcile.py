# -*- coding: utf-8 -*-
"""R279 m15: 口径对账 —— m12/m14 的 305 条「次视图槽内 thunk 条目」与卡 R279-B 的 73 个
「.text 线性扫到的 thunk 站点」为何不同数。判别：若 305 条指向的**不同目标地址**恰为 73 个，
则是「同一 thunk 被多张表的多个槽共享」，两者不矛盾；若不同目标数也远大于 73，
则有一方口径漏/多。同时报共享度分布（最热 thunk 被多少槽引用）。"""
import sys,struct,collections,re
sys.path.insert(0,'_r279')
from common import B,sec_of,dw,raw_span
OUT=[]
def p(*a):
    s=' '.join(str(x) for x in a); print(s,flush=True); OUT.append(s)
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
TIVFT=0x7f9594
def tdname(td):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT or not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
def core(n):
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
COLS={};VTS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc)
        if td is None: continue
        n=tdname(td)
        if n: COLS[c]=dict(name=core(n),off=dw(c+4),td=td)
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        q=dw(va-4)
        if q in COLS: VTS[va]=q
def runlen(vt,limit=4000):
    n=0
    while n<limit:
        v=dw(vt+4*n)
        if v is None or sec_of(v)[0]!='.text': break
        n+=1
    return n
def thunk(f):
    nm,o=sec_of(f)
    if o is None: return None
    raw=B[o:o+6]
    if raw[0]==0x81 and raw[1]==0x6c and raw[2]==0x24: return ('sub[esp+%d],imm32'%raw[3],struct.unpack_from('<i',B,o+4)[0],5+4)
    if raw[0]==0x83 and raw[1]==0x6c and raw[2]==0x24: return ('sub[esp+%d],imm8'%raw[3],struct.unpack_from('<b',B,o+4)[0],5)
    if raw[0]==0x81 and raw[1]==0xe9: return ('sub ecx,imm32',struct.unpack_from('<i',B,o+2)[0],6)
    if raw[0]==0x83 and raw[1]==0xe9: return ('sub ecx,imm8',struct.unpack_from('<b',B,o+2)[0],3)
    return None
entries=[]
for v in sorted(VTS):
    col=VTS[v]; mdisp=COLS[col]['off']
    n=runlen(v)
    for k in range(n):
        f=dw(v+4*k)
        if not f: continue
        t=thunk(f)
        if t: entries.append((v,mdisp,k,f,t[0],t[1],t[2]))
p('Q0 thunk ENTRIES in secondary vtables',sum(1 for e in entries if e[1]!=0),
  '; in primary vtables',sum(1 for e in entries if e[1]==0))
sec=[e for e in entries if e[1]!=0]
uniq=set(e[3] for e in sec)
p('Q1 distinct thunk target addresses among secondary entries:',len(uniq))
sh=collections.Counter(e[3] for e in sec)
p('Q2 sharing histogram (target -> entry count) top10:',[(hex(k),v) for k,v in sh.most_common(10)])
p('Q3 distinct targets with imm==4:',sum(1 for f in uniq if thunk(f)[1]==4),
  '; entries with imm==4:',sum(1 for e in sec if e[5]==4))
# distinct targets classified by following instruction (jmp vs ret vs other)
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True; md.skipdata=True
def nxt(f):
    nm,o=sec_of(f); ins=list(md.disasm(B[o:o+16],f))
    if not ins: return None
    # skip the sub
    for i in ins[1:]:
        if i.mnemonic.startswith('.'): continue
        return (i.mnemonic,i.op_str)
    return None
cls=collections.Counter()
for f in uniq:
    t=thunk(f); n2=nxt(f)
    cls[(t[0],n2[0] if n2 else None)]+=1
p('Q4 distinct targets by (thunk form, next-instruction mnemonic):',dict(sorted(cls.items(),key=lambda x:-x[1])))
p('Q5 distinct targets whose next instruction is jmp:',sum(v for k,v in cls.items() if k[1]=='jmp'))
p('Q6 distinct targets with next instruction jmp AND jmp target imm check (==mdisp of every referring table):')
okall=0; viol=[]
for f in sorted(uniq):
    refs=[e for e in sec if e[3]==f]
    ms=set(e[1] for e in refs); im=thunk(f)[1]
    if all(m==im for m in ms): okall+=1
    else: viol.append((hex(f),im,sorted(ms)))
p('   targets whose every referring table mdisp == imm:',okall,'/',len(uniq),'violations',viol)
open('_r279/m15.txt','w').write('\n'.join(OUT)+'\n')
