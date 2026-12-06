# -*- coding: utf-8 -*-
"""R208 m17：25 站点 -> 真正所在函数（只认 vftable 槽入口 + ret+填充 体界）-> 类名
正控：0x6f07d9 必须归入 0x6f06e0 TeamTypeClass；0x7bd6bb 必须归入 0x7bd6b0
负控：0x408095 若不在任何槽函数体内，必须显式 UNRESOLVED（不许硬塞最近槽）"""
import sys, struct, collections, bisect
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def cstr(a,n=200):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n); return DATA[o:e] if e>o else DATA[o:o+n]
def tdname(td):
    if sec_of(td) is None: return None
    nm=cstr(td+8,200); return nm.decode('latin1') if nm.startswith(b'.?A') else None
FUNC=collections.defaultdict(list)
for n,va,vs,raw,rs in SECS:
    if n not in ('.rdata','.data'): continue
    base=va+IMAGEBASE; cnt=rs//4
    w=list(struct.unpack_from('<%dI'%cnt,DATA,raw))
    for k in range(1,cnt):
        if sec_of(w[k])!='.text': continue
        for j in range(k-1,max(-1,k-129),-1):
            col=w[j]
            if sec_of(col)!='.rdata': continue
            try: sig,off,ncd,td,rcd=struct.unpack_from('<5I',DATA,f2o(col))
            except Exception: continue
            nm=tdname(td)
            if nm: FUNC[w[k]].append((base+4*(j+1),nm,k-j-1)); break
TR=[s for s in SECS if s[0]=='.text'][0]
code=bytes(DATA[TR[3]:TR[3]+TR[4]])
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
starts=[];szs=[];direct=[]
for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0):
    starts.append(a); szs.append(sz)
    if mn in ('call','jmp') and ops.startswith('0x'):
        try: direct.append((a,mn,int(ops,16)))
        except ValueError: pass
del code
ALIGNED=set(t for _,_,t in direct); IDX={a:i for i,a in enumerate(starts)}
GC=Cs(CS_ARCH_X86,CS_MODE_32)
def mnof(a):
    sz=szs[IDX[a]]
    g=list(GC.disasm(bytes(DATA[f2o(a):f2o(a)+sz]),a))
    return g[0].mnemonic if g else None
def bend(fa,cap=4000):
    k=IDX.get(fa)
    if k is None: return None
    while k<len(starts) and k-IDX[fa]<cap:
        m=mnof(starts[k])
        if m is None: k+=1; continue
        if m.startswith('ret'):
            na=starts[k+1] if k+1<len(starts) else None
            if na is None: return starts[k]+szs[k]
            if DATA[f2o(na):f2o(na)+1] in (b'\x90',b'\xcc') or na in ALIGNED: return starts[k]+szs[k]
        k+=1
    return None
SITES=[0x408095,0x4dc76d,0x5de397,0x68e5d6,0x68e68c,0x68e739,0x68e861,0x6f07d9,0x6f07df,
 0x6f1371,0x6f138b,0x6f1391,0x6f13ab,0x6f1756,0x6f176a,0x7bd6bb,0x7bd6c6,0x7bda4a,
 0x7bda55,0x7be67e,0x7be68f,0x7be6b8,0x7be6c3,0x7c3712,0x7c3720]
slotlist=sorted(FUNC)
print('=== 25 站点 -> 槽函数体归属 ===')
groups=collections.defaultdict(list); unresolved=[]
for s in SITES:
    cand=[f for f in slotlist if f<=s and s-f<0x6000]
    got=None
    for f in reversed(cand):
        e=bend(f)
        if e is not None and f<=s<e: got=(f,e); break
    if got:
        groups[got[0]].append(s)
        print(' %s -> 函数 %s 体末 %s 类 %s'%(hex(s),hex(got[0]),hex(got[1]),' | '.join('%s 槽[%d]'%(nm,i) for v,nm,i in FUNC[got[0]])))
    else:
        unresolved.append(s); print(' %s -> UNRESOLVED（其前 0x6000 内无槽函数体覆盖）'%hex(s))
print('\n槽函数数 %d  有归属 %d 站点 / %d 组  未归属 %d 站点'%(len(slotlist),sum(len(v) for v in groups.values()),len(groups),len(unresolved)))
print('未归属:',[hex(x) for x in unresolved])
