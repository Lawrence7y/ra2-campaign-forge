# -*- coding: utf-8 -*-
"""R208 m21：未取得类函数体的调用点 -> 严格归属（只认 vftable 槽入口 + ret+填充 体界）
正控：0x6f1357 在其宿主 0x6f1090 体内；负控：0x12345678 必须 UNRESOLVED"""
import sys, struct, collections, bisect
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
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
starts=[];szs=[];ALIGNED=set();callers=collections.defaultdict(list)
for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0):
    starts.append(a); szs.append(sz)
    if mn in ('call','jmp') and ops.startswith('0x'):
        try:
            t=int(ops,16); ALIGNED.add(t)
            if mn=='call': callers[t].append(a)
        except ValueError: pass
del code
IDX={a:i for i,a in enumerate(starts)}
GC=Cs(CS_ARCH_X86,CS_MODE_32)
def bend(fa,cap=6000):
    k=IDX.get(fa)
    if k is None: return None
    while k<len(starts) and k-IDX[fa]<cap:
        sz=szs[k]; g=list(GC.disasm(bytes(DATA[f2o(starts[k]):f2o(starts[k])+sz]),starts[k]))
        m=g[0].mnemonic if g else None
        if m and m.startswith('ret'):
            na=starts[k+1] if k+1<len(starts) else None
            if na is None: return starts[k]+sz
            if DATA[f2o(na):f2o(na)+1] in (b'\x90',b'\xcc') or na in ALIGNED: return starts[k]+sz
        k+=1
    return None
slotlist=sorted(FUNC); CACHE={}
def attribute(t):
    for f in (slotlist[bisect.bisect_right(slotlist,t)-1-i] for i in range(0,12)):
        if f>t or t-f>0x4000: continue
        if f not in CACHE: CACHE[f]=bend(f)
        e=CACHE[f]
        if e and f<=t<e: return f,e
    return None
print('=== 正负控 ===')
for t in (0x6f1357,0x12345678):
    r=attribute(t); print(' %s -> %s'%(hex(t),('%s 类 %s'%(hex(r[0]),FUNC[r[0]])) if r else 'UNRESOLVED'))
TARGETS=[0x408080,0x4dc760,0x5de360,0x68e598,0x68e613,0x68e6c6,0x68e77c,0x7bd6b0,0x7be670,0x7c3710,0x6f06e0]
for t in TARGETS:
    cs=callers.get(t,[])
    print('\n#### %s 调用点 %d'%(hex(t),len(cs)))
    agg=collections.Counter()
    for c in cs[:20]:
        r=attribute(c)
        if r: 
            nm=' | '.join('%s(#%d)'%(x[1],x[2]) for x in FUNC[r[0]]); agg[nm]+=1
            print('   %s -> %s 类 %s'%(hex(c),hex(r[0]),nm))
        else: print('   %s -> UNRESOLVED'%hex(c))
    print('   汇总:',dict(agg))
