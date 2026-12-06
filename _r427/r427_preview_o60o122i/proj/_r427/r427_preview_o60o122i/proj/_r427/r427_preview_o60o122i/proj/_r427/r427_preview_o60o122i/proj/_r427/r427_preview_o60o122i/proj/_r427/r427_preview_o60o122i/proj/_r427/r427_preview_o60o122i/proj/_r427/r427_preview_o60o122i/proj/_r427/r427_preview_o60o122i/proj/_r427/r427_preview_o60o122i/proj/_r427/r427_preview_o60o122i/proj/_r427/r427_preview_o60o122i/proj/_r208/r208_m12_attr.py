# -*- coding: utf-8 -*-
"""R208 m12：14 个含 +0xf2/+0xf3 站点函数的调用者类归属（机械法：调用者的 vftable 槽 -> RTTI 类）
正控：0x6f1595 的调用者应能给出 TeamTypeClass 相关；负控：0x408080 的 3 个调用者类名需实测"""
import sys, struct, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def cstr(a,n=200):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n); return DATA[o:e] if e>o else DATA[o:o+n]
def tdname(td):
    if sec_of(td) is None: return None
    nm=cstr(td+8,200); return nm.decode('latin1') if nm.startswith(b'.?A') else None
FUNC=collections.defaultdict(list); VT={}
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
            if nm:
                FUNC[w[k]].append((base+4*(j+1),nm,k-j-1)); VT.setdefault(base+4*(j+1),nm); break
TR=[s for s in SECS if s[0]=='.text'][0]
code=bytes(DATA[TR[3]:TR[3]+TR[4]])
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
starts=[]; callers=collections.defaultdict(list)
for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0):
    starts.append(a)
    if mn==('call') and ops.startswith('0x'):
        try: callers[int(ops,16)].append(a)
        except ValueError: pass
del code
import bisect
def encl(a):
    i=bisect.bisect_left(starts,a); return starts[i-1] if i>0 else None
TARGETS=[0x408080,0x4dc760,0x5de360,0x68e598,0x68e613,0x68e6c6,0x68e77c,0x6f06e0,
         0x6f1357,0x6f1595,0x7bd6b0,0x7bd9e9,0x7be670,0x7c3710,0x7c2654]
for t in TARGETS:
    cs=callers.get(t,[])
    print('\n#### %s 调用点数 %d: %s'%(hex(t),len(cs),[hex(x) for x in cs[:12]]))
    seen=collections.Counter()
    for c in cs[:40]:
        owners=FUNC.get(c,[])
        if not owners:
            e=encl(c); owners=FUNC.get(e,[])
        for v,nm,i in owners: seen[nm]+=1
    print('   调用者类归属:', dict(seen) if seen else 'NONE')
