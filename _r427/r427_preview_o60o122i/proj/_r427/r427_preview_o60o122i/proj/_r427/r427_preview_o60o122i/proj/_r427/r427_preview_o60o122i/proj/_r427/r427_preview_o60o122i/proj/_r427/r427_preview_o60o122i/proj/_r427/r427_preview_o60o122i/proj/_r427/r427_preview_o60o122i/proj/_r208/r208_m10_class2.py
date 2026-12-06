# -*- coding: utf-8 -*-
"""R208 m10：函数地址 -> 所属 vftable/类名 反查（修正 m9 的键方向错误）
正控：0x6f06e0 必须解析出 TeamTypeClass（vftable 0x7f47d0 槽 20）
负控：0x12345678 必须 0 命中；0x7f47d0 自身必须 27 槽"""
import sys, struct, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def dw(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def cstr(a,n=200):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n); return DATA[o:e] if e>o else DATA[o:o+n]
def tdname(td):
    if sec_of(td) is None: return None
    nm=cstr(td+8,200)
    return nm.decode('latin1') if nm.startswith(b'.?A') else None
SLOT=collections.defaultdict(list)   # 函数VA -> [(vftable_base, class, idx)]
VTinfo={}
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
                vb=base+4*(j+1); idx=k-j-1
                SLOT[base+4*k].append((vb,nm,idx))
                VTinfo.setdefault(vb,nm)
                break
print('vftable 数',len(VTinfo),' 槽数',len(SLOT))
print('正控 0x7f47d0 类=',VTinfo.get(0x7f47d0),' 槽数=',sum(1 for s in SLOT if any(v[0]==0x7f47d0 for v in SLOT[s])))
print('负控 0x12345678 命中=',len(SLOT.get(0x12345678,[])))
T=[0x6f06e0,0x6f1357,0x6f1595,0x408080,0x7bd6b0,0x7bd9e9,0x7be670,0x7c3710,0x7c2654,0x410800,0x6f1c40,0x410260,0x410590,0x410580]
for t in T:
    h=SLOT.get(t,[])
    print(' %s -> %s'%(hex(t),' | '.join('%s 类 %s 槽[%d]'%(hex(v),nm,i) for v,nm,i in h) if h else 'NO_SLOT'))
print('\n=== .rdata 中直接等于目标函数的 dword（含非 vftable 位置）===')
for t in (0x6f06e0,0x6f1357,0x6f1595,0x408080):
    hits=[]
    for n,va,vs,raw,rs in SECS:
        if n not in ('.rdata','.data'): continue
        pat=struct.pack('<I',t); i=raw
        while True:
            j=DATA.find(pat,i,raw+rs)
            if j<0: break
            hits.append((n,va+IMAGEBASE+(j-raw))); i=j+4
    print(' %s %s'%(hex(t),[(a,hex(b)) for a,b in hits]))
