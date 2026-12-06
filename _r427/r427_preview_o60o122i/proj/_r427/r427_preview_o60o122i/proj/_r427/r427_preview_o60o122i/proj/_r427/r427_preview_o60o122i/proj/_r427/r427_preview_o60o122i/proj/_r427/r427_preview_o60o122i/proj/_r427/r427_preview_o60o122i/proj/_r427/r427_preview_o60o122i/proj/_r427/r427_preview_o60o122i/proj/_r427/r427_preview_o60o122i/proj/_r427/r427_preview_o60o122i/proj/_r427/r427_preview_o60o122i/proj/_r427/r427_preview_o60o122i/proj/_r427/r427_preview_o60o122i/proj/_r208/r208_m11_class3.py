# -*- coding: utf-8 -*-
"""R208 m11：修正键方向——SLOT[槽地址] 的值才是函数地址。函数 -> 类 反查 + 全部 25 站点所属函数归类
正控：0x410260 必须落在 TeamTypeClass vftable 0x7f47d0 槽[0]；0x6f1c40 落在槽[3]
负控：0x12345678 必须 NO_SLOT"""
import sys, struct, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, IMAGEBASE
def dw(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def cstr(a,n=200):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n); return DATA[o:e] if e>o else DATA[o:o+n]
def tdname(td):
    if sec_of(td) is None: return None
    nm=cstr(td+8,200)
    return nm.decode('latin1') if nm.startswith(b'.?A') else None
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
                vb=base+4*(j+1); FUNC[w[k]].append((vb,nm,k-j-1)); VT.setdefault(vb,nm); break
print('槽数',sum(len(v) for v in FUNC.values()),'vftable',len(VT),'被引用函数',len(FUNC))
for t in (0x410260,0x6f1c40,0x12345678):
    print(' 核查 %s -> %s'%(hex(t),[('%s'%hex(v),nm,i) for v,nm,i in FUNC.get(t,[])]) or 'NO_SLOT')
SITES={0x408080:[0x408095],0x4dc760:[0x4dc76d],0x5de360:[0x5de397],0x68e598:[0x68e5d6],
 0x68e613:[0x68e68c],0x68e6c6:[0x68e739],0x68e77c:[0x68e861],0x6f06e0:[0x6f07d9,0x6f07df],
 0x6f1357:[0x6f1371,0x6f138b,0x6f1391,0x6f13ab],0x6f1595:[0x6f1756,0x6f176a],
 0x7bd6b0:[0x7bd6bb,0x7bd6c6],0x7bd9e9:[0x7bda4a,0x7bda55],0x7be670:[0x7be67e,0x7be68f,0x7be6b8,0x7be6c3],
 0x7c3710:[0x7c3712,0x7c3720]}
print('\n=== 25 站点所属函数 -> 类 ===')
for f,ss in sorted(SITES.items()):
    h=FUNC.get(f,[])
    print(' %s (%d 站点) -> %s'%(hex(f),len(ss),' | '.join('%s 类 %s 槽[%d]'%(hex(v),nm,i) for v,nm,i in h) if h else 'NO_VTABLE_SLOT'))
