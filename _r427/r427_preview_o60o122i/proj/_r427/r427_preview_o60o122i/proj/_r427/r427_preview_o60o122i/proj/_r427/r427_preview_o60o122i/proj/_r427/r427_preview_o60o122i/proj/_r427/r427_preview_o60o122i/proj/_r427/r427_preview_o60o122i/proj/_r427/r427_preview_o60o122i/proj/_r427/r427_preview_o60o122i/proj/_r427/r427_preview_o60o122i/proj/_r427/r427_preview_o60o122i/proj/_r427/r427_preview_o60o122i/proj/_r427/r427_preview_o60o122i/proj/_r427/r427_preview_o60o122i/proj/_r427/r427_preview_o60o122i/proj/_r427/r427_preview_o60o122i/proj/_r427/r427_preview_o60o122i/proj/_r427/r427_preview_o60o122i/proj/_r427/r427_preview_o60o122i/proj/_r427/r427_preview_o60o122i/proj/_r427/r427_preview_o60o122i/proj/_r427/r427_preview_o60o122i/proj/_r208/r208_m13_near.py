# -*- coding: utf-8 -*-
"""R208 m13：0x408080 邻域类归属（0x407e00-0x408100 内哪些函数是 vftable 槽）+ 0x7c91d0 调用约定核对"""
import sys, struct, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, IMAGEBASE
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
print('=== 0x407c00-0x408400 内的 vftable 槽函数 ===')
for f in sorted(FUNC):
    if 0x407c00<=f<=0x408400:
        print('  %s -> %s'%(hex(f),' | '.join('%s %s 槽[%d]'%(hex(v),nm,i) for v,nm,i in FUNC[f])))
print('\n=== 类 TeamClass(0x7f4730) / TeamTypeClass(0x7f47d0) 槽函数地址一览（前 40）===')
for vt in (0x7f4730,0x7f47d0):
    fs=[(f,i) for f in FUNC for v,nm,i in FUNC[f] if v==vt]
    fs.sort(key=lambda x:x[1])
    print(' vftable %s: '%hex(vt), ' '.join('%d:%s'%(i,hex(f)) for f,i in fs[:40]))
