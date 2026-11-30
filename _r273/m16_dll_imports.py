import struct
from capstone import *
def imports(p):
    d=open(p,'rb').read()
    el=struct.unpack_from('<I',d,0x3c)[0]; opt=el+24
    ns=struct.unpack_from('<H',d,el+6)[0]; optsz=struct.unpack_from('<H',d,el+20)[0]
    ib=struct.unpack_from('<I',d,opt+28)[0]
    secs=[]
    for i in range(ns):
        o=opt+optsz+40*i
        nm=d[o:o+8].rstrip(b'\0').decode('latin1'); vs,va,rs,pr=struct.unpack_from('<IIII',d,o+8)
        secs.append((nm,va+ib,vs,pr,rs))
    def r2o(va):
        for n,v0,vs,pr,rs in secs:
            if v0<=va<v0+vs: return pr+(va-v0)
        return None
    imp_rva,imp_sz=struct.unpack_from('<II',d,opt+96+8)
    o=r2o(imp_rva+ib)
    out=[]
    k=0
    while True:
        oft,ts,fc,name,ft=struct.unpack_from('<IIIII',d,o+20*k)
        if oft==0 and name==0: break
        oo=r2o(name+ib); e=d.index(b'\0',oo)
        dll=d[oo:e].decode('latin1')
        names=[]; j=0
        while True:
            v=struct.unpack_from('<I',d,r2o(ft+ib)+4*j)[0]
            if v==0: break
            if v&0x80000000: names.append('ord%d'%(v&0xffff))
            else:
                no=r2o((v&0x7fffffff)+ib)
                names.append(d[no+2:d.index(b'\0',no+2)].decode('latin1'))
            j+=1
        out.append((dll,names)); k+=1
    return d,secs,r2o,out,ib,opt
for p in ('ra2bench/XYR.dll','ra2bench/xwis.dll'):
    d,secs,r2o,out,ib,opt=imports(p)
    print("\n=== %s  imports (%d dlls) =="%(p,len(out)))
    for dll,names in out:
        print("  %-14s %3d : %s"%(dll,len(names),names if len(names)<=12 else names[:12]+['...']))
    if 'xyr' in p.lower():
        print("  FULL KERNEL32 list:")
        for dll,names in out:
            if dll.upper().startswith('KERNEL32'):
                for i,n in enumerate(names): print("    %3d %s"%(i,n))
