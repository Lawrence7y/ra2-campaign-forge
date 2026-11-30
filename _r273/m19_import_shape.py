import struct
d=open('ra2bench/gamemd.exe','rb').read()
IB=0x400000
def load(p):
    dd=open(p,'rb').read()
    el=struct.unpack_from('<I',dd,0x3c)[0]; opt=el+24
    ns=struct.unpack_from('<H',dd,el+6)[0]; optsz=struct.unpack_from('<H',dd,el+20)[0]
    ib=struct.unpack_from('<I',dd,opt+28)[0]
    secs=[]
    for i in range(ns):
        o=opt+optsz+40*i
        nm=dd[o:o+8].rstrip(b'\0').decode('latin1'); vs,va,rs,pr=struct.unpack_from('<IIII',dd,o+8)
        secs.append((nm,va+ib,vs,pr,rs))
    return dd,opt,ib,secs
dd,opt,ib,secs=load('ra2bench/gamemd.exe')
def mk(dd,ib,secs):
    def r2o(va):
        for n,v0,vs,pr,rs in secs:
            if v0<=va<v0+vs: return pr+(va-v0)
        return None
    return r2o
r2o=mk(dd,ib,secs)
def cstr(va):
    o=r2o(va)
    if o is None: return None
    e=dd.index(b'\0',o); return dd[o:e].decode('latin1')
import re,hashlib
print("== A. shared-name-set test: .detour descriptors' hint/name RVAs vs the ORIGINAL table's ==")
t1=struct.unpack_from('<I',dd,opt+96+8)[0]
t2=0x40f0e0
def names(tbl,count):
    out={}
    for i in range(count):
        oft,ts,fc,name,ft=struct.unpack_from('<IIIII',dd,r2o(tbl+ib)+20*i)
        if oft==0 and name==0: break
        dll=cstr(name+ib)
        ns=[]
        j=0
        while True:
            v=struct.unpack_from('<I',dd,r2o(oft+ib)+4*j)[0]
            if v==0: break
            ns.append(cstr((v&0x7fffffff)+ib) if not v&0x80000000 else 'ord%d'%(v&0xffff))
            j+=1
        out[dll]=ns
    return out
a=names(t1,17); b=names(t2,17)
print("   new table dlls:",list(a))
print("   old table dlls:",list(b))
common=set(a)&set(b)
print("   common dlls:",len(common))
same=sum(1 for k in common if a[k]==b[k])
print("   of which identical name ORDER:",same,"/",len(common))
for k in sorted(common):
    if a[k]!=b[k]:
        print("   DIFF in %s:"%k)
        print("     new:",a[k][:10],'...' if len(a[k])>10 else '')
        print("     old:",b[k][:10],'...' if len(b[k])>10 else '')
print("\n   only in NEW:",sorted(set(a)-set(b)))
print("   only in OLD:",sorted(set(b)-set(a)))
print("\n== B. total import-name strings shared by pointer ==")
def rvas(tbl,count):
    s=set(); tot=0
    for i in range(count):
        oft,ts,fc,name,ft=struct.unpack_from('<IIIII',dd,r2o(tbl+ib)+20*i)
        if oft==0 and name==0: break
        j=0
        while True:
            v=struct.unpack_from('<I',dd,r2o(oft+ib)+4*j)[0]
            if v==0: break
            if not v&0x80000000: s.add(v&0x7fffffff)
            tot+=1; j+=1
    return s,tot
ra,ta=rvas(t1,17); rb,tb=rvas(t2,17)
print("   new: %d entries, %d distinct hint/name RVAs"%(ta,len(ra)))
print("   old: %d entries, %d distinct hint/name RVAs"%(tb,len(rb)))
print("   intersection:",len(ra&rb),"   new-only:",len(ra-rb),"  old-only:",len(rb-ra))
print("   -> a single-copy tool would have intersection == new == old; a re-encode gives 0/0/0?")
