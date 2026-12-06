# R278: how is xwis 0x10034131 reached if no E8 caller? exports / function-pointer tables / TLS callback.
import struct, collections
D=open('ra2bench/xwis.dll','rb').read()
pe=struct.unpack_from('<I',D,0x3c)[0]
nsec=struct.unpack_from('<H',D,pe+6)[0]; optsz=struct.unpack_from('<H',D,pe+20)[0]
IB=struct.unpack_from('<I',D,pe+0x34)[0]
dd=[struct.unpack_from('<II',D,pe+0x18+96+i*8) for i in range(16)]
secs=[]
for i in range(nsec):
    o=pe+0x18+optsz+i*0x28
    nm=D[o:o+8].rstrip(b'\0').decode('latin1')
    vs,va,rs,pr=struct.unpack_from('<IIII',D,o+8)
    secs.append((nm,IB+va,vs,rs,pr))
def rd(va,n):
    for nm,v,vs,rs,pr in secs:
        if v<=va<v+rs: return D[pr+(va-v):pr+(va-v)+n]
    return b''
def sec_of(va):
    for nm,v,vs,rs,pr in secs:
        if v<=va<v+vs: return nm, (va-v), (pr+(va-v)) if (va-v)<rs else None
    return None,None,None
TGT=[0x10034131,0x10033ce0,0x10032ffd]
print('--- raw dword occurrences of targets in whole image ---')
for t in TGT:
    b=struct.pack('<I',t); offs=[]; s=0
    while True:
        i=D.find(b,s)
        if i<0: break
        offs.append(i); s=i+1
    print('  %08x: %d occurrence(s)'%(t,len(offs)))
    for o in offs[:6]:
        # map fileoff->va
        va=None
        for nm,v,vs,rs,pr in secs:
            if pr<=o<pr+rs: va=v+(o-pr); nm2=nm
        print('     fileoff %#08x -> VA %s in %s ; ctx=%s'%(o,hex(va) if va else None,nm2,D[max(0,o-8):o+12].hex(' ')))
print('--- exports (DD[0]) ---')
rva,size=dd[0]
print('  export dir RVA=%#x size=%#x'%(rva,size))
if rva:
    b=rd(IB+rva,40)
    nfun,nname=struct.unpack_from('<I',b,20)[0],struct.unpack_from('<I',b,24)[0]
    aof, aon, ao=struct.unpack_from('<III',b,28)
    print('  nfunc=%d nnames=%d'%(nfun,nname))
    for i in range(min(nfun,40)):
        f=struct.unpack_from('<I',rd(IB+aof+i*4,4),0)[0]
        if f: print('    func[%d] RVA %#x -> VA %#x'%(i,f,IB+f))
print('--- TLS directory (DD[9]) / callbacks ---')
rva,size=dd[9]
print('  TLS RVA=%#x size=%#x'%(rva,size))
if rva:
    b=rd(IB+rva,24)
    st,en,idx,cba=struct.unpack_from('<IIII',b,0)
    print('  Start=%#x End=%#x Index=%#x CallbacksVA=%#x'%(st,en,idx,cba))
    if cba:
        for k in range(6):
            v=struct.unpack_from('<I',rd(cba+k*4,4),0)[0]
            print('    cb[%d]=%#x'%(k,v))
            if v==0: break
print('--- section of each target ---')
for t in TGT: print('  %08x -> %s'%(t,sec_of(t)[0]))
