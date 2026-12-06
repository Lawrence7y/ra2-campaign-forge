# R278: how many .text dwords equal each of xyr's three addresses (door census), applied to
# xwis too. This is the artifact behind the subagent's "no caller" claim: pointers stored in
# .rdata vtables/tables rather than E8 calls.
import struct
def load(P):
    D=open(P,'rb').read()
    pe=struct.unpack_from('<I',D,0x3c)[0]
    nsec=struct.unpack_from('<H',D,pe+6)[0]; optsz=struct.unpack_from('<H',D,pe+20)[0]
    IB=struct.unpack_from('<I',D,pe+0x34)[0]
    secs=[]
    for i in range(nsec):
        o=pe+0x18+optsz+i*0x28
        nm=D[o:o+8].rstrip(b'\0').decode('latin1')
        vs,va,rs,pr=struct.unpack_from('<IIII',D,o+8)
        secs.append((nm,IB+va,vs,rs,pr))
    return D,IB,secs
for P,tgts in (('ra2bench/XYR.dll',[0x10025c80,0x10026000,0x10033ce0]),
               ('ra2bench/xwis.dll',[0x10033ce0,0x10034131,0x10034170])):
    D,IB,secs=load(P)
    print('== %s (%d bytes)'%(P,len(D)))
    for t in tgts:
        b=struct.pack('<I',t); prev=None
        occ=[]
        s=0
        while True:
            i=D.find(b,s)
            if i<0: break
            occ.append(i); s=i+1
        print('   %08x raw-dword occurrences=%d'%(t,len(occ)))
