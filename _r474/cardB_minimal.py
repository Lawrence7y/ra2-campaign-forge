#!/usr/bin/env python3
import sys
print('[B] start', flush=True)
import hashlib, struct, os, subprocess, re, gc
from pathlib import Path
print('[B] imports-1 ok', flush=True)
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
print('[B] capstone ok', flush=True)
root=Path('/home/t628/projects/ra2-campaign-forge')
ex=root/'ra2bench/gamemd.exe'
print('[B] reading', flush=True)
data=ex.read_bytes()
print('[B] read len=%d sha=%s'%(len(data),hashlib.sha256(data).hexdigest()), flush=True)
print('[B] e_lfanew',flush=True)
lfanew=struct.unpack_from('<I',data,0x3c)[0]
print('[B] lfanew=%s sig=%s'%(hex(lfanew),data[lfanew:lfanew+4]),flush=True)
nsec=struct.unpack_from('<H',data,lfanew+6)[0]
optsz=struct.unpack_from('<H',data,lfanew+20)[0]
opt=lfanew+24
ib=struct.unpack_from('<I',data,opt+28)[0]
print('[B] nsec=%d optsz=%d ib=%s'%(nsec,optsz,hex(ib)),flush=True)
secs=[]
for i in range(nsec):
    o=opt+optsz+i*40
    name=data[o:o+8].rstrip(b'\0').decode('latin1')
    vs,va,rs,ro=struct.unpack_from('<IIII',data,o+8)
    secs.append((name,va,vs,ro,rs))
    print('[B] sec %s VA=%s raw=%s size=%s'%(name,hex(ib+va),hex(ro),hex(rs)),flush=True)
def rva2off(rva):
    for name,va,vs,ro,rs in secs:
        if va<=rva<va+rs: return ro+rva-va
    return rva if rva<0x400 else None
def off2va(off):
    for name,va,vs,ro,rs in secs:
        if ro<=off<ro+rs: return ib+va+off-ro
    return ib+off
# import dir = data directory index 1 at opt+96+8
dd=opt+96
imp_rva,imp_sz=struct.unpack_from('<II',data,dd+8)
print('[B] importdir rva=%s size=%s'%(hex(imp_rva),hex(imp_sz)),flush=True)
do=rva2off(imp_rva)
found=None
while do and do+20<=len(data):
    oft,ts,fc,nr,ft=struct.unpack_from('<IIIII',data,do)
    if oft==0 and nr==0 and ft==0: break
    eo=rva2off(nr)
    dll=data[eo:data.find(b'\0',eo,eo+256)].decode('latin1')
    print('[B] dll=%s oft=%s ft=%s'%(dll,hex(oft),hex(ft)),flush=True)
    if dll.lower()=='kernel32.dll':
        to=rva2off(oft or ft); idx=0
        while to and to+idx*4+4<len(data) and idx<2048:
            v=struct.unpack_from('<I',data,to+idx*4)[0]
            if v==0: break
            if not (v&0x80000000):
                ho=rva2off(v)
                if ho:
                    ne=data.find(b'\0',ho+2,ho+258)
                    nm=data[ho+2:ne]
                    if nm==b'VirtualProtect':
                        hint=struct.unpack_from('<H',data,ho)[0]
                        found=(idx,hint,oft,ft,v,data[ho:ne+1],ib+ft+idx*4)
            idx+=1
    do+=20
print('[B] found=%s'%(str(found)[:200] if found else None),flush=True)
if not found:
    print('[B] FATAL no VirtualProtect',flush=True); sys.exit(3)
idx,hint,oft,ft,nr,nraw,iat=found
anchor=b'\xff\x15'+struct.pack('<I',iat)
print('[B] IAT=%s anchor=%s idx=%d hint=%d'%(hex(iat),anchor.hex(),idx,hint),flush=True)
print('[B] scan anchors',flush=True)
def scan(p):
    r=[];pos=0
    while True:
        i=data.find(p,pos)
        if i<0: break
        r.append(i);pos=i+1
    return r
vp=scan(anchor)
va=scan(bytes.fromhex('ff1594127e00'))
vf=scan(bytes.fromhex('ff1590127e00'))
pc=scan(bytes.fromhex('ff157c127e00'))
print('[B] vp=%d va=%d vf=%d pos=%d'%(len(vp),len(va),len(vf),len(pc)),flush=True)
print('[B] vpVAs='+','.join(hex(off2va(x)) for x in vp[:32]),flush=True)
for d in (1,2):
    print('[B] wrong+%d=%d'%(d,len(scan(b'\xff\x15'+struct.pack('<I',iat+d)))),flush=True)
l1=bytearray(anchor); l1[-1]=1
print('[B] last01=%d deadbeef=%d'%(len(scan(bytes(l1))),len(scan(b'\xff\x15\xef\xbe\xad\xde'))),flush=True)
vpv=[off2va(x) for x in vp]; vav=[off2va(x) for x in va]; vfv=[off2va(x) for x in vf]
col=sum(1 for v in vpv if any(abs(v-x)<=0x80 for x in vav+vfv))
print('[B] co-located=%d'%col,flush=True)
print('[B] E8 scan start',flush=True)
mdl=Cs(CS_ARCH_X86,CS_MODE_32)
tsec=[s for s in secs if s[0]=='.text'][0]
_,tva,tvs,tro,trs=tsec
CH=8192; OVL=16; pos=0; seen=set(); tot=nvp=nva=nvf=0
while pos<trs:
    n=min(CH,trs-pos)
    chunk=data[tro+pos:tro+pos+n]
    for a,sz,mn,ops in mdl.disasm_lite(chunk,ib+tva+pos):
        if mn!='call': continue
        k=a-(ib+tva+pos)
        if k<0 or k+5>n or chunk[k]!=0xE8 or a in seen: continue
        seen.add(a); tot+=1
        rel=struct.unpack_from('<i',chunk,k+1)[0]; tg=a+5+rel
        nvp+=any(abs(a-v)<=0x80 for v in vpv)
        nva+=any(abs(a-v)<=0x80 for v in vav)
        nvf+=any(abs(a-v)<=0x80 for v in vfv)
    del chunk
    if pos%65536==0: gc.collect()
    pos+=CH-OVL
print('[B] E8 total=%d nearVP=%d nearVA=%d nearVF=%d'%(tot,nvp,nva,nvf),flush=True)
print('[B] DONE',flush=True)
