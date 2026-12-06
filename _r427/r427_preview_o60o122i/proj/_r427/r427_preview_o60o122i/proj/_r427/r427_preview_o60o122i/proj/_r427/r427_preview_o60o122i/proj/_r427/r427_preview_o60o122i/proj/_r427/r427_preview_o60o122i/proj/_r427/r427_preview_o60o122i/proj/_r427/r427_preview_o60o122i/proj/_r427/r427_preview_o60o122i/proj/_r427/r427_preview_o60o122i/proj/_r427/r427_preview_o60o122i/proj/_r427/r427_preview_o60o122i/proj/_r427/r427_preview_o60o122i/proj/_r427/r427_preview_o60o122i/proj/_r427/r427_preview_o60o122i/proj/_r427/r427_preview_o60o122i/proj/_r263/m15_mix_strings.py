import struct,pefile,subprocess,re
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=pe.__data__
def B(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+max(vs,rs): o=pr+(va-rva); return data[o:o+n]
def cs(va,n=64):
    b=B(va,n)
    if not b: return None
    return b.split(b'\0')[0].decode('latin1')
# collect 0x8xxxxx/.rdata immediates referenced inside the three readers and print if printable
for lo,hi,tag in ((0x5b3e90,0x5b3f90,'reader1 0x5b3e90'),(0x5b4350,0x5b4450,'reader2 0x5b4350'),(0x5b4430,0x5b4520,'reader3 0x5b4430')):
    blob=B(lo,hi-lo); print('==',tag)
    seen=set()
    for i in range(len(blob)-4):
        v=struct.unpack_from('<I',blob,i)[0]
        if 0x7e1000<=v<0xb79be4 and v%1==0:
            s=cs(v)
            if s and len(s)>=3 and all(32<=ord(c)<127 for c in s) and v not in seen:
                seen.add(v); print('   imm %08x -> "%s"'%(v,s[:60]))
print('== MIX / .MIX strings in binary ==')
allb=data
needle=b'MIX'
idx=[];s=0
while True:
    i=allb.find(needle,s)
    if i<0: break
    idx.append(i); s=i+1
import collections
print('  count MIX occurrences:',len(idx))
for i in idx[:12]:
    # map to va
    va=None
    for nm,rva,vs,pr,rs in secs:
        if pr<=i<pr+rs: va=rva+(i-pr); break
    print('   %s'%(('%08x '%va) if va else 'off '), allb[max(0,i-24):i+24])
