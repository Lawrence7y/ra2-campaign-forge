import re,json,struct,pefile
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True)
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+pe.OPTIONAL_HEADER.ImageBase,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=pe.__data__
def rdva(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+max(vs,rs):
            o=pr+(va-rva); return data[o:o+n]
def U(va): return struct.unpack('<I',rdva(va,4))[0]
t1=struct.unpack('<%dI'%((0x815da0-0x812004)//4),rdva(0x812004,0x815da0-0x812004))
t2=struct.unpack('<4I',rdva(0x815dac,16))
T=set(t1)|set(t2)
print('startup n=%d'%len(T))
for va in (0x5b2b90,0x5b2bc0,0x5b2be0,0x5b2cf6,0x5b2d00,0x5b2d30,0x5b2d40,0x5b2d60,
           0x5b3aa0,0x5b3ac0,0x5b3b10,0x5b46e0,0x5b4080,0x5b40b0,0x5b4310,0x5b47a0,0x5b47c0,0x5b4870,0x5b4890):
    print('  %08x in_startup=%s'%(va, va in T))
# earlier init entries near these to show neighbourhood
tl=sorted(T)
import bisect
for va in (0x5b2d00,0x5b3aa0,0x5b3ac0,0x5b47a0):
    i=bisect.bisect_left(tl,va)
    print('neighbour of %08x: prev=%08x next=%08x'%(va,tl[i-1],tl[i]))
