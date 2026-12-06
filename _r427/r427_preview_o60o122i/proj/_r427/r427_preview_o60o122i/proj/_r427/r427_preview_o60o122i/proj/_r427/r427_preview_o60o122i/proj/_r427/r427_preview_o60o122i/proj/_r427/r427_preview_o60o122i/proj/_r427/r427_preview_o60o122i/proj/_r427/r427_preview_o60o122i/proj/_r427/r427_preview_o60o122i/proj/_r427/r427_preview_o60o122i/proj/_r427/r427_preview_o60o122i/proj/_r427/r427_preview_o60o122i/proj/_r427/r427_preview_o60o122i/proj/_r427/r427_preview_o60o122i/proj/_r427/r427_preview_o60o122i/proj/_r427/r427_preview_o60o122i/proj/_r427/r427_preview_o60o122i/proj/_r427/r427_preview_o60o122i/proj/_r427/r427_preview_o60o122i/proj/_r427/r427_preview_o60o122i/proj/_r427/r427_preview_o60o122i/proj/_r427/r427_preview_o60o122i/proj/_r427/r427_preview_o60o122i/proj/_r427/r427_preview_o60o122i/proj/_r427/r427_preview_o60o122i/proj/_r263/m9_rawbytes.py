import struct,pefile,json
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=pe.__data__
tn,tva,tvs,tpr,trs=secs[0]
text=data[tpr:tpr+tvs]; base=tva
print('text', hex(base), hex(base+len(text)), len(text))
LO,HI=0xabefc0,0xabf018
res={}
for slot in range(LO,HI+1,4):
    pat=struct.pack('<I',slot)
    idx=[]; s=0
    while True:
        i=text.find(pat,s)
        if i<0: break
        idx.append(base+i); s=i+1
    res['%08x'%slot]=['%08x'%x for x in idx]
    print('%08x  rawbyte_occurrences=%d  %s'%(slot,len(idx),['%08x'%x for x in idx][:6]))
# negative control: shifted window
print('--- neg ctrl shifted +0x1000')
tot=0
for slot in range(LO+0x1000,HI+0x1000+1,4):
    tot+=len([1 for _ in range(1) if text.find(struct.pack('<I',slot))>=0])
print('   slots with any raw occurrence:',tot)
# negative control: random .data addresses density re-measure, independent impl
import random
random.seed(26302)
N=200; hit=0; detail=[]
for _ in range(N):
    addr=0x812000+4*random.randrange(0,(0xb79be4-0x812000)//4)
    if text.find(struct.pack('<I',addr))>=0:
        hit+=1; detail.append('%08x'%addr)
print('   random .data 200: referenced=%d %s'%(hit,detail[:5]))
json.dump({'raw':res,'rand200_hits':hit},open('_r263/m9_rawbytes.json','w'),indent=1)
