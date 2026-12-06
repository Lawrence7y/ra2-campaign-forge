import struct,pefile,json,re
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=pe.__data__
TXT=[s for s in secs if s[0]=='.text'][0]
text=data[TXT[3]:TXT[3]+TXT[2]]; tbase=TXT[1]
def B(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+max(vs,rs): o=pr+(va-rva); return data[o:o+n]
def D(va):
    return struct.unpack('<d',B(va,8))[0]
def U(va): return struct.unpack('<I',B(va,4))[0]
def f32(va): return struct.unpack('<f',B(va,4))[0]
print('--- .rdata constants used by the timer region')
for a in (0x7e1708,0x7e1710,0x7e1718,0x7e1730,0x7e1738,0x7e1740,0x7e1748,0x7edc80,0x7edc88,0x7e4900,0x7e8970):
    print('   %08x  double=%-22.17g float=%.9g'%(a,D(a),f32(a)))
print('--- extended census 0xabef40..0xabefd8 (raw byte, exact-slot match)')
LO,HI=0xabef40,0xabefd8
rows=[]
for slot in range(LO,HI,4):
    pat=struct.pack('<I',slot)
    idx=[];s=0
    while True:
        i=text.find(pat,s)
        if i<0: break
        idx.append(tbase+i); s=i+1
    rows.append((slot,idx))
    print('   %08x n=%d %s'%(slot,len(idx),['%08x'%x for x in idx][:8]))
print('--- startup membership of the writing entries')
t1=struct.unpack('<%dI'%((0x815da0-0x812004)//4),B(0x812004,0x815da0-0x812004))
t2=struct.unpack('<4I',B(0x815dac,16)); T=set(t1)|set(t2)
cands=[0x5b2b90,0x5b2bc0,0x5b2be0,0x5b2c40,0x5b2c60,0x5b2ca0,0x5b2cd0,0x5b2d00,0x5b2d30,0x5b2d40,0x5b2d60,
       0x5b3aa0,0x5b3ac0,0x5b3b10,0x5b47a0,0x5b4870,0x5b4890,0x5b40b0,0x5b4270,0x5b4310]
print('   ',[('%08x'%c, c in T) for c in cands])
json.dump({'rows':[('%08x'%s,['%08x'%x for x in i]) for s,i in rows],
           'startup':[('%08x'%c, c in T) for c in cands]},open('_r263/m11_timer_region.json','w'),indent=1)
