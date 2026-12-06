import struct,pefile,json
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
raw=pe.__data__
def B(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+max(vs,rs): o=pr+(va-rva); return raw[o:o+n]
U=lambda va: struct.unpack('<I',B(va,4))[0]
Dd=lambda va: struct.unpack('<d',B(va,8))[0]
print('== (1) vtable slot count = distance to next COL pointer (vtable-4 chain) ==')
for vt in (0x7edf38,0x7e1b04,0x7e1b0c,0x7edf40):
    col=U(vt-4); nxt=vt+4
    k=0
    while U(nxt-4)!=col and k<40:  # walk until next header holds a COL (rdata ptr)
        v=U(nxt-4)
        if 0x7e1000<=v<0x7e1000+0x30074: break
        k+=1; nxt+=4
    print('   vt %08x col=%08x  next header-holding-COL at %08x => slots=%d  slot0=%08x'%(vt,col,nxt,k,U(vt)))
print('== (2) 0x7edf60 double and neighbors used by 0x5b4870/0x5b4890 ==')
for a in (0x7edf58,0x7edf60):
    print('   %08x d=%.10g'%(a,Dd(a)))
print('== (3) object extent: slots written by ctor 0x5b3ac0 with offsets, in execution order ==')
map_={'5b3acc':0xabefe4,'5b3ad2':0xabefdc,'5b3ad7':0xabefe8,'5b3adc':0xabefec,
      '5b3ae2':0xabeff0,'5b3aec':0xabefe0,'5b3af6':0xabefd8}
for a in (0x5b3acc,0x5b3ad2,0x5b3ad7,0x5b3adc,0x5b3ae2,0x5b3aec,0x5b3af6):
    s=map_['%x'%a]; print('   @%08x writes slot %08x = base+0x%02x'%(a,s,s-0xabefd8))
print('   => object base 0xabefd8, extent >= 0x1c (last written +0x18 + 4)')
print('== (4) node structure: +0x04 node{vptr@+4,next@+8,prev@+c}; +0x10 node{vptr@+10,next@+14,prev@+18} ==')
print('   values: +04=%08x +08=%08x +0c=%08x +10=%08x +14=%08x +18=%08x'%(
    U(0xabefdc),U(0xabeff0),U(0xabefe4),U(0xabefe8),U(0xabefec),U(0xabefe4)))
print('   (static file values are 0: BSS. Runtime = ctor immediates: +04=%08x +08=%08x +0c=00000000 +10=%08x +14=00000000 +18=%08x)'%(
    0x7e1b0c,0xabefe8,0x7e1b0c,0xabefdc))
print('== (5) List<MixFileClass*> vtable 0x7edf38 is single-slot; dtor 0x5b46e0 has zero immediate refs ==')
TXT=[s for s in secs if s[0]=='.text'][0]; text=raw[TXT[3]:TXT[3]+TXT[2]]; tbase=TXT[1]
p=struct.pack('<I',0x5b46e0); print('   imm occurrence of 005b46e0 in .text:',text.find(p))
print('   vtable slot0 of 0x7edf38 = %08x'%U(0x7edf38))
print('== (6) dtor 0x5b3b10 installed by _onexit: push imm then call 0x7c978a ==')
print('   bytes @0x5b3ac6:',B(0x5b3ac6,14).hex())
print('   decode: 68 10 3b 5b 00 = push 0x5b3b10 ; e8 = call rel32 -> 0x%08x'%(0x5b3acd+5+struct.unpack('<i',B(0x5b3ace,4))[0]))
print('== (7) second vptr write in dtor is at 0x5b3b2b -> 0xabefd8 = 0x7e1b04 (base class) ==')
print('   bytes @0x5b3b28:',B(0x5b3b28,12).hex())
json.dump({'ok':1},open('_r263/m16.json','w'))
