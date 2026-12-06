import struct,pefile,json
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=pe.__data__
def B(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+max(vs,rs): o=pr+(va-rva); return data[o:o+n]
def U(va): return struct.unpack('<I',B(va,4))[0]
print('== e8/e9 targets inside 0x5b40b0..0x5b4263 (BST lookup+insert) ==')
blob=B(0x5b40b0,0x1b3); base=0x5b40b0
for i in range(len(blob)-4):
    if blob[i] in (0xe8,0xe9):
        rel=struct.unpack_from('<i',blob,i+1)[0]; t=base+i+5+rel
        print('   %08x %s -> %08x'%(base+i,'call' if blob[i]==0xe8 else 'jmp',t))
print('== exact byte windows around node alloc/field writes ==')
for lo,n,tag in ((0x5b41b4,0x22,'node alloc+key/value'),(0x5b3fe0,0x30,'insert helper 0x5b3ff0'),
                 (0x5b3ac0,0x30,'List ctor + onexit reg'),(0x5b3b00,0x10,'call _onexit')):
    print('   %s @%08x: %s'%(tag,lo,B(lo,n).hex()))
print('== 0x7c978a = _onexit? arg push before call at 0x5b3ac7/0x5b3b00 ==')
print('   bytes 0x5b3ac0..0x5b3b06:',B(0x5b3ac0,0x46).hex())
print('== static List dtor 0x5b3b10: verify it is NOT in startup table and has 0 e8 callers ==')
t1=struct.unpack('<%dI'%((0x815da0-0x812004)//4),B(0x812004,0x815da0-0x812004))
t2=struct.unpack('<4I',B(0x815dac,16)); T=set(t1)|set(t2)
TXT=[s for s in secs if s[0]=='.text'][0]; text=data[TXT[3]:TXT[3]+TXT[2]]; tbase=TXT[1]
cnt=0
for i in range(len(text)-4):
    if text[i] in (0xe8,0xe9):
        rel=struct.unpack_from('<i',text,i+1)[0]
        if tbase+i+5+rel==0x5b3b10: cnt+=1
print('   in_startup=%s direct_callers=%d'%(0x5b3b10 in T,cnt))
print('== ',"0x5b3ac0 in startup:",0x5b3ac0 in T,' 0x5b3aa0 in startup:',0x5b3aa0 in T)
print('== vtable single-slot verification ==')
for vt in (0x7edf38,0x7e1b04,0x7e1b0c):
    print('   vt %08x: colptr@%08x=%08x  slot0=%08x slot1=%08x'%(vt,vt-4,U(vt-4),U(vt),U(vt+4)))
print('   => 0x7edf38+4=0x7edf3c holds %08x which is next COL ptr (BlowStraw)'%U(0x7edf3c))
json.dump({'ok':1},open('_r263/m12.json','w'))
