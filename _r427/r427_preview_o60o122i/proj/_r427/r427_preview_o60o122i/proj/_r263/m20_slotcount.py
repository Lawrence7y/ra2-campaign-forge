import struct,pefile,json
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
raw=pe.__data__
def B(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+max(vs,rs): o=pr+(va-rva); return raw[o:o+n]
U=lambda va: struct.unpack('<I',B(va,4))[0]
TLO,THI=0x401000,0x7e038d
print('== consecutive-.text-pointer slot counts (R253 law) ==')
for vt in (0x7edf38,0x7e1b04,0x7e1b0c,0x7edf40):
    k=0
    while TLO<=U(vt+4*k)<THI: k+=1
    print('   vt %08x slots=%d  first=%08x'%(vt,k,U(vt)))
print('== 0xabf00c BST node layout from bytes 0x5b4190..0x5b41e8 ==')
out=[]
for i in range(0x5b4190,0x5b41e8):
    pass
blob=B(0x5b4190,0x58)
print('   ',blob.hex())
print('   decode: 6a 10 push 0x10 ; e8 634c2100 call 0x7c8e17 ; 8bf0 mov esi,eax ; 83c404 ; 897e08 mov [esi+8],edi ; 8b15 0cf0ab00 mov edx,[0xabf00c]')
print('   then 3bd3 cmp edx,ebx ; 750d jne ; 89350cf0ab00 mov [0xabf00c],esi ; 891e mov [esi],ebx ; 895e04 mov [esi+4],ebx')
print('   else 397a08 cmp [edx+8],edi ; 7d03 jge ; 83c204 add edx,4 ; 8bce mov ecx,esi ; e80efeffff call 0x5b3ff0')
print('   => node size 0x10, fields left@+0 right@+4 key@+8 value@+0xc, root global 0xabf00c')
json.dump({'ok':1},open('_r263/m20.json','w'))
