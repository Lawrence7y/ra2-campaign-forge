import pefile,struct
d=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
txt=pe.sections[0]; va=ib+txt.VirtualAddress; seg=d[txt.PointerToRawData:txt.PointerToRawData+txt.SizeOfRawData]
hits=[i for i in range(0,len(seg)-3) if 0xb93000<=struct.unpack_from('<I',seg,i)[0]<0xb95718]
al=[h for h in hits if h%4==0]
print('unaligned hits',len(hits),'aligned',len(al))
print()
print('=== per-hit 4-byte decomposition (opcode artifact test) ===')
pushset=set(range(0x50,0x58))
ok=0
for h in al:
    v=struct.unpack_from('<I',seg,h)[0]
    b0,b1,b2,b3=seg[h],seg[h+1],seg[h+2],seg[h+3]
    isart = (b0 in pushset) and (b1 in pushset) and b2==0xb9 and b3==0x00
    ok+=isart
    print('  VA %#x val=%#010x bytes %02x %02x %02x %02x  push,push,b9,00? %s'%(va+h,v,b0,b1,b2,b3,isart))
print()
print('opcode-artifact count %d / %d'%(ok,len(al)))
print()
print('=== negative control: how many aligned dwords in .text have pattern [50-57][50-57]b9 00 ? ===')
n=sum(1 for i in range(0,len(seg)-3,4) if seg[i] in pushset and seg[i+1] in pushset and seg[i+2]==0xb9 and seg[i+3]==0x00)
print('  total such sites in .text:',n)
print('  of which value in [0xb93000,0xb95718):',ok)
print('  => value range is fully implied by opcode b9 00; nothing to do with .detour')
print()
print('=== 8-byte boundary: next instruction after the pattern is mov ecx,imm32; real imm ===')
for h in al[:3]:
    imm=struct.unpack_from('<I',seg,h+3)[0]
    print('  at VA %#x: mov ecx, imm32 -> imm=%#010x'%(va+h+3,imm))
