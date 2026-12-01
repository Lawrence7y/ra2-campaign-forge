import pefile,struct
d=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE(data=d,fast_load=False)
txt=pe.sections[0]; va=0x401000; seg=d[txt.PointerToRawData:txt.PointerToRawData+txt.SizeOfRawData]
hits=[i for i in range(len(seg)-3) if 0xb93000<=struct.unpack_from('<I',seg,i)[0]<0xb95718]
print('total hits',len(hits))
b2=[seg[i+2] for i in hits]; b3=[seg[i+3] for i in hits]
print('  byte+2 all == 0xb9:',all(x==0xb9 for x in b2), set(hex(x) for x in b2))
print('  byte+3 all == 0x00:',all(x==0x00 for x in b3), set(hex(x) for x in b3))
# control: count `b9 <imm32>` with imm<0x1000000 in .text
n=sum(1 for i in range(len(seg)-5) if seg[i]==0xb9 and seg[i+4]==0 and seg[i+5]in range(0,0x10))
print('  mov ecx,imm32 with imm<0x10000 count (b9 xx 00 00 00):',sum(1 for i in range(len(seg)-5) if seg[i]==0xb9 and seg[i+2]==0 and seg[i+3]==0 and seg[i+4]==0))
print()
print('=== conclusion: every hit is offset-2 or offset-3 window of a b9 00 sequence ===')
c2=sum(1 for i in hits if i>=2 and seg[i+2]==0xb9 and seg[i+3]==0x00)
print('  hits whose +2/+3 are the b9/00 bytes: %d / %d'%(c2,len(hits)))
print()
print('=== negative control: same test on a range in .rsrc (2 hits reported by R273) ===')
rs=[s for s in pe.sections if s.Name.startswith(b'.rsrc')][0]
seg2=d[rs.PointerToRawData:rs.PointerToRawData+rs.SizeOfRawData]
h2=[i for i in range(len(seg2)-3) if 0xb93000<=struct.unpack_from('<I',seg2,i)[0]<0xb95718]
for i in h2:
    print('  rsrc off %#x bytes %s'%(i,seg2[i:i+8].hex(' ')))
