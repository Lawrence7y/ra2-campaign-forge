import pefile,struct
d=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE(data=d,fast_load=False)
txt=pe.sections[0]; va=0x401000; seg=d[txt.PointerToRawData:txt.PointerToRawData+txt.SizeOfRawData]
al=[i for i in range(len(seg)-3) if 0xb93000<=struct.unpack_from('<I',seg,i)[0]<0xb95718 and i%4==0]
print('=== per aligned hit: [h-1] [h] [h+1] [h+2] [h+3] ===')
imm32ops={0x68,0xa1,0xa2,0xa3,0xb8,0xb9,0xba,0xbb,0xbc,0xbd,0xbe,0xbf}
cnt=0
for h in al:
    prev=seg[h-1] if h>0 else None
    b=seg[h:h+4]
    isimm = prev in imm32ops
    cnt+=isimm
    print('  VA %#x  prev=%s  bytes %s  prev_in_imm32opset=%s'%(va+h,hex(prev) if prev is not None else 'n/a',b.hex(' '),isimm))
print()
print('prev-in-imm32-opset: %d / %d'%(cnt,len(al)))
print('=> R273 写的「前 1 字节 0/13 属 imm32 操作码集」成立？ %s'%(cnt==0))
