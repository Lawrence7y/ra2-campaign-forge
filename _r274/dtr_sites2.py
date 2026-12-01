import pefile,struct
for p in ('ra2bench/XYR.dll','ra2bench/xwis.dll'):
    e=open(p,'rb').read(); pe=pefile.PE(data=e,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
    print('=== %s (ImageBase %#x)'%(p,ib))
    for m in (0x24e83,0x250fd) if 'XYR' in p else (0x33033,0x332ad):
        print('  file off %#x bytes %s'%(m,e[m-16:m+16].hex(' ')))
    # locate all occurrences of the 4 bytes 44 74 72 00 and report surrounding 8 bytes
    i=0
    while True:
        i=e.find(b'\x44\x74\x72\x00',i)
        if i<0: break
        print('  hit off %#x ctx %s'%(i,e[i-8:i+12].hex(' ')))
        i+=1
