import pefile
d=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
o=pe.get_offset_from_rva(0x46d00)
print(d[o:o+0x80])
print('hexdump:')
for i in range(0,0x80,16):
    print('%#010x %s  %s'%(ib+0x46d00+i, d[o+i:o+i+16].hex(' '), ''.join(chr(c) if 32<=c<127 else '.' for c in d[o+i:o+i+16])))
