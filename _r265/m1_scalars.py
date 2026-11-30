import re, json, struct, collections, pefile, sys
EXE='../ra2bench/gamemd.exe'
pe=pefile.PE(EXE, fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase; data=pe.__data__
secs=[(s.Name.rstrip(b'\0').decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+vs: return nm,rva,vs,pr,rs
    return None
def rd(va,n):
    s=sec_of(va)
    if not s: return b''
    return data[s[3]+(va-s[1]):s[3]+(va-s[1])+n]
print('IMAGEBASE %08x' % IB)
for nm,rva,vs,pr,rs in secs:
    print('SEC %-8s VA %08x VS %08x RAW %06x RS %06x' % (nm,rva,vs,pr,rs))

TARGETS=[0x87e180,0x87e250,0x87e1b8]+[0x87e28c+4*i for i in range(11)]
print('--- raw bytes of targets ---')
for t in TARGETS:
    b=rd(t,16)
    print('%08x %s  d32=%s  f32=%.9g  dbl=%.9g' % (t, b.hex(), [hex(struct.unpack_from('<I',b,i)[0]) for i in range(0,16,4)],
          struct.unpack_from('<f',b,0)[0], struct.unpack_from('<d',b,0)[0]))

# objdump text
lines=open('/tmp/text_r265.txt',errors='replace').read().split('\n') if len(sys.argv)>1 else []
