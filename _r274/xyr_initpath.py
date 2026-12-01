import pefile,struct
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
def rdw(va): return struct.unpack_from('<I',e,pe.get_offset_from_rva(va-ib))[0]
print('=== init arrays ===')
for lo,hi,lab in ((0x1003f27c,0x1003f294,'A'),(0x1003f2a4,0x1003f2b8,'B'),(0x1003f2bc,0x1003f2c4,'C'),(0x1003f1f8,0x1003f278,'D')):
    n=(hi-lo)//4
    vals=[rdw(lo+4*k) for k in range(min(n,40))]
    print(' %s [%#x,%#x) n=%d %s'%(lab,lo,hi,n,[hex(v) for v in vals]))
print()
print('=== who calls 0x1000ba60 ===')
txt=pe.sections[0]; tva=ib+txt.VirtualAddress; seg=e[txt.PointerToRawData:txt.PointerToRawData+txt.SizeOfRawData]
for i in range(len(seg)-5):
    if seg[i]==0xe8:
        rel=struct.unpack_from('<i',seg,i+1)[0]
        if tva+i+5+rel==0x1000ba60: print('  call at %#x'%(tva+i))
    if seg[i]==0x68:
        v=struct.unpack_from('<I',seg,i+1)[0]
        if v==0x1000ba60: print('  push-addr at %#x'%(tva+i))
print()
print('=== entry chain: 0x1002aca5 DllMain(reason=1) -> 0x10031b76 -> ? ===')
print('  0x10031b76 is __security_init_cookie (GetSystemTimeAsFileTime/GetCurrentThreadId/GetCurrentProcessId/QueryPerformanceCounter)')
print()
print('=== does 0x1002bc76 region belong to which function? find nearest cc pad ===')
def fstart(off):
    i=off
    while i>1:
        if seg[i-1]==0xcc and seg[i-2]==0xcc: return tva+i
        i-=1
    return None
for site in (0x1002bc76,0x1002bd52,0x1002bd1c,0x1000ba60,0x10001660,0x10001c94):
    off=site-tva
    print('  site %#x  fn start %s'%(site, hex(fstart(off)) if fstart(off) else '?'))
print()
print('=== callers of 0x1002bc76-containing function ===')
fs=fstart(0x1002bc76-tva)
for i in range(len(seg)-5):
    if seg[i]==0xe8:
        rel=struct.unpack_from('<i',seg,i+1)[0]
        d=tva+i+5+rel
        if fs and d==fs: print('  call at %#x -> %#x'%(tva+i,fs))
