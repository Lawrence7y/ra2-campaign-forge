import pefile,struct
def shingle(d,ptr,size,k,step):
    s=set()
    for i in range(0,size-k+1,step): s.add(d[ptr+i:ptr+i+k])
    return s
a=open('ra2bench/XYR.dll','rb').read(); b=open('ra2bench/xwis.dll','rb').read()
pa=pefile.PE(data=a,fast_load=False); pb=pefile.PE(data=b,fast_load=False)
ta=pa.sections[0]; tb=pb.sections[0]
print('XYR .text ptr %#x size %#x'%(ta.PointerToRawData,ta.SizeOfRawData))
print('XWS .text ptr %#x size %#x'%(tb.PointerToRawData,tb.SizeOfRawData))
for k in (32,16,8):
    A=shingle(a,ta.PointerToRawData,ta.SizeOfRawData,k,8)
    B=shingle(b,tb.PointerToRawData,tb.SizeOfRawData,k,8)
    inter=len(A&B); union=len(A|B)
    print('k=%d step8 |A|=%.6d |B|=%.6d inter=%.6d union=%.6d Jaccard=%.6f'%(k,len(A),len(B),inter,union,inter/union))
print()
print('=== gamemd .detour reference census (independent) ===')
d=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.decode().rstrip('\0'),s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
for t in (0xb93000,0x40b93000,0x793758,0x40b93758,0x793d68,0x40b93d68,0x793148,0x7955c0,0x80f0e0,0x40f0e0):
    n=0; where=[]
    for name,va,vsz,raw,rsz in secs:
        seg=d[raw:raw+rsz]
        for i in range(0,len(seg)-3):
            if struct.unpack_from('<I',seg,i)[0]==t:
                n+=1; where.append((name,hex(va+i)))
    print('  %#010x n=%-2d %s'%(t,n,where[:6]))
