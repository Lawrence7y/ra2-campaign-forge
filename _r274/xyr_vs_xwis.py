import pefile,struct,re,hashlib
def probe(path):
    d=open(path,'rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
    print('== %s size=%d sha=%s IB=%#x EP=%#x'%(path,len(d),hashlib.sha256(d).hexdigest()[:16],ib,ib+pe.OPTIONAL_HEADER.AddressOfEntryPoint))
    print('   sections:',[(s.Name.decode().rstrip('\0'),hex(ib+s.VirtualAddress),hex(s.Misc_VirtualSize)) for s in pe.sections])
    if hasattr(pe,'DIRECTORY_ENTRY_EXPORT'):
        print('   exports:',[(e.ordinal,e.name,hex(ib+e.address)) for e in pe.DIRECTORY_ENTRY_EXPORT.symbols])
    dlls=[(m.dll.decode(),len(m.imports)) for m in pe.DIRECTORY_ENTRY_IMPORT]
    print('   imports:',dlls)
    if hasattr(pe,'DIRECTORY_ENTRY_TLS'):
        t=pe.DIRECTORY_ENTRY_TLS.struct
        print('   TLS cb table VA',hex(t.AddressOfCallBacks))
        o=pe.get_offset_from_rva(t.AddressOfCallBacks-ib)
        cb=[]
        for k in range(6):
            v=struct.unpack_from('<I',d,o+4*k)[0]
            if v==0: break
            cb.append(hex(v))
        print('   TLS callbacks',cb)
    for kw in (b'xwis.net',b'boost',b'asio',b'libjpeg',b'jpeg',b'IJG',b'?X@@YAXXZ',b'PNG',b'screenshot',b'SnapShot'):
        n=len(re.findall(re.escape(kw),d))
        print('   kw %-12s %d'%(kw.decode('latin1'),n))
    return d,pe,ib
a=probe('ra2bench/XYR.dll')
print()
b=probe('ra2bench/xwis.dll')
print()
c=probe('ra2bench/xwis0.dll')
print()
print('xwis==xwis0 bytes:',b[0]==c[0], 'XYR==xwis:',a[0]==b[0])
# common suffix/prefix?
A,B=a[0],b[0]
print('len diff',len(B)-len(A))
# longest common substring sampling via find of chunks
import difflib
sm=difflib.SequenceMatcher(None,A[:200000],B[:200000],autojunk=False)
tot=0
for blk in sm.get_matching_blocks():
    if blk.size>512: tot+=blk.size; print('  match A[%#x:%#x] B[%#x:%#x] size=%d'%(blk.a,blk.a+blk.size,blk.b,blk.b+blk.size,blk.size))
print('  total matched',tot)
