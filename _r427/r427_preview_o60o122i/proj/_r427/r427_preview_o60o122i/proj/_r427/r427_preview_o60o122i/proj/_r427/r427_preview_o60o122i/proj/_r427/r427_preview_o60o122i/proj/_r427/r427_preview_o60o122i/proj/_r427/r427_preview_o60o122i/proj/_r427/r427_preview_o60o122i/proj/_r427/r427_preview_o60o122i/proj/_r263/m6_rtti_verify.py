import struct,pefile,json
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=pe.__data__
def rdva(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+max(vs,rs):
            o=pr+(va-rva); return data[o:o+n]
def U(va): return struct.unpack('<I',rdva(va,4))[0]
def CStr(va,n=128):
    b=rdva(va,n); return b.split(b'\0')[0].decode('latin1')
def col(colva):
    sig,off,cd,td=struct.unpack('<4I',rdva(colva,16))
    name=CStr(td+8)   # td: vftable ptr, spare, name
    return {'sig':sig,'mdisp':off,'pdisp':cd,'td_va':'%08x'%td,'name':name}
for vt,cls in ((0x7edf38,'List<MixFileClass*>'),(0x7e1b04,'GenericList'),(0x7e1b0c,'GenericNode'),(0x7edf40,'?')):
    print('vtable %08x (%s)'%(vt,cls))
    print('   -4: %08x'%U(vt-4), 'col=',json.dumps(col(U(vt-4)),ensure_ascii=False))
    print('   slots:', ['%08x'%U(vt+4*i) for i in range(6)])
    for i in range(6):
        v=U(vt+4*i)
        print('      [%d] %08x'%(i,v), 'in .text' if 0x401000<=v<0x7e038d else '')
print('=== GenericList vtable 0x7e1b04 slots (3) and neighbor 0x7e1b0c')
print('=== 0x7edf38 refs in .data/.rdata (search for dword value)')
for sec in secs:
    nm,rva,vs,pr,rs=sec
    if nm not in ('.data','.rdata'): continue
    blob=data[pr:pr+rs]
    for i in range(0,len(blob)-3,4):
        if struct.unpack_from('<I',blob,i)[0]==0x7edf38:
            print('   %s dword at %08x'%(nm,rva+i))
print('=== 0xabefd8/0x7edf38 co-occurrence check: who installs vptr 0x7edf38')
