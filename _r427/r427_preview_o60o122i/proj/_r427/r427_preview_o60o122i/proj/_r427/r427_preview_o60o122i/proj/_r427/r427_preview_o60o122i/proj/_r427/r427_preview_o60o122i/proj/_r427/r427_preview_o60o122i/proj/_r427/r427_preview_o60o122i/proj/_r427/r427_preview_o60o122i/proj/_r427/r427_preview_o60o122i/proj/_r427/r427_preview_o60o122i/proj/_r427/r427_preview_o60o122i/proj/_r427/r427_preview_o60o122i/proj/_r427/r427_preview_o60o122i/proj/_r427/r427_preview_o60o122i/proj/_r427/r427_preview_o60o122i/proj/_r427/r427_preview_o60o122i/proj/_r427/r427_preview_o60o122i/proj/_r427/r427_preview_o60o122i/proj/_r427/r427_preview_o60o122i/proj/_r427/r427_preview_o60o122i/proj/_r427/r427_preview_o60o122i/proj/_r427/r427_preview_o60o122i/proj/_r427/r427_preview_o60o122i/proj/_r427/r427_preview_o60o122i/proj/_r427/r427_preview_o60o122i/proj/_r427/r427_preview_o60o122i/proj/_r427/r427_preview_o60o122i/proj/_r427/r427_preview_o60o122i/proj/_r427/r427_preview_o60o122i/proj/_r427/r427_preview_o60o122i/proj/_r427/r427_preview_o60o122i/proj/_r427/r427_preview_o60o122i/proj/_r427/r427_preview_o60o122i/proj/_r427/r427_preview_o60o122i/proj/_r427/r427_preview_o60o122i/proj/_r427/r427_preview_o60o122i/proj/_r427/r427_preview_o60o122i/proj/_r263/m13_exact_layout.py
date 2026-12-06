import struct,pefile,subprocess
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=pe.__data__
def B(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+max(vs,rs): o=pr+(va-rva); return data[o:o+n]
print('=== exact ctor writes 0x5b3ac0..0x5b3b06 ===')
blob=B(0x5b3ac0,0x46); i=0
while i<len(blob)-9:
    if blob[i]==0xc7 and blob[i+1]==0x05:
        dst,imm=struct.unpack_from('<II',blob,i+2)
        print('  @%08x movl $0x%08x,0x%08x   dst-base=%+d'%(0x5b3ac0+i,imm,dst,dst-0xabefd8)); i+=10; continue
    if blob[i]==0xa3:
        dst=struct.unpack_from('<I',blob,i+1)[0]
        print('  @%08x mov ds:0x%08x,eax  dst-base=%+d'%(0x5b3ac0+i,dst,dst-0xabefd8)); i+=5; continue
    if blob[i]==0x89 and blob[i+1] in (0x0d,0x35):
        dst=struct.unpack_from('<I',blob,i+2)[0]
        print('  @%08x mov 0x%08x,%s   dst-base=%+d'%(0x5b3ac0+i,dst,{0x0d:'ecx',0x35:'esi'}[blob[i+1]],dst-0xabefd8)); i+=6; continue
    i+=1
print()
print('=== offsets of the 7 written slots ===')
for s in (0xabefd8,0xabefdc,0xabeff0,0xabefe0,0xabefe4,0xabefec,0xabefe8):
    print('   %08x = base + 0x%02x'%(s,s-0xabefd8))
print('=== dtor 0x5b46e0 field offsets (offset-from-edi) ===')
out=subprocess.run(['i686-w64-mingw32-objdump','-d','--start-address=0x5b46e0','--stop-address=0x5b4725',EXE],capture_output=True,text=True).stdout
print(out[out.find('005b46e0'):])
