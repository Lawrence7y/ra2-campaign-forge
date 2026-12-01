import pefile,struct
from capstone import *
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False)
tva=0x10001000; seg=e[pe.sections[0].PointerToRawData:pe.sections[0].PointerToRawData+pe.sections[0].SizeOfRawData]
md=Cs(CS_ARCH_X86,CS_MODE_32)
def dis(va,n,lim=40,tag=''):
    print('--- %s %#x ---'%(tag,va)); c=0
    for i in md.disasm(seg[va-tva:va-tva+n], va):
        print('   %#010x %-22s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
        if c>=lim: break
dis(0x1002ae00,0x60,12,'memcpy-like 0x1002ae00')
dis(0x10025f03,0x60,14,'tail 0x10025f03 (fn 0x10025c80 epilogue)')
print()
print('=== .rdata 0x1003f3c8..0x1003f400 raw (manifest key + section name) ===')
o=pe.get_offset_from_rva(0x3f3c8)
b=e[o:o+0x40]
for i in range(0,0x40,16):
    print('  %#010x %s |%s|'%(0x1003f3c8+i,b[i:i+16].hex(' '),''.join(chr(c) if 32<=c<127 else '.' for c in b[i:i+16])))
print()
print('=== gamemd .detour manifest first 0x40 bytes ===')
d=open('ra2bench/gamemd.exe','rb').read(); p2=pefile.PE(data=d,fast_load=False)
det=[s for s in p2.sections if s.Name.decode().rstrip('\0')=='.detour'][0]
raw=det.PointerToRawData
for i in range(0,0x40,16):
    print('  %#010x %s |%s|'%(0xb93000+i,d[raw+i:raw+i+16].hex(' '),''.join(chr(c) if 32<=c<127 else '.' for c in d[raw+i:raw+i+16])))
print()
print('''=== 交叉判据：XYR 检查 .detour 节 +0x0c(PointerToRawData)!=0 且 +0x10(SizeOfRawData)!=0 ===
 gamemd .detour: PointerToRawData=0x%x SizeOfRawData=0x%x  (均非零)
 game   .detour: 见下'''%(det.PointerToRawData,det.SizeOfRawData))
g2=pefile.PE(data=d,fast_load=True)
print('  check game.exe:')
d2=open('ra2bench/game.exe','rb').read(); p3=pefile.PE(data=d2,fast_load=False)
det2=[s for s in p3.sections if s.Name.decode().rstrip('\0')=='.detour'][0]
print('   game .detour PointerToRawData=%#x SizeOfRawData=%#x'%(det2.PointerToRawData,det2.SizeOfRawData))
