import pefile,struct
from capstone import *
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False)
tva=0x10001000; seg=e[pe.sections[0].PointerToRawData:pe.sections[0].PointerToRawData+pe.sections[0].SizeOfRawData]
md=Cs(CS_ARCH_X86,CS_MODE_32)
def dis(va,n,lim=30,tag=''):
    print('--- %s %#x ---'%(tag,va)); c=0
    for i in md.disasm(seg[va-tva:va-tva+n], va):
        print('   %#010x %-22s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
        if c>=lim: break
dis(0x10025ce2,0x44,16,'0x10025c80 record-walk setup')
print()
print('=== DllMain dispatcher: 0x1002ad16..0x1002ad3a (call to 0x1000bb90 with reason) ===')
dis(0x1002ad16,0x28,10)
print()
print('=== gamemd .detour manifest dwords [0..3] and record bounds ===')
d=open('ra2bench/gamemd.exe','rb').read(); p2=pefile.PE(data=d,fast_load=False)
det=[s for s in p2.sections if s.Name.decode().rstrip('\0')=='.detour'][0]
m=struct.unpack_from('<12I',d,det.PointerToRawData)
print('  [0]=%#x [4]=%#x(magic) [8]=%#x [0xc]=%#x'%(m[0],m[1],m[2],m[3]))
print('  dword[0]>=0x40 ? %s ; dword[1]==0x727444 ? %s ; record span [8]..[0xc] = %#x..%#x -> %d bytes'%(m[0]>=0x40, m[1]==0x727444, m[2],m[3], m[3]-m[2]))
print('  => 记录条数 = (m[3]-m[2])/stride ; begin==end ? %s'%(m[2]==m[3]))
print()
print('=== XYR 期望的 16 字节签名常量 ===')
o=pe.get_offset_from_rva(0x3f3c8)
sig=e[o:o+16]
print('  bytes',sig.hex(' '))
print('  dword=%#x word1=%#x word2=%#x bytes8=%s'%(struct.unpack_from('<I',sig,0)[0],struct.unpack_from('<H',sig,4)[0],struct.unpack_from('<H',sig,6)[0],sig[8:16].hex()))
print('  .detour 名字串 @0x1003f3e8 =',e[pe.get_offset_from_rva(0x3f3e8):pe.get_offset_from_rva(0x3f3e8)+8])
print()
print('=== xwis.dll 是否有同一 16 字节常量 ===')
f=open('ra2bench/xwis.dll','rb').read()
print('  occurrences of sig in xwis.dll:',f.count(sig))
print('  occurrences of ".detour" in xwis.dll:',f.count(b'.detour'))
print('  occurrences of sig in gamemd.exe   :',d.count(sig))
print('  occurrences of ".detour" in gamemd:',d.count(b'.detour'))
