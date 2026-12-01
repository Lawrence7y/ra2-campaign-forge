import pefile,struct
from capstone import *
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
txt=pe.sections[0]; tva=ib+txt.VirtualAddress; seg=e[txt.PointerToRawData:txt.PointerToRawData+txt.SizeOfRawData]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def dis(va,n,lim=80):
    c=0
    for i in md.disasm(seg[va-tva:va-tva+n], va):
        print('   %#010x %-26s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
        if c>=lim: break
print('=== 0x10025f70 .. 0x10025fd0 ===')
dis(0x10025f60,0xc0)
print()
print('=== references to address 0x10025fcf (any 4-byte occurrence in whole image) ===')
for s in pe.sections:
    body=e[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]
    for i in range(len(body)-3):
        if struct.unpack_from('<I',body,i)[0]==0x10025fcf:
            print('   %s +%#x -> VA %#x'%(s.Name.decode().rstrip('\0'),i,ib+s.VirtualAddress+i))
    for i in range(len(body)-3):
        if struct.unpack_from('<I',body,i)[0]==0xfcf:
            pass
print()
print('=== relative form: call/jmp to 0x10025fcf anywhere ===')
for i in range(len(seg)-5):
    if seg[i] in (0xe8,0xe9):
        d=tva+i+5+struct.unpack_from('<i',seg,i+1)[0]
        if d==0x10025fcf: print('   %#x %s -> %#x'%(tva+i,'call' if seg[i]==0xe8 else 'jmp',d))
print()
print('=== exception-handler table refs to 0x10025fcf? check .rdata (0x10049cf0/0x10049d10 area) ===')
dis(0x10025f70,0x60)
