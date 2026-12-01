import pefile,struct
from capstone import *
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
txt=pe.sections[0]; seg=e[txt.PointerToRawData:txt.PointerToRawData+txt.SizeOfRawData]; tva=ib+txt.VirtualAddress
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def dis(va,n,lim=140,lo=None):
    c=0
    for i in md.disasm(seg[va-tva:va-tva+n], va):
        print('   %#010x %-26s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
        if c>=lim: break
print('=== 0x10025b30 (calls VirtualQuery + Dtr check at 0x10025cfa) ===')
dis(0x10025b30,0x300)
print()
print('=== function containing 0x10025f81 caller ===')
def fstart(va):
    o=va-tva
    while o>1:
        if seg[o-1]==0xcc and seg[o-2]==0xcc: return tva+o
        o-=1
    return 0
print('  fstart(0x10025f81)=',hex(fstart(0x10025f81)))
def callers(t):
    r=[]
    for i in range(len(seg)-5):
        if seg[i]==0xe8 and tva+i+5+struct.unpack_from('<i',seg,i+1)[0]==t: r.append(tva+i)
    return r
for v in (0x10025b30,0x100253f0,fstart(0x10025f81)):
    print('  callers of %#x: %s'%(v,[hex(x) for x in callers(v)]))
