import pefile,struct
from capstone import *
d=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
txt=pe.sections[0]; va=ib+txt.VirtualAddress; raw=txt.PointerToRawData; rsz=txt.SizeOfRawData
seg=d[raw:raw+rsz]
hits=[struct.unpack_from('<I',seg,i)[0] for i in (0x60aea4-va,)]  # placeholder
# 1) linear sweep with disasm_lite in 64KB chunks
md=Cs(CS_ARCH_X86,CS_MODE_32)
bounds={}   # insn start -> (size, mnemonic, op_str)
CH=0x10000
for base in range(0,rsz,CH):
    chunk=seg[base:base+CH]
    for a,s,m,o in md.disasm_lite(chunk, va+base):
        bounds[a]=(s,m,o)
print('insn count',len(bounds))
# 2) which instruction covers address X and is X an imm operand?
def cover(addr):
    for back in range(0,15):
        s=addr-back
        if s in bounds:
            size,mn,op=bounds[s]
            if s+size>=addr+4:
                return s,size,mn,op,back
    return None
# 3) targets
aligned=[0x60aea4,0x60c14c,0x6103dc,0x6105d8,0x612440,0x622938,0x622998,0x6229dc,0x622c5c,0x622fe0,0x711b94,0x7823cc,0x7ab790]
print()
print('=== aligned-hit classification via full-sweep boundary map ===')
for a in aligned:
    c=cover(a)
    val=struct.unpack_from('<I',seg,a-va)[0]
    if not c: print('  %#x val=%#x  NOT INSIDE ANY DECODED INSN'%(a,val)); continue
    s,size,mn,op,back=c
    print('  %#x val=%#x  insn %#x(+%d) %-6s %-24s (size %d) operand-offset %d'%(a,val,s,back,mn,op,size,a-s))
print()
print('=== count: how many .text instructions have imm32 in [0xb93000,0xb95718) ===')
cnt=0; tot=0
for s,(size,mn,op) in bounds.items():
    imm=None
    if '0xb' in op:
        try:
            tok=[t for t in op.replace('+',' ').replace('-',' ').split() if t.startswith('0xb9') or t.startswith('0xb94') or t.startswith('0xb95')]
        except Exception: tok=[]
    # robust: search any 0xb9xxxxx token in [0xb93000,0xb95718)
    import re
    for m in re.finditer(r'0x([0-9a-f]+)',op):
        v=int(m.group(1),16)
        tot+=1
        if 0xb93000<=v<0xb95718:
            cnt+=1
            print('   insn %#x %-8s %-40s'%(s,mn,op))
            break
print('immediates scanned',tot,'in-range',cnt)
# 4) negative control: same scan for 0xc03000..0xc05718 and 0xa83000..0xa85718
for lo,hi,lab in ((0xc03000,0xc05718,'c0_neg'),(0xa83000,0xa85718,'a8_neg'),(0xb83000,0xb85718,'b8_near')):
    c2=0
    for s,(size,mn,op) in bounds.items():
        import re
        for m in re.finditer(r'0x([0-9a-f]+)',op):
            v=int(m.group(1),16)
            if lo<=v<hi: c2+=1; break
    print('  control %s [%#x,%#x): %d'%(lab,lo,hi,c2))
