import pefile,re
from capstone import *
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
txt=pe.sections[0]; tva=ib+txt.VirtualAddress; raw=txt.PointerToRawData; rsz=txt.SizeOfRawData
seg=e[raw:raw+rsz]
md=Cs(CS_ARCH_X86,CS_MODE_32)
bounds={}
CH=0x8000
for b in range(0,rsz,CH):
    for a,s,m,o in md.disasm_lite(seg[b:b+CH], tva+b): bounds[a]=(s,m,o)
print('sweep insn count',len(bounds),'of',rsz,'bytes')
sites=[0x1000168c,0x10001698,0x10001f01,0x1000ba40,0x1000ba49,0x1000baf4,0x1000bb15,0x1000bb30,0x1000bb4b,0x1000edf2]
print()
print('=== classification of the 10 host-range apparent immediates ===')
for s in sites:
    # find enclosing instruction in the correct sweep
    found=None
    for a,(size,mn,op) in bounds.items():
        if a<=s<a+size:
            found=(a,size,mn,op); break
    if not found:
        print('  %#x : inside NO decoded instruction (misaligned decode artifact)'%s); continue
    a,size,mn,op=found
    print('  %#x : insn %#x size=%d  %-8s %s'%(s,a,size,mn,op))
print()
print('=== authoritative: count decoded instructions whose imm/disp falls in [0x400000,0xb95718) ===')
tot=0; hit=0; samples=[]
for a,(size,mn,op) in bounds.items():
    for m in re.finditer(r'(?:0x)?([0-9a-f]{6,8})\b',op):
        pass
    for m in re.finditer(r'0x([0-9a-f]+)',op):
        v=int(m.group(1),16); tot+=1
        if 0x400000<=v<0xb95718:
            hit+=1
            if len(samples)<20: samples.append((hex(a),mn,op))
print('  operands with 0x prefix counted:',tot,' in host range:',hit)
for x in samples: print('   ',x)
print()
print('=== same test for xwis.dll (does the sibling have such immediates?) ===')
f=open('ra2bench/xwis.dll','rb').read(); pe2=pefile.PE(data=f,fast_load=False); ib2=pe2.OPTIONAL_HEADER.ImageBase
t2=pe2.sections[0]; seg2=f[t2.PointerToRawData:t2.PointerToRawData+t2.SizeOfRawData]; tv2=ib2+t2.VirtualAddress
h2=0; s2=[]
for b in range(0,t2.SizeOfRawData,CH):
    for a,sz,mn,op in md.disasm_lite(seg2[b:b+CH], tv2+b):
        for m in re.finditer(r'0x([0-9a-f]+)',op):
            v=int(m.group(1),16)
            if 0x400000<=v<0xb95718:
                h2+=1
                if len(s2)<8: s2.append((hex(a),mn,op))
print('  xwis host-range operands:',h2, s2)
