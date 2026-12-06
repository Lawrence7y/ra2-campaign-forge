import struct,sys
sys.path.insert(0,'_r275')
from common import B,sec_of,dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
def dis(va,n):
    nm,o=sec_of(va)
    print('  -- disasm @%08x'%va)
    c=0
    for (a,sz,mn,op) in md.disasm_lite(B[o:o+600],va):
        print('    %08x %-22s %s %s'%(a,B[o+a-va:o+a-va+sz].hex(' '),mn,op))
        c+=1
        if c>=n: break
hdr=[struct.unpack_from('<I',B,0x497000+4*i)[0] for i in range(16)]
names=['rec_size','rec_tag','rec_lo','rec_hi','F4','F5','F6','F7','F8','F9','F10','F11','F12','F13','F14','F15']
for n,v in zip(names,hdr): print('  %-9s 0x%08x'%(n,v))
print('\n1) host .text @0x40f0e0 length 0x140 (field F4/F5):')
dis(0x40f0e0,26)
print('\n2) .rdata at fileoff 0x3e1000 = VA 0x7e1000, first 0x40 bytes:')
print('   ',B[0x3e1000:0x3e1040].hex(' '))
print('   as 16 dwords:',[hex(x) for x in struct.unpack_from('<16I',B,0x3e1000)])
print('   length 0x608 -> VA range 0x7e1000..0x7e1608')
print('\n3) 0x793000 = RVA of .detour (0xb93000-0x400000):',hex(0xb93000-0x400000))
print('4) 0x108 = e_lfanew into payload')
print('\n5) do F4=0x40f0e0 and F8=0x3e1000 appear elsewhere?')
for val,lab in ((0x40f0e0,'F4'),(0x3e1000,'F8'),(0x793000,'F10'),(0x140,'F5'),(0x608,'F9'),(0x108,'F11')):
    pat=struct.pack('<I',val); out=[];s=0
    while True:
        j=B.find(pat,s)
        if j<0: break
        out.append(j); s=j+1
    print('   %s 0x%08x occurrences %d  first %s'%(lab,val,len(out),[hex(x) for x in out[:5]]))
