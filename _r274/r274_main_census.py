import pefile,struct
from capstone import *
p='ra2bench/gamemd.exe'
d=open(p,'rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
secs=[]
for s in pe.sections:
    secs.append((s.Name.decode().rstrip('\0'), ib+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))
print('sections:',[(n,hex(a),hex(v)) for n,a,v,r,rs in secs])
def sec_of(rva):
    for n,a,v,r,rs in secs:
        if a-ib<=rva<a-ib+v: return n
    return None
targets={0xb93000:'清单VA',0x793758:'xyr IAT槽RVA',0x40b93758:'xyr IAT槽VA',0x793d68:'xyr名串RVA',
         0x40b93d68:'xyr名串VA',0x793148:'xyr OFT RVA',0x7955c0:'DD1 RVA',0x40f0e0:'原表VA',
         0x80f0e0:'原表RVA',0x3e10d0:'KERNEL32 IAT RVA',0xb93000:'清单',0x7e10d0:'导入名区RVA'}
print()
print('=== aligned dword census (all sections) ===')
for t,lab in targets.items():
    hits=[]
    for n,a,v,r,rs in secs:
        seg=d[r:r+rs]
        baseRVA=a-ib
        for i in range(0, len(seg)-3, 4):
            if struct.unpack_from('<I',seg,i)[0]==t:
                hits.append((n, baseRVA+i))
    print('  %#010x %-16s n=%d  %s'%(t,lab,len(hits),[(h[0],hex(h[1])) for h in hits[:10]]))
print()
print('=== .text imm32 in [0xb93000,0xb95718) : instruction-level classification ===')
txt=[s for s in secs if s[0]=='.text'][0]
n,va,vsz,raw,rsz=txt
seg=d[raw:raw+rsz]
md=Cs(CS_ARCH_X86,CS_MODE_32)
raw_hits=[]
for i in range(0,len(seg)-3,1):
    v=struct.unpack_from('<I',seg,i)[0]
    if 0xb93000<=v<0xb95718: raw_hits.append(i)
print('  unaligned byte-scan hits:',len(raw_hits))
aligned=[h for h in raw_hits if h%4==0]
print('  4-byte aligned hits:',len(aligned),[hex(va+va-ib+h) for h in aligned])
# decode each aligned hit: start disasm from hit-15..hit and see if the dword is an operand
md2=Cs(CS_ARCH_X86,CS_MODE_32); md2.detail=True
for h in aligned:
    found=None
    for back in range(0,16):
        s=h-back
        if s<0: continue
        for ins in md2.disasm(seg[s:s+18], va+s):
            if ins.address<=va+h<ins.address+ins.size:
                if ins.address+ins.size>=va+h+4:
                    found=(ins, back)
                break
            break
        if found: break
    ins,back=found
    print('   hit %#x: insn %#x (%d bytes) %s %s  -> dword is operand? %s'%(va+h, ins.address, ins.size, ins.mnemonic, ins.op_str, h in [ins.address+x for x in range(ins.size)]))
