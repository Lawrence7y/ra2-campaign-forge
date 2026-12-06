#!/usr/bin/env python3
# R282 main: CORRECTION pass -- the 0x5518 store census must include BOTH encodings:
#   C7 /0  mov dword ptr [reg+disp32], imm32
#   89 /r  mov dword ptr [reg+disp32], reg     (register form; imm not present)
# Earlier census (m10/m11) used byte pattern 18 55 00 00 which DOES catch 89-form, but m10 decode-back
# required a memory operand with disp 0x5518 -- so 89-form should have been caught. Verify directly.
import sys, struct
sys.path.insert(0,'_r279')
from common import B, TIVFT, sec_of, dw
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def tdn(td):
    if td is None or dw(td)!=TIVFT: return None
    o=sec_of(td+8)[1]
    if o is None: return None
    r=B[o:o+96].split(b'\x00')[0]
    try: s=r.decode('ascii')
    except Exception: return None
    return s if '.?A' in s else None
print('=== raw bytes around the 4 install sites reported by m19 but missing from m10 ===')
for a in (0x40d1bc,0x5bda68,0x6cfe6e,0x5be0b4):
    o=sec_of(a-0x18)[1]
    print('  site 0x%x window:'%a)
    for ins in md.disasm(B[o:o+0x30],a-0x18):
        mk='   <<<' if ins.address==a else ''
        print('     0x%x  %-24s %s %s%s'%(ins.address,ins.bytes.hex(' '),ins.mnemonic,ins.op_str,mk))
print('=== full 18 55 00 00 byte census with per-site decode (all encodings) ===')
import collections
tb=sec_of(0x401000)[1]; text=B[tb:tb+0x3df38d]
pat=struct.pack('<I',0x5518); i=0; found=[]
while True:
    i=text.find(pat,i)
    if i<0: break
    va=0x401000+i
    best=None
    for back in range(1,13):
        st=i-back
        if st<0: continue
        try: ins=next(md.disasm(bytes(text[st:st+16]),0x401000+st))
        except Exception: continue
        if ins.address<=va and ins.address+ins.size>=va+4:
            best=(ins.address,ins.mnemonic+' '+ins.op_str,ins.bytes.hex(' '),ins.size)
            break
    found.append((hex(va),best))
    i+=1
print('  raw pattern hits %d'%len(found))
for va,b in found: print('   pattern@%s -> %s'%(va,b))
