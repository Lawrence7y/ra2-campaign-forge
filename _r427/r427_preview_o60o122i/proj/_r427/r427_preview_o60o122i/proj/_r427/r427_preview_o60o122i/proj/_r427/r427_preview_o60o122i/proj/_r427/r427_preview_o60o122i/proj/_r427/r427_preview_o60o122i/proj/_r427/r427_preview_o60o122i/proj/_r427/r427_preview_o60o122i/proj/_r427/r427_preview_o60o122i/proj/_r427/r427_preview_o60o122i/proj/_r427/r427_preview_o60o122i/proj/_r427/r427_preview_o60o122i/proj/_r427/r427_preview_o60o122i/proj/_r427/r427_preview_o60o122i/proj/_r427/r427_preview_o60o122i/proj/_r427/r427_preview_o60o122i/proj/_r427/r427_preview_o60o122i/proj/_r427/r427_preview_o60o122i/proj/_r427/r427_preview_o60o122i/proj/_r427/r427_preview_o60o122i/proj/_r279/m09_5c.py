# R279 main: ONE-pass full .text indirect-call displacement histogram (64KB chunks, detail on), then pick buckets.
import capstone, n_util as U
from collections import Counter
TEXT_LO,TEXT_HI=0x401000,0x401000+0x3df38d
disp=Counter(); forms=Counter(); sites={}
callonly=Counter()
CH=0x10000; va=TEXT_LO; total=0
while va<TEXT_HI:
    n=min(CH, TEXT_HI-va); b=U.rd(va,n)
    if not b: break
    m=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); m.detail=True; m.skipdata=True
    last=None
    for i in m.disasm(b,va):
        if i.address+len(i.bytes) > va+CH:
            break
        last=i
        total+=1
        if i.mnemonic in ('call','jmp') and i.operands and i.operands[0].type==capstone.x86.X86_OP_MEM:
            mem=i.operands[0].mem
            if mem.base!=0 and mem.index==0:
                d=mem.disp
                disp[d]+=1
                if i.mnemonic=='call': callonly[d]+=1
                if d in (0x2c,0x5c,0x60,0x5d):
                    sites.setdefault(d,[]).append((i.address,i.mnemonic,i.bytes.hex()))
    del m
    if last is None: break
    va=last.address+len(last.bytes)
print("instructions scanned:", total)
print("distinct dispatch displacements:", len(disp))
for d in (0x2c,0x5c,0x60,0x5d):
    print(f"  disp {d:#04x}: {disp.get(d,0)} sites")
print("\ntop-12 displacement buckets:", disp.most_common(12))
res=[]
def chk(n,c,dd=""):
    res.append((n,c)); print(("PASS " if c else "FAIL ")+n+(" | "+dd if dd else ""))
print("  call-only counts: 0x2c=%d 0x5c=%d 0x60=%d"%(callonly.get(0x2c,0),callonly.get(0x5c,0),callonly.get(0x60,0)))
chk("call/jmp [reg+0x5c] total == 166 (0xa6) -> refutes R278 '82'", disp.get(0x5c,0)==166, f"measured {disp.get(0x5c,0)}")
chk("call-only [reg+0x60] == 234 (matches card A)", callonly.get(0x60,0)==234, f"measured {callonly.get(0x60,0)}")
chk("call-only [reg+0x2c] == 1109 (matches card A)", callonly.get(0x2c,0)==1109, f"measured {callonly.get(0x2c,0)}")
chk("call-only [reg+0x5c] == 165 or 166", callonly.get(0x5c,0) in (165,166), f"measured {callonly.get(0x5c,0)}")
chk("negative control odd disp 0x5d == 0", disp.get(0x5d,0)==0, f"measured {disp.get(0x5d,0)}")
print("\n  0x5c first 12:", [hex(a) for a,_,_ in sites.get(0x5c,[])[:12]])
print("  0x5c byte forms:", sorted(set(b for _,_,b in sites.get(0x5c,[]))))
print("\nTOTAL PASS=%d FAIL=%d"%(sum(1 for _,c in res if c),sum(1 for _,c in res if not c)))
