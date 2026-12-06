import sys,struct
sys.path.insert(0,'_r287b')
from lib import rd,dis,r2o,sec_of
print("=== disasm 0x4f5640..0x4f5720 with skipdata to see alignment ===")
import capstone
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
base=0x4f5640
for ins in md.disasm(rd(base,0x100),base):
    mark=" <<<" if ins.address in (0x4f56e5,0x4f56eb) else ""
    print("  %08x %-26s %s %s%s"%(ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str,mark))
print()
print("=== corpus rows around 0x4f56e5 ===")
rows=[l.rstrip('\n').split('\t') for l in open('_r281_lead/insn.tsv')]
for r in rows:
    a=int(r[0],16)
    if 0x4f56b0<=a<=0x4f5710:
        mark=" <<<" if a in (0x4f56e5,0x4f56eb) else ""
        print("  %s %-24s %s %s%s"%(r[0],r[1],r[2],r[3],mark))
