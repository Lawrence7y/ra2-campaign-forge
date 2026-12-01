import sys,re
sys.path.insert(0,'_r279')
from n_util import *
P='_r281_lead/insn.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
tsv={a:(b,m,o) for a,b,m,o in rows}
import capstone
md=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.skipdata=True
def dec(va,n):
    out=[]
    for ins in md.disasm(rd(va,n), va):
        out.append((ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
    return out
print("== re-decode 0x530fd0..0x531020 from 0x530fd0 ==")
for t in dec(0x530fd0,0x50):
    a=format(t[0],'x'); b,m,o=t[1],t[2],t[3]
    same = tsv.get(a)==(b,m,o)
    print(("OK " if same else "DIFF"), a,b,m,o, "" if same else f"| tsv={tsv.get(a)}")
print("\n== global scan: address lines whose TSV bytes are invalid decode (byte/insn desync probe) ==")
# scan whole .text for ret-terminated then verify a sample: count lines with mnemonic '.byte'
nb=sum(1 for a,b,m,o in rows if m=='.byte')
print("TSV .byte lines:",nb)
print("\n== refs 0x87e738 (full) ==")
for a,b,m,o in rows:
    if '87e738' in o: print(a,m,o)
print("\n== 0x884de4/0x884df0 outside 0x40d4xx and 0x530f/5311 ==")
for a,b,m,o in rows:
    if re.search(r'0x884d(e4|f0)\b',o) and not ('40d4'<=a[:4]<='40d4') and not ('530f'<=a[:4]<='5311'):
        print(a,m,o)
