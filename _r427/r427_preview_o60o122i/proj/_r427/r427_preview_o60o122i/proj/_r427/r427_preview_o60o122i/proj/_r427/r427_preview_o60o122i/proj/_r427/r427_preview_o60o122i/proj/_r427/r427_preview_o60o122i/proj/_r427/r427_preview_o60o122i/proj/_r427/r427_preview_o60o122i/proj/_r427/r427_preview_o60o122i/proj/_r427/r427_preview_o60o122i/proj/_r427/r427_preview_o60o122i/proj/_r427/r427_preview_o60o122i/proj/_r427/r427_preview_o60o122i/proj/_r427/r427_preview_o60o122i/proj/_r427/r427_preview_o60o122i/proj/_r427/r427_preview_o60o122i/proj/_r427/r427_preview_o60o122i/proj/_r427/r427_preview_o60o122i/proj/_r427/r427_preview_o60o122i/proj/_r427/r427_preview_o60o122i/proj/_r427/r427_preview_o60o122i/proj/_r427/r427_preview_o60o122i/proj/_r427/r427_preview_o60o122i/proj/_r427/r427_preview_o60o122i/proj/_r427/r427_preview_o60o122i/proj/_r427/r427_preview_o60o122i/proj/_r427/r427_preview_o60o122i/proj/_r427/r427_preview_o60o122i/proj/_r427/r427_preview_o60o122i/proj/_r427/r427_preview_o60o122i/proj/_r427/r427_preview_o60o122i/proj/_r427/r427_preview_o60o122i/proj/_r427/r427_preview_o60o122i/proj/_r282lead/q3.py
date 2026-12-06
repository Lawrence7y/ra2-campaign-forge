import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
rows=[]
with open('_r281/insn2.tsv') as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((int(a,16),b,m,o))
def cstr(va,maxn=120):
    b=rd(va,maxn) or b''
    z=b.find(b'\0')
    return (b[:z] if z>=0 else b).decode('latin1')
print("strings:")
for va in (0x825f80,0x825f70,0x826064,0x825f2c,0x825e74):
    print("  0x%x = %r"%(va,cstr(va)))
# callers of 0x52ba51
s='0x52ba51'
print("\ncallers of %s:"%s,[("%x"%a,m,o) for a,b,m,o in rows if m in('call','jmp') and o==s])
# also find 0x52c580 alt entry? check for jmp into region
print("\nall refs to 0x52ba51 as imm anywhere:",[("%x"%a,m,o) for a,b,m,o in rows if '0x52ba51' in o])
