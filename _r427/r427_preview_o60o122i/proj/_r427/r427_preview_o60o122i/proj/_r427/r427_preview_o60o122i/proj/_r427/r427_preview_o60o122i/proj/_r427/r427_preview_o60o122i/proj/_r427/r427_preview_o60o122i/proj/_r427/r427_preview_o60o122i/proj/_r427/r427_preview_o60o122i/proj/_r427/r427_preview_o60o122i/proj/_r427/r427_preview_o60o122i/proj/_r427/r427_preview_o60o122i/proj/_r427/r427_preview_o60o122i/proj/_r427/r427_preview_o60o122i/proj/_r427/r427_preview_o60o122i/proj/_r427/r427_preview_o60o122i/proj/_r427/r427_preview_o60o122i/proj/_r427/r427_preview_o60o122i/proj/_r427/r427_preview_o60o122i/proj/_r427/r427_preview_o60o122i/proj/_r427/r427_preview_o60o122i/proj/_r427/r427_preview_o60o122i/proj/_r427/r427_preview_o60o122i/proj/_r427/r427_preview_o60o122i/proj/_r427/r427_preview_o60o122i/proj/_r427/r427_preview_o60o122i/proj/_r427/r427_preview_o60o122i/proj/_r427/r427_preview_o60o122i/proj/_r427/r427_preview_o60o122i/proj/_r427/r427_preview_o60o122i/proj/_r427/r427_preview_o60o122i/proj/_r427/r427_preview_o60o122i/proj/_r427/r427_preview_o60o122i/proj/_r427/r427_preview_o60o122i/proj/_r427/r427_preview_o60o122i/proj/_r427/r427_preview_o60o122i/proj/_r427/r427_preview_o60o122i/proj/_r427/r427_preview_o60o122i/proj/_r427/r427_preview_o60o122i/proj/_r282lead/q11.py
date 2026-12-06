import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
rows=[]
with open('_r281/insn2.tsv') as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((int(a,16),b,m,o))
idx={r[0]:i for i,r in enumerate(rows)}
# validate instruction decoding of the region 0x48cca0..0x48ccc0
for k in range(idx[0x48cca0],idx[0x48ccc0]+1):
    a,b,m,o=rows[k]; print(" %x %s %s"%(a,m,o))
# check 0x48ccc0 bytes
print("bytes 0x48ccb8..0x48cce0:",rd(0x48ccb8,0x28).hex())
