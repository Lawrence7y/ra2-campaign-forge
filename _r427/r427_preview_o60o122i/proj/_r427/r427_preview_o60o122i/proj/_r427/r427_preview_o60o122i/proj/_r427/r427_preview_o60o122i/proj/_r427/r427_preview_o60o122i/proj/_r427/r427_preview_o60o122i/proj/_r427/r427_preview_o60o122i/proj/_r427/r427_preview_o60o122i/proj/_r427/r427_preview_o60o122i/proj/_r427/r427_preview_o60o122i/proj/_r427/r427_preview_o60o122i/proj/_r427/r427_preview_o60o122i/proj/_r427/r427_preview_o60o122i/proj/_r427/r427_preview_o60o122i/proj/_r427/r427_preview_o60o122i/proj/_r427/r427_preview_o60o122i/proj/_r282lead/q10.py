import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
rows=[]
with open('_r281/insn2.tsv') as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((int(a,16),b,m,o))
idx={r[0]:i for i,r in enumerate(rows)}
def cstr(va,maxn=120):
    b=rd(va,maxn) or b''
    z=b.find(b'\0'); return (b[:z] if z>=0 else b).decode('latin1')
print("== strings ==")
for va in (0x8268b0,0x8268a4,0x826898,0x825d44,0x81c2b4,0x826180):
    print("  0x%x = %r"%(va,cstr(va)))
print("\n== caller 0x48cccf context (±14) ==")
i=idx[0x48cccf]
for k in range(i-14,i+16):
    a,b,m,o=rows[k]; print(" %x %s %s"%(a,m,o))
print("\n== ebp writes inside 0x52ba60..0x52c9bd ==")
W=[r for r in rows if 0x52ba60<=r[0]<=0x52c9bd]
for a,b,m,o in W:
    if m in('mov','lea','xor','pop') and (o.startswith('ebp,') or o=='ebp' ): print(" %x %s %s"%(a,m,o))
print("\n== 0x531680 bounds/refs ==")
print("  prev insn before 0x531680:",[(hex(rows[idx[0x531680]-2+k][0]),rows[idx[0x531680]-2+k][2],rows[idx[0x531680]-2+k][3]) for k in range(3)])
print("  insn at 0x531680:",rows[idx[0x531680]][1],rows[idx[0x531680]][2],rows[idx[0x531680]][3])
