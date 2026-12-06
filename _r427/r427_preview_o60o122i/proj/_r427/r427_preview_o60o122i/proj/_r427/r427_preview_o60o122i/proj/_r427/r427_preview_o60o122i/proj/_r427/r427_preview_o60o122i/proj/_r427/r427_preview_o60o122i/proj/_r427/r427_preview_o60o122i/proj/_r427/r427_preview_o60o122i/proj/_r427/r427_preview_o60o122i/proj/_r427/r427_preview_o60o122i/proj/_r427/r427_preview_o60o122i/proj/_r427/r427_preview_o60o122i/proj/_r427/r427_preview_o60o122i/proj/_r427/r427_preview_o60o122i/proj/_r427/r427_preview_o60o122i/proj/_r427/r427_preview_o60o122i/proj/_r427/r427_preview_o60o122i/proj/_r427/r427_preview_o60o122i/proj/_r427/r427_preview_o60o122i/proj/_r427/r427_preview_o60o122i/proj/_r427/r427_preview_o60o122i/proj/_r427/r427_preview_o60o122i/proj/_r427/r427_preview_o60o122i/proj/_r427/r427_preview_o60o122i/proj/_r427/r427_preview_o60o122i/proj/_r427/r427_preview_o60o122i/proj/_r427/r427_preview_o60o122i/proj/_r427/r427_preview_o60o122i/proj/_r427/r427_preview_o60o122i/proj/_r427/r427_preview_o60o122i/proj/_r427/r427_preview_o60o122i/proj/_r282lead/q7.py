import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
rows=[]
with open('_r281/insn2.tsv') as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((int(a,16),b,m,o))
idx={r[0]:i for i,r in enumerate(rows)}
def fn(va,lim=3000):
    i=idx[va]; out=[]
    for k in range(i,min(i+lim,len(rows))):
        out.append(rows[k])
        if rows[k][2] in('ret','jmp','iretd'): break
    return out
B=fn(0x52ba5a,4000)
print("entry bytes:",rd(0x52ba5a,12).hex())
print("insns %d  last: %x %s %s"%(len(B),B[-1][0],B[-1][2],B[-1][3]))
print("rets:",["%x"%a for a,b,m,o in B if m=='ret'])
print("\nfirst 30:")
for a,b,m,o in B[:30]: print(" %x %s %s"%(a,m,o))
# list every call/imm-global in order with decoded message strings
def cstr(va,maxn=100):
    b=rd(va,maxn) or b''
    z=b.find(b'\0'); return (b[:z] if z>=0 else b).decode('latin1')
print("\n== call sequence with string args (push 0x8xxxxx immediately before call) ==")
for k,(a,b,m,o) in enumerate(B):
    if m=='call':
        pre=B[max(0,k-2):k]
        s=''
        for pa,pb,pm,po in pre:
            if pm=='push' and po.startswith('0x8'):
                s=cstr(int(po,16))
        print(" %x call %s   %s"%(a,o,('"'+s+'"') if s else ''))
