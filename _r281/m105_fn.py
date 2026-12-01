R=[]
with open('_r281/insn2.tsv') as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t')
        v=int(a,16)
        if 0x6bd000<=v<=0x6bed00: R.append((a,m,o,v))
# find function bounds around 0x6be0c6 and 0x6bec33
ix={r[0]:i for i,r in enumerate(R)}
def bound(addr):
    i=ix[addr]
    st=None
    for k in range(i,0,-1):
        if R[k][1]=='ret' and R[k+1][1]=='nop':
            st=R[k+1][0]; break
    en=None
    for k in range(i,len(R)):
        if R[k][1] in ('ret','jmp') and R[k+1][1]=='nop':
            en=R[k][0]; break
    return st,en
for a in ('6be0c6','6bec33'):
    print(a,"function bounds",bound(a))
print("\n== 0x6be176 / 0x6be0?? : which function contains 6be0c6? prev ret+pad ==")
i=ix['6be0c6']
for k in range(i-1,i-8,-1):
    print("  ",R[k][0],R[k][1],R[k][2])
