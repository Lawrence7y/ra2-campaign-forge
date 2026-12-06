import sys
def num(s): return int(s,16)
lo=num(sys.argv[1]); hi=num(sys.argv[2])
pat=sys.argv[3] if len(sys.argv)>3 else None
n=0
with open('_r281_lead/insn.tsv') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        a=int(p[0],16)
        if a<lo or a>hi: continue
        if pat and pat.lower() not in line.lower(): continue
        print("%08x  %-20s %-7s %s"%(a,p[1],p[2],p[3])); n+=1
print("### count=%d range=%08x-%08x"%(n,lo,hi))
