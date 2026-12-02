import sys, struct, bisect, re
sys.path.insert(0,'_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
CALLT=sorted(set(int(m.group(1),16) for a in ks for m in [re.match(r'^0x([0-9a-f]+)$',INS[a][1])] if INS[a][0]=='call' and m))
def fent(a):
    i=bisect.bisect_right(CALLT,a)-1; return CALLT[i] if i>=0 else None
print("=== definitive write census (mov only, dst is the field) ===")
for off in (0x1ec,0x1ed,0x1ee):
    pat='+ 0x%x]'%off
    rows=[]
    for a in ks:
        mn,op=INS[a]
        if mn!='mov' or ',' not in op: continue
        dst,src=op.split(',',1)
        if not dst.rstrip().endswith(pat): continue
        stack='[esp' in dst
        width=dst.split(' ptr')[0].strip()
        rows.append((a,width,stack,fent(a),src.strip()))
    obj=[r for r in rows if not r[2]]
    st=[r for r in rows if r[2]]
    print(" offset %#x : total=%d object=%d stack=%d"%(off,len(rows),len(obj),len(st)))
    for w in ('byte','dword','word'):
        sel=[r for r in obj if r[1]==w]
        print("   object %s = %d :"%(w,len(sel)))
        for r in sel: print("     %08x fn=%-7s src=%s"%(r[0],'%x'%r[3],r[4]))
    print("   stack(excluded) = %d : %s"%(len(st),' '.join('%x'%r[0] for r in st)))
