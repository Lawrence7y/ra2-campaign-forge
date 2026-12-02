import sys, bisect
sys.path.insert(0,'_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
def cs(va,n=40):
    b=rd(va,n); return b.split(b'\x00')[0].decode('latin1','replace')
i=bisect.bisect_left(ks,0x500b40); body=[]
for k in ks[i:]:
    body.append(k)
    if INS[k][0]=='ret': break
print("=== key literal -> next call -> first 5 field writes after call ===")
for idx,k in enumerate(body):
    mn,op=INS[k]
    if mn=='push' and op.startswith('0x'):
        v=int(op,16)
        if not (0x800000<=v<0x900000): continue
        s=cs(v,40)
        if not s or not s[0].isalpha(): continue
        nxt=[x for x in body[idx+1:idx+5] if INS[x][0]=='call']
        writes=[]
        for x in body[idx+1:idx+40]:
            m2,o2=INS[x]
            if m2=='mov' and o2.startswith(('byte ptr [ebx','dword ptr [ebx','word ptr [ebx')) and 'ptr [ebx +' in o2:
                writes.append((hex(x),o2))
            if len(writes)>=4: break
        print("  %-28r push@%08x call=%s" % (s[:26], k, [ (hex(c),INS[c][1]) for c in nxt]))
        for w in writes: print("        %s  %s"%w)
