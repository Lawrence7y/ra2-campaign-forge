import sys, bisect
sys.path.insert(0,'_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
def cs(va,n=40):
    b=rd(va,n); return b.split(b'\x00')[0].decode('latin1','replace')
OK=[];BAD=[]
def chk(n,c,extra=''):
    (OK if c else BAD).append(n); print(("PASS " if c else "FAIL ")+n+("  | "+extra if extra else ''))
# collect key pushes in 0x500b40 body
i=bisect.bisect_left(ks,0x500b40); body=[]
for k in ks[i:]:
    body.append(k)
    if INS[k][0]=='ret': break
keys=[]
for k in body:
    if INS[k][0]=='push' and INS[k][1].startswith('0x'):
        v=int(INS[k][1],16)
        if 0x810000<=v<0x850000:
            s=cs(v,32)
            if s and s[0].isalpha() and ' ' not in s and '\\' not in s:
                keys.append((k,s))
print("=== key pushes in 0x500b40 (interval mapping) ===")
rows=[]
for idx,(k,s) in enumerate(keys):
    nxt = keys[idx+1][0] if idx+1<len(keys) else body[-1]
    seg=[x for x in body if k<x<nxt]
    wr=[]
    for x in seg:
        mn,op=INS[x]
        if mn=='mov' and ', ' in op:
            dst=op.split(',')[0]
            if dst.startswith('dword ptr [ebx +') or dst.startswith('byte ptr [ebx +') or dst.startswith('word ptr [ebx +'):
                wr.append((hex(x),op))
    calls=[(hex(x),INS[x][1]) for x in seg if INS[x][0]=='call']
    rows.append((s,k,wr,calls))
    print("  %-22s @ %08x  calls=%s" % (s,k,[c[1] for c in calls][:4]))
    for w in wr: print("        %s  %s"%w)
print()
chk('K1 PlayerControl interval writes exactly one field: byte [ebx+0x1ed] = al',
    rows[2][0]=='PlayerControl' and rows[2][2]==[('0x500bdd','byte ptr [ebx + 0x1ed], al')],
    str(rows[2][2]))
chk('K2 TechLevel interval writes dword [ebx+0x1d4] = eax',
    rows[0][0]=='TechLevel' and ('0x500bae','dword ptr [ebx + 0x1d4], eax') in rows[0][2], str(rows[0][2]))
chk('K3 Credits interval writes dword [ebx+0x1dc] = edx',
    rows[1][0]=='Credits' and ('0x500bd0','dword ptr [ebx + 0x1dc], edx)') in rows[1][2] or
    ('0x500bd0','dword ptr [ebx + 0x1dc], edx') in rows[1][2], str(rows[1][2]))
print("TOTAL PASS=%d FAIL=%d"%(len(OK),len(BAD)))
