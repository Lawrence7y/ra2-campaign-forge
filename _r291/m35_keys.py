import sys, bisect
sys.path.insert(0,'_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
OK=[];BAD=[]
def chk(n,c,extra=''):
    (OK if c else BAD).append(n); print(("PASS " if c else "FAIL ")+n+("  | "+extra if extra else ""))
def cs(va,n=48):
    b=rd(va,n); return b.split(b'\x00')[0].decode('latin1','replace')
i=bisect.bisect_left(ks,0x500b40); body=[]
for k in ks[i:]:
    body.append(k)
    if INS[k][0]=='ret': break
# criterion: the key string that is still on the stack for a given call = nearest preceding push of a .data literal
calls=[k for k in body if INS[k][0]=='call']
def PREF(op):
    d=op.split(',')[0]
    return d.startswith('byte ptr [ebx') or d.startswith('dword ptr [ebx') or d.startswith('word ptr [ebx') or d.startswith('byte ptr [esi') or d.startswith('dword ptr [esi')
rows=[]
for ci,c in enumerate(calls):
    # nearest preceding literal push
    keys=[k for k in body[:body.index(c)] if INS[k][0]=='push' and INS[k][1].startswith('0x')]
    key=None
    for k in reversed(keys):
        v=int(INS[k][1],16)
        if 0x800000<=v<0x900000:
            s=cs(v,32)
            if s and s[0].isalpha() and ' ' not in s and '\\' not in s:
                key=(k,s); break
    nxt=calls[ci+1] if ci+1<len(calls) else body[-1]
    seg=[x for x in body if c<x<nxt]
    wr=[(hex(x),INS[x][1]) for x in seg if INS[x][0]=='mov' and ', ' in INS[x][1]
        and PREF(INS[x][1])]
    rows.append((key,c,wr))
print("=== call-anchored key to store mapping in HouseClass INI loader 0x500b40 ===")
for key,c,wr in rows:
    if key and wr:
        print("  %-20s call@%08x -> %s" % (key[1], c, [w[1] for w in wr]))
print()
pc=[r for r in rows if r[0] and r[0][1]=='PlayerControl']
chk('K1 PlayerControl read is the boolean helper 0x5295f0', pc and INS[pc[0][1]][1]=='0x5295f0',
    INS[pc[0][1]][1] if pc else 'missing')
chk('K2 its first store is byte [ebx+0x1ed]=al',
    pc and pc[0][2][0]==('0x500bdd','byte ptr [ebx + 0x1ed], al'), str(pc[0][2][:2]) if pc else '')
tl=[r for r in rows if r[0] and r[0][1]=='TechLevel']
chk('K3 TechLevel -> dword [ebx+0x1d4]',
    tl and ('0x500bae','dword ptr [ebx + 0x1d4], eax') in tl[0][2], str(tl[0][2]) if tl else '')
cr=[r for r in rows if r[0] and r[0][1]=='Credits']
chk('K4 Credits -> dword [ebx+0x1dc] (value scaled by 100 via lea/shl)',
    cr and ('0x500bd0','dword ptr [ebx + 0x1dc], edx') in cr[0][2], str(cr[0][2]) if cr else '')
chk('K5 Credits scaling chain lea eax,[eax+eax*4] / lea edx,[eax+eax*4] / shl edx,2',
    INS[0x500bb9][1]=='eax, [eax + eax*4]' and INS[0x500bc5][1]=='edx, [eax + eax*4]'
    and INS[0x500bcc][1]=='edx, 2')
print()
print("=== 0x500be5..0x500c5d: what happens after the PlayerControl store ===")
for k in body[body.index(0x500be5):body.index(0x500c6f)]:
    print("   %08x %s %s"%(k,INS[k][0],INS[k][1]))
print()
print("TOTAL PASS=%d FAIL=%d"%(len(OK),len(BAD)))
