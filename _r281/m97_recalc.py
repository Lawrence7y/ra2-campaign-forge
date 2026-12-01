import re
NEW='_r281/insn2.tsv'
rows=[]
with open(NEW) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
ix={a:i for i,(a,b,m,o) in enumerate(rows)}
res=[]
def chk(n,c,d=''):
    res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  "+str(d) if d else ""))
i=ix['530460']; j=ix['531293']; seg=rows[i:j]
writes=[]
for k,(a,b,m,o) in enumerate(seg):
    mm=re.match(r'dword ptr \[(0x[0-9a-f]+)\], (eax|ebp)$',o)
    if m=='mov' and mm: writes.append((k,a,mm.group(1)))
exits=[(k,a) for k,(a,b,m,o) in enumerate(seg) if m=='ret']
dists=[]
for k,a in exits:
    g={w[2] for w in writes if w[0]<k}
    dists.append(len(g)); print(f"  exit {a}: distinct globals={len(g)} {sorted(g)}")
chk("R01 exit distinct-global counts == 1,6,7,8,11,12,13",dists==[1,6,7,8,11,12,13],dists)
# card A said 15 for last exit; check what 15 could be
last={w[2] for w in writes}
print("  loader distinct globals overall:",len(last))
# 0x884dc0 writer site
seg2=[(a,b,m,o) for a,b,m,o in rows if '699d30'<=a<='699d50']
chk("R02 0x699d49 is mov [ecx+eax*4],edi",any(a=='699d49' and o=='dword ptr [ecx + eax*4], edi' for a,b,m,o in seg2),[(a,m,o) for a,b,m,o in seg2])
chk("R03 0x699d43 is 基址载入",any(a=='699d43' and o=='ecx, dword ptr [0x884dc4]' for a,b,m,o in seg2),'')
k=[a for a,b,m,o in rows if a=='699980']
chk("R04 function entry 0x699980 exists with sub esp,0x5c4",bool(k) and rows[ix['699980']][2]=='sub',rows[ix['699980']] if k else None)
chk("R05 prev insn 0x69997a is ret 0x14",rows[ix['699980']-1][0]=='69997a' and rows[ix['699980']-1][3]=='0x14',rows[ix['699980']-1])
calls=[(a,o) for a,b,m,o in rows if m=='call' and o=='0x699980']
chk("R06 0x699980 single caller 0x697ad7",calls==[('697ad7','0x699980')],calls)
# shutdown bounds
S=[(a,b,m,o) for a,b,m,o in rows if '6be176'<=a<='6bec44']
chk("R07 0x6be176 starts the shutdown fn",rows[ix['6be176']-1][2]=='ret',rows[ix['6be176']-1])
chk("R08 0x6bec44 is jmp 0x7b86b0",any(a=='6bec44' and o=='0x7b86b0' for a,b,m,o in S),'')
rel=[(a,re.search(r'\[(0x[0-9a-f]+)\]',o).group(1)) for a,b,m,o in S if m=='mov' and re.match(r'ecx, dword ptr \[0x8[0-9a-f]+\]$',o)]
zer=[(a,re.search(r'\[(0x[0-9a-f]+)\]',o).group(1)) for a,b,m,o in S if m=='mov' and re.match(r'dword ptr \[0x8[0-9a-f]+\], ebx$',o)]
chk("R09 shutdown 49 releases / 60 zero-stores",len(rel)==49 and len(zer)==60,(len(rel),len(zer)))
chk("R10 zero-only set has 11 entries",len({g for a,g in zer}-{g for a,g in rel})==11,sorted({g for a,g in zer}-{g for a,g in rel}))
chk("R11 release-only set empty",not ({g for a,g in rel}-{g for a,g in zer}),'')
# 0x87e738 absence
chk("R12 0x87e738 absent in shutdown fn",not any('87e738' in o for a,b,m,o in S),'')
# 0x6be8b8..0x6be90d
T=[(a,b,m,o) for a,b,m,o in rows if '6be8b8'<=a<='6be90d']
chk("R13 window 6be8b8..6be90d has 29 insns",len(T)==29,len(T))
chk("R14 exactly 1 call [reg] in that window",sum(1 for a,b,m,o in T if m=='call')==1,[(a,m,o) for a,b,m,o in T if m=='call'])
chk("R15 dec edx then jle 0x6be90d present",any(a=='6be8e4' and m=='dec' for a,b,m,o in T) and any(a=='6be8ef' and o=='0x6be90d' for a,b,m,o in T),'')
# vector drain loops present
chk("R16 0x6be7b3 drain loop exists",any(a=='6be7b3' for a,b,m,o in S),'')
chk("R17 no 0x884df0 / 0x884db8 in shutdown",not any(('884df0' in o or '884db8' in o) for a,b,m,o in S),'')
print("\nTOTAL",len(res),"FAIL",sum(1 for n,c in res if not c))
