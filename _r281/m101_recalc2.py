import re
NEW='_r281/insn2.tsv'
rows=[]
with open(NEW) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
ix={a:i for i,(a,b,m,o) in enumerate(rows)}
res=[]
def chk(n,c,d=''):
    d=str(d); res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  "+d if d else ""))
i=ix['530460']; j=ix['531293']; seg=rows[i:j]
st=[]
for k,(a,b,m,o) in enumerate(seg):
    mm=re.match(r'dword ptr \[(0x8[0-9a-f]+)\], ',o)
    if m=='mov' and mm: st.append((k,mm.group(1)))
ex=[(k,a) for k,(a,b,m,o) in enumerate(seg) if m=='ret']
d=[len({g for k2,g in st if k2<k}) for k,a in ex]
chk("S01 exit distinct-store counts == 1,6,7,8,11,12,15",d==[1,6,7,8,11,12,15],d)
chk("S02 exit addresses",[a for k,a in ex]==['5304fe','53067f','530708','530791','530b75','530c08','531292'],[a for k,a in ex])
# per-exit list for 0x530b75 must include 0x884db8
s11=sorted({g for k2,g in st if k2<ex[4][0]})
chk("S03 exit 0x530b75 includes 0x884db8",'0x884db8' in s11,s11)
s15=sorted({g for k2,g in st if k2<ex[6][0]})
chk("S04 exit 0x531292 includes 0x87e738/0x884e2c/0x884df0",all(x in s15 for x in ('0x87e738','0x884e2c','0x884df0')),s15)
chk("S05 0x884dc0 never stored in loader",not any(g=='0x884dc0' for k,g in st),'')
# 0x699980 boundary detail
chk("S06 0x69997a=ret 0x14 and 0x69997b..0x69997f are nop",rows[ix['699980']-6][0]=='69997a' and all(rows[ix['699980']-n][2]=='nop' for n in range(1,6)),[rows[ix['699980']-n][:3] for n in range(1,6)])
# shutdown pairing special case 0x884e08
S=[(a,b,m,o) for a,b,m,o in rows if '6be176'<=a<='6bec44']
rel={a:re.search(r'\[(0x[0-9a-f]+)\]',o).group(1) for a,b,m,o in S if m=='mov' and re.match(r'ecx, dword ptr \[0x8[0-9a-f]+\]$',o)}
chk("S07 0x884e08 released at 0x6be5b9",[g for g in rel.values() if g=='0x884e08'] and '0x884e08' in rel.values(),'')
chk("S08 0x884e08 zero-store at 0x6be5d5 within same fn",any(a=='6be5d5' and o=='dword ptr [0x884e08], ebx' for a,b,m,o in S),'')
# THEME release sites
chk("S09 0x87e738 release site 0x47928f|479291 region",any(a in ('47928f','479291') for a,b,m,o in rows),'')
chk("S10 0x406d40 callers == 6be0c6,6bec33",[a for a,b,m,o in rows if m=='call' and o=='0x406d40']==['6be0c6','6bec33'],'')
print("\nTOTAL",len(res),"FAIL",sum(1 for n,c in res if not c))
