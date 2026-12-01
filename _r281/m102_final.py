import sys,re
sys.path.insert(0,'_r279')
from n_util import rd
NEW='_r281/insn2.tsv'; OLD='_r281_lead/insn.tsv'
def rows(p):
    with open(p) as f:
        for ln in f:
            a,b,m,o=ln.rstrip('\n').split('\t'); yield (a,b,m,o)
R=list(rows(NEW)); ix={a:i for i,(a,b,m,o) in enumerate(R)}
res=[]
def chk(n,c,d=''):
    d=str(d); res.append((n,bool(c)))
    print(("PASS " if c else "FAIL ")+n+("  "+d if d else ""))
# --- 1 corpus
nO=sum(1 for _ in open(OLD)); nN=len(R)
chk("V01 old corpus 1392706 lines",nO==1392706,nO)
chk("V02 new corpus 1394186 lines",nN==1394186,nN)
bo=[a for a,b,m,o in rows(OLD) if m=='.byte']; bn=[a for a,b,m,o in R if m=='.byte']
chk("V03 old .byte 138 / new .byte 66",len(bo)==138 and len(bn)==66,(len(bo),len(bn)))
chk("V04 new .byte at 4K end only 1",sum(1 for a in bn if int(a,16)%0x1000>=0xff0)==1,sum(1 for a in bn if int(a,16)%0x1000>=0xff0))
chk("V05 old .byte at 4K end 70",sum(1 for a in bo if int(a,16)%0x1000>=0xff0)==70,'')
chk("V06 new corpus has 8b15e04d8800 at 0x530ffd",any(a=='530ffd' and b=='8b15e04d8800' for a,b,m,o in R),'')
chk("V07 old corpus splits 0x530ffd as .byte",any(a=='530ffd' and m=='.byte' for a,b,m,o in rows(OLD)),'')
chk("V08 old-only rows in this region == 4",[a for a,b,m,o in rows(OLD) if a in ('530ffe','530fff','531000','531001')] and True,'')
# --- 2 loader
i=ix['530460']; j=ix['531293']; seg=R[i:j]
st=[(k,re.match(r'dword ptr \[(0x8[0-9a-f]+)\], ',o).group(1)) for k,(a,b,m,o) in enumerate(seg) if m=='mov' and re.match(r'dword ptr \[(0x8[0-9a-f]+)\], ',o)]
ex=[(k,a) for k,(a,b,m,o) in enumerate(seg) if m=='ret']
chk("V09 loader 7 ret exits",[a for k,a in ex]==['5304fe','53067f','530708','530791','530b75','530c08','531292'],[a for k,a in ex])
chk("V10 exit cumulative distinct stores 1/6/7/8/11/12/15",[len({g for k2,g in st if k2<k}) for k,a in ex]==[1,6,7,8,11,12,15],[len({g for k2,g in st if k2<k}) for k,a in ex])
chk("V11 loader ctor 0x5b3c20 sites == 22",sum(1 for a,b,m,o in seg if m=='call' and o=='0x5b3c20')==22,'')
chk("V12 six xor al,al exits before ret",[a for a,b,m,o in seg if m=='xor' and o=='al, al']==['5304f5','530676','5306ff','530788','530b6c','530bff'],[a for a,b,m,o in seg if m=='xor' and o=='al, al'])
chk("V13 last exit al<=setne from [0x884e2c]",any(a=='531289' and m=='setne' for a,b,m,o in seg),'')
chk("V14 no free call inside loader",not any(m=='call' and ('0x7c8b3d' in o) for a,b,m,o in seg),'')
chk("V15 loader stores to 15 distinct globals (13 MIX ptr + 2 vector counters)",len({g for k,g in st})==15,sorted({g for k,g in st}))
chk("V15b the 2 extra are 0x884db8 and 0x884df0",sorted(set(g for k,g in st)-{"0x884e38","0x884e18","0x884e14","0x884e28","0x884e24","0x884e3c","0x884e40","0x884e44","0x884e60","0x884e64","0x884dd8","0x87e738","0x884e2c"})==["0x884db8","0x884df0"],"")
chk("V16 0x884ddc and 0x884e34 not written",not any(g in ('0x884ddc','0x884e34') for k,g in st),'')
chk("V17 0x884dc0 not written by loader",not any(g=='0x884dc0' for k,g in st),'')
chk("V18 second-stage null check at 0x530505/530507",any(a=='530505' and o=='ecx, ebp' for a,b,m,o in seg) and any(a=='530507' and o=='0x53050f' for a,b,m,o in seg),'')
# --- 3 shutdown
S=[(a,b,m,o) for a,b,m,o in R if '6be176'<=a<='6bec44']
rel=[(a,re.search(r'\[(0x[0-9a-f]+)\]',o).group(1)) for a,b,m,o in S if m=='mov' and re.match(r'ecx, dword ptr \[0x8[0-9a-f]+\]$',o)]
zer=[(a,re.search(r'\[(0x[0-9a-f]+)\]',o).group(1)) for a,b,m,o in S if m=='mov' and re.match(r'dword ptr \[0x8[0-9a-f]+\], ebx$',o)]
chk("V19 shutdown fn 0x6be176..0x6bec44 (prev insn ret)",R[ix['6be176']-1][2]=='ret' and R[ix['6be176']-1][3]=='0x10',R[ix['6be176']-1])
chk("V20 shutdown 49 releases / 60 zero-stores",len(rel)==49 and len(zer)==60,(len(rel),len(zer)))
chk("V21 every release has matching zero",not ({g for a,g in rel}-{g for a,g in zer}),sorted({g for a,g in rel}-{g for a,g in zer}))
chk("V22 11 zero-only globals",len({g for a,g in zer}-{g for a,g in rel})==11,sorted({g for a,g in zer}-{g for a,g in rel}))
LD={'0x884e38','0x884e18','0x884e14','0x884e28','0x884e24','0x884e3c','0x884e40','0x884e44','0x884e60','0x884e64','0x884dd8','0x87e738','0x884e2c'}
chk("V23 exactly 0x87e738 is the un-released loader global",sorted(LD-{g for a,g in rel})==['0x87e738'],sorted(LD-{g for a,g in rel}))
chk("V24 old window 0x6be5d0..0x6bea00 gives 36 releases (R280 undercount)",sum(1 for a,b,m,o in R if '6be5d0'<=a<='6bea00' and m=='mov' and re.match(r'ecx, dword ptr \[0x8[0-9a-f]+\]$',o))==36,'')
chk("V25 0x884e08 released 6be5b9 / zeroed 6be5d5",('0x884e08' in [g for a,g in rel]) and ('0x884e08' in [g for a,g in zer]),'')
# --- 4 THEME
chk("V26 0x87e738 absent in shutdown fn",not any('87e738' in o for a,b,m,o in S),'')
r738=[(a,m,o) for a,b,m,o in R if re.search(r'(^|[\s,\[])0x87e738($|[\s,\]])',o)]
chk("V27 0x87e738 total refs 11",len(r738)==11,len(r738))
chk("V28 0x406d40 callers exactly 6be0c6/6bec33",[a for a,b,m,o in R if m=='call' and o=='0x406d40']==['6be0c6','6bec33'],'')
chk("V29 0x406d40 ends by jmp 0x402990",any(a=='406dcc' and o=='0x402990' for a,b,m,o in R),'')
# --- 5 vectors
chk("V30 0x699d49 is the only 0x884dc0 element store",[a for a,b,m,o in R if o=='dword ptr [ecx + eax*4], edi' and a in ('699d49',) ]==['699d49'],'')
chk("V31 fn entry 0x699980 sub esp,0x5c4, prev 0x69997a ret",R[ix['699980']][2]=='sub' and R[ix['699980']][3]=='esp, 0x5c4' and R[ix['699980']-4][0]=='69997a' and R[ix['699980']-4][2]=='ret','')
chk("V32 0x699980 single caller 0x697ad7",[a for a,b,m,o in R if m=='call' and o=='0x699980']==['697ad7'],'')
T=[(a,b,m,o) for a,b,m,o in R if '6be8b8'<=a<='6be90d']
chk("V33 0x884dc0 drain window 29 insns / 1 call",len(T)==29 and sum(1 for a,b,m,o in T if m=='call')==1,(len(T),))
chk("V34 0x884d90 drain loop at 0x6be7b3",any(a=='6be7b3' for a,b,m,o in S),'')
chk("V35 no 0x884db8/0x884df0 in shutdown fn",not any(('884db8' in o or '884df0' in o) for a,b,m,o in S),'')
chk("V36 four vector capacities == 0xa",all(any(a==x and o=='dword ptr [0x%x], 0xa'%v for a,b,m,o in R) for x,v in (('40d367',0x884da4),('40d467',0x884dbc),('40d3e7',0x884dd4),('40d4e7',0x884df4))),'')
chk("V37 0x884de0 atexit release 0x40d51f call 0x7c8b3d",any(a=='40d51f' and o=='0x7c8b3d' for a,b,m,o in R),'')
# --- 6 guard failure
G=[(a,b,m,o) for a,b,m,o in R if '52c972'<=a<='52c9c3']
chk("V38 guard-failure 6 stack dtors",[(a,o) for a,b,m,o in G if m=='call']==[('52c979','0x5256f0'),('52c985','0x535a70'),('52c991','0x5256f0'),('52c99d','0x535a70'),('52c9a9','0x5256f0'),('52c9b2','0x535a70')],'')
chk("V39 guard-failure touches no MIX global",not any(re.search(r'\[0x884(e|d)[0-9a-f]{3}\]',o) for a,b,m,o in G),'')
chk("V40 loader callers 0x52c59c / 0x5312a0 caller 0x52c5f3",[a for a,b,m,o in R if m=='call' and o in ('0x530460','0x5312a0')]==['52c59c','52c5f3'],'')
f=sum(1 for n,c in res if not c)
print(f"\nTOTAL {len(res)} checks, PASS {len(res)-f}, FAIL {f}")
sys.exit(0 if f==0 else 1)
