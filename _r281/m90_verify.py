import sys,re
sys.path.insert(0,'_r279')
from n_util import rd,u32
OLD='_r281_lead/insn.tsv'; NEW='_r281/insn2.tsv'
RANGES=[(0x400000,0x401200),(0x406c00,0x406e20),(0x40d300,0x40d5a0),(0x479000,0x479800),
        (0x525600,0x525a00),(0x52c000,0x52d400),(0x530000,0x531300),(0x531300,0x531900),
        (0x534a00,0x535400),(0x699c00,0x69a300),(0x6be000,0x6bec60),(0x5b3c00,0x5b3c60)]
def inr(v): return any(lo<=v<=hi for lo,hi in RANGES)
def loadsub(p):
    d={}
    with open(p) as f:
        for ln in f:
            a,b,m,o=ln.rstrip('\n').split('\t'); v=int(a,16)
            if inr(v): d[a]=(b,m,o)
    return d
O=loadsub(OLD); N=loadsub(NEW)
res=[]
def chk(name,cond,detail=''):
    detail=str(detail); res.append((name,bool(cond),detail)); print(("PASS " if cond else "FAIL ")+name+("  "+detail if detail else ""))
# corpus sizes
nO=sum(1 for _ in open(OLD)); nN=sum(1 for _ in open(NEW))
chk("P01 old lines==1392706",nO==1392706,str(nO))
chk("P02 new lines==1394186",nN==1394186,str(nN))
# diff restricted
onlyO=sorted(set(O)-set(N)); onlyN=sorted(set(N)-set(O))
diff=[a for a in sorted(set(O)&set(N)) if O[a]!=N[a]]
chk("P03 range-diff: only_old==4",len(onlyO)==4,str(onlyO))
chk("P04 range-diff: only_new==0",len(onlyN)==0,str(onlyN))
chk("P05 range-diff: text_diff==1 at 0x530ffd",diff==['530ffd'],str(diff))
chk("P06 old 0x530ffd is .byte 0x8b",O['530ffd']==('8b','.byte','0x8b'),str(O['530ffd']))
chk("P07 new 0x530ffd is mov edx,[0x884de0]",N['530ffd'][1:]==('mov','edx, dword ptr [0x884de0]'),str(N['530ffd']))
# loader exits
def rows_in(p,lo,hi):
    out=[]
    with open(p) as f:
        for ln in f:
            a,b,m,o=ln.rstrip('\n').split('\t')
            if lo<=a<=hi: out.append((a,b,m,o))
    return out
L=rows_in(NEW,'530460','53129f')
rets=[a for a,b,m,o in L if m=='ret']
chk("P08 loader ret count==7",len(rets)==7,str(rets))
chk("P09 loader last ret==0x531292",rets[-1]=='531292',rets[-1])
ctr=[a for a,b,m,o in L if m=='call' and o=='0x5b3c20']
chk("P10 loader call 0x5b3c20==22",len(ctr)==22,str(len(ctr)))
wr={}
for a,b,m,o in L:
    mm=re.match(r'dword ptr \[(0x[0-9a-f]+)\], (eax|ebp)$',o)
    if m=='mov' and mm: wr.setdefault(mm.group(1),[]).append(a)
exp={'0x884e38','0x884e18','0x884e14','0x884e28','0x884e24','0x884e3c','0x884e40','0x884e44','0x884e60','0x884e64','0x884dd8','0x87e738','0x884e2c'}
chk("P11 loader distinct globals==13",set(wr)==exp,sorted(set(wr)))
chk("P12 0x884ddc NOT written by loader",not any('0x884ddc'==k for k in wr),'')
chk("P13 0x884e34 NOT written by loader",not any('0x884e34'==k for k in wr),'')
chk("P14 0x884e2c written 6x (3 pairs)",len(wr['0x884e2c'])==6,str(wr['0x884e2c']))
# returns
tail=[(a,m,o) for a,b,m,o in L if a>='53127b']
chk("P15 last exit uses setne al",any(m=='setne' for a,m,o in tail),'')
xor=[a for a,b,m,o in L if m=='xor' and o=='al, al']
chk("P16 six xor al,al exits",len(xor)==6,str(xor))
# no rollback
frees=[a for a,b,m,o in L if m=='call' and ('0x7c8b3d' in o)]
chk("P17 no free(0x7c8b3d) inside loader",len(frees)==0,str(frees))
# THEME
S=rows_in(NEW,'6be5d0','6bea10')
chk("P18 0x87e738 absent from shutdown seg",not any('87e738' in o for a,b,m,o in S),'')
rel=[(a,o) for a,b,m,o in S if m=='mov' and re.match(r'ecx, dword ptr \[0x8[0-9a-f]+\]$',o)]
chk("P19 shutdown linear releases==36",len(rel)==36,str(len(rel)))
zer=[(a,o) for a,b,m,o in S if m=='mov' and re.match(r'dword ptr \[0x8[0-9a-f]+\], ebx$',o)]
chk("P20 shutdown zero-stores==36",len(zer)==36,str(len(zer)))
relset={re.search(r'\[(0x[0-9a-f]+)\]',o).group(1) for a,o in rel}
zerset={re.search(r'\[(0x[0-9a-f]+)\]',o).group(1) for a,o in zer}
chk("P21 released-not-zeroed=={0x887324}",relset-zerset=={'0x887324'},str(relset-zerset))
chk("P22 zeroed-not-released=={0x884e08}",zerset-relset=={'0x884e08'},str(zerset-relset))
# vector drain loops in shutdown
chk("P23 shutdown drains 0x884d90 family (0x884da0)",any('884da0' in o for a,b,m,o in S),'')
chk("P24 shutdown drains 0x884dc0 family (0x884dd0)",any('884dd0' in o for a,b,m,o in S),'')
chk("P25 shutdown does NOT drain 0x884da8 (0x884db8)",not any('884db8' in o for a,b,m,o in S),'')
chk("P26 shutdown does NOT drain 0x884de0 (0x884df0)",not any('884df0' in o for a,b,m,o in S),'')
# 0x406d40 bounds
G=rows_in(NEW,'406d00','406dd0')
chk("P27 0x406d40 prev insn is nop after ret",[ (a,m) for a,b,m,o in G if a in ('406d31','406d32','406d3f','406d40')]==[('406d31','ret'),('406d32','nop'),('406d3f','nop'),('406d40','mov')],'')
chk("P28 0x406db0 is the zero-store for 0x87e738",any(a=='406db0' and o=='dword ptr [0x87e738], esi' for a,b,m,o in G),'')
def refs(p,t):
    pat=re.compile(r'(^|[\s,\[])'+t+r'($|[\s,\]])')
    return [(a,m,o) for a,b,m,o in rows_all(p) if pat.search(o)]
def rows_all(p):
    with open(p) as f:
        for ln in f:
            a,b,m,o=ln.rstrip('\n').split('\t'); yield (a,b,m,o)
r=refs(NEW,'0x406d40')
chk("P29 callers of 0x406d40==[6be0c6,6bec33]",[x[0] for x in r]==['6be0c6','6bec33'],str([x[0] for x in r]))
r738=refs(NEW,'0x87e738')
chk("P30 0x87e738 total refs==11",len(r738)==11,str(len(r738)))
# guard failure path
T=rows_in(NEW,'52c972','52c9c3')
chk("P31 guard-failure teardown = 6 stack dtors",[ (a,o) for a,b,m,o in T if m=='call']==[('52c979','0x5256f0'),('52c985','0x535a70'),('52c991','0x5256f0'),('52c99d','0x535a70'),('52c9a9','0x5256f0'),('52c9b2','0x535a70')],str([(a,o) for a,b,m,o in T if m=='call']))
chk("P32 guard-failure does not touch loader globals",not any(re.search(r'\[0x884(e|d)[0-9a-f]{3}\]',o) for a,b,m,o in T),'')
# second-stage null check shape
for st,name in (('5304ff','P33 0x5304ff null-check on 0x884e18'),):
    W=rows_in(NEW,st,'530510')
    chk(name, any(o=='ecx, dword ptr [0x884e18]' for a,b,m,o in W) and any(o=='ecx, ebp' for a,b,m,o in W),str([(a,m,o) for a,b,m,o in W]))
# .byte census
bO=sum(1 for a,b,m,o in rows_all(OLD) if m=='.byte')
bN=sum(1 for a,b,m,o in rows_all(NEW) if m=='.byte')
chk("P34 .byte old==138",bO==138,str(bO))
chk("P35 .byte new==66",bN==66,str(bN))
# boundary alignment of old .byte clusters
def near4k(a):
    v=int(a,16); return min(v%0x1000, 0x1000-(v%0x1000))<=8
bo=[a for a,b,m,o in rows_all(OLD) if m=='.byte']
chk("P36 >=80% old .byte within 8B of 4K boundary",sum(1 for a in bo if near4k(a))>=0.8*len(bo),f"{sum(1 for a in bo if near4k(a))}/{len(bo)}")
bn=[a for a,b,m,o in rows_all(NEW) if m=='.byte']
print(f"     new .byte within 8B of 4K: {sum(1 for a in bn if near4k(a))}/{len(bn)}")
# 0x884de0 ref counts old vs new
for tag,p in (("old",OLD),("new",NEW)):
    c=len(refs(p,'0x884de0'))
    print(f"     0x884de0 refs {tag} = {c}")
chk("P37 0x884de0 refs new==6 & old==5",len(refs(NEW,'0x884de0'))==6 and len(refs(OLD,'0x884de0'))==5,'')
f=sum(1 for n,c,d in res if not c)
print(f"\nTOTAL {len(res)} checks, PASS {len(res)-f}, FAIL {f}")
sys.exit(0 if f==0 else 1)
