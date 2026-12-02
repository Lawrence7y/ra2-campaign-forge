import sys,re,bisect
sys.path.insert(0,'_r287b')
from lib import rd
INS={};ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
CALLT=sorted(set(int(m.group(1),16) for a in ks for m in [re.match(r'^0x([0-9a-f]+)$',INS[a][1])] if INS[a][0]=='call' and m))
def fe(a):
    i=bisect.bisect_right(CALLT,a)-1; return CALLT[i] if i>=0 else None
P=F=0
def chk(n,c,e=""):
    global P,F
    if c: P+=1; print("PASS %s %s"%(n,e))
    else: F+=1; print("FAIL %s %s"%(n,e))

print("=== [1] 每模式比较站点分布（实测）===")
cnt={}
for v in (0,1,2,3,4,5):
    s=[a for a in ks if INS[a][0]=='cmp' and INS[a][1]=='dword ptr [0xa8b238], %d'%v]
    cnt[v]=len(s); print("   mode==%d : %d 站点"%(v,len(s)))
chk("c1_5", cnt[1]==5, str(cnt[1]))
chk("c2_1", cnt[2]==1, str(cnt[2]))
chk("c3_3", cnt[3]==3, str(cnt[3]))
chk("c4_117", cnt[4]==117, str(cnt[4]))
chk("c5_4", cnt[5]==4, str(cnt[5]))
chk("c0_0", cnt[0]==0, "mode 0 无立即数比较（=未开局/无场景）")

print("\n=== [2] mode 1 = 单人（NullDlg.CPP 宿主）===")
f1=sorted({fe(a) for a in ks if INS[a][0]=='cmp' and INS[a][1]=='dword ptr [0xa8b238], 1'})
chk("m1_fns", f1==[0x5f0040,0x5f0690,0x5f0d60], str([hex(x) for x in f1]))
def firstlit(f,maxn=3):
    i=bisect.bisect_right(CALLT,f); e=CALLT[i] if i<len(CALLT) else f+0x3000
    out=[]
    for a in ks:
        if f<=a<e and INS[a][0]=='push' and re.match(r'^0x8[0-9a-f]{5,6}$',INS[a][1]):
            b=rd(int(INS[a][1],16),90)
            if not b: continue
            s=b.split(b'\x00')[0].decode('latin1')
            if len(s)>6 and all(32<=ord(c)<127 for c in s): out.append(s)
        if len(out)>=maxn: break
    return out
L=firstlit(0x5f0690)
chk("m1_anchor", any('NullDlg' in s for s in L), str(L))

print("\n=== [3] mode 2 = 遭遇战/多人（Conquer.CPP 宿主 + GAME_INTERNET 日志）===")
c2=[a for a in ks if INS[a][0]=='cmp' and INS[a][1]=='dword ptr [0xa8b238], 2']
chk("m2_site", c2==[0x48cfdc], str([hex(x) for x in c2]))
chk("m2_fn", fe(0x48cfdc)==0x48ccc0, hex(fe(0x48cfdc)))
L2=firstlit(0x48ccc0)
chk("m2_anchor", any('Conquer' in s for s in L2), str(L2))
print("   0x48cfdc 上下文:")
for a in ks:
    if 0x48cfd0<=a<=0x48cff5: print("      %08x %-9s %s"%(a,INS[a][0],INS[a][1]))

print("\n=== [4] mode 4 = 战役（CampScor.cpp 宿主，117 站点最广）===")
f4=sorted({fe(a) for a in ks if INS[a][0]=='cmp' and INS[a][1]=='dword ptr [0xa8b238], 4'})
chk("m4_wide_69", len(f4)==69, "涉及 %d 个函数（全语料最广）"%len(f4))
chk("m4_has_campscor", any('CampScor' in s for s in firstlit(0x46fb50)), str(firstlit(0x46fb50)))
chk("m4_has_scenario", any('Scenario' in s for s in firstlit(0x685dc0)), str(firstlit(0x685dc0,2)))
print("   0x52d9a0 里的 4 比较:", [hex(a) for a in ks if 0x52d9a0<=a<0x52eb58 and INS[a]==('cmp','dword ptr [0xa8b238], 4')])

print("\n=== [5] mode 3 / 5 的落点 ===")
c3=[a for a in ks if INS[a][0]=='cmp' and INS[a][1]=='dword ptr [0xa8b238], 3']
c5=[a for a in ks if INS[a][0]=='cmp' and INS[a][1]=='dword ptr [0xa8b238], 5']
print("   mode==3 站点:", [hex(x) for x in c3], "函数:", [hex(fe(x)) for x in c3])
print("   mode==5 站点:", [hex(x) for x in c5], "函数:", [hex(fe(x)) for x in c5])
chk("m3_fns", [hex(fe(x)) for x in c3]==['0x53fa90','0x685dc0','0x693b70'], str([hex(fe(x)) for x in c3]))
chk("m5_fns", [hex(fe(x)) for x in c5]==['0x5d6130','0x67d300','0x67e730','0x686b20'], str([hex(fe(x)) for x in c5]))

print("\n=== [6] 反控 ===")
chk("neg_no_cmp6", len([a for a in ks if INS[a][0]=='cmp' and INS[a][1]=='dword ptr [0xa8b238], 6'])==0, "无 mode==6")
chk("neg_no_cmp_minus1", len([a for a in ks if INS[a][0]=='cmp' and INS[a][1]=='dword ptr [0xa8b238], -1'])==0, "无 mode==-1 立即数比较（寄存器形态另计 16 处）")
reg=[a for a in ks if INS[a][0]=='cmp' and INS[a][1]=='dword ptr [0xa8b238], ebp']
print("   cmp ...,ebp 站点 %d 处（ebp 多为 -1），位于:"%len(reg), [hex(fe(x)) for x in reg][:6])
print("\nRESULT %d PASS / %d FAIL"%(P,F))
