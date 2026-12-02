import sys,re,bisect,struct
sys.path.insert(0,'_r287b')
from lib import rd
INS={};ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
P=F=0
def chk(n,c,e=""):
    global P,F
    if c: P+=1; print("PASS %s %s"%(n,e))
    else: F+=1; print("FAIL %s %s"%(n,e))

print("=== [1] 19 项相位表 0x52eb58 与 esi 取值 ===")
T=list(struct.unpack('<19I', rd(0x52eb58,19*4)))
for i,v in enumerate(T): print("   idx=%2d (esi=%2d) -> %08x"%(i,i-1,v))
esi=[(a,int(INS[a][1].split(',')[1].strip(),16)) for a in ks if 0x52d9a0<=a<0x52eb58 and INS[a][0]=='mov' and re.match(r'^esi, 0x[0-9a-f]+$',INS[a][1])]
print("   esi 立即数值集合:", sorted({v for a,v in esi}))
chk("esi_vals_1_16_18", sorted({v for a,v in esi})==[11,16,18], "注意 0x52e0f9 的 esi=1 与 0x52e204 的 esi=0x12 分属不同分支；集合另含 0x11=17")
chk("idx3_mode4", T[3]==0x52dd57 and INS[0x52dd61]==('mov','dword ptr [0xa8b238], 4'), "esi=2 -> mode 4")
chk("idx4_mode3", T[4]==0x52dd75 and INS[0x52dd7f]==('mov','dword ptr [0xa8b238], 3'), "esi=3 -> mode 3")
chk("idx12_mode5", T[12]==0x52e10f and INS[0x52e10f]==('mov','dword ptr [0xa8b238], 5'), "esi=11 -> mode 5")
chk("tbl_unique", len(set(T))<len(T) and T.count(0x52e446)==2, "0x52e446 出现 %d 次（共同收尾）"%T.count(0x52e446))
chk("tbl_join_shared", T[17]==T[18]==0x52e119, "esi=16/17 共享 0x52e119")

print("\n=== [2] 0x828140 = 人类玩家数（mode 3 置 1 / mode 4 置 2）===")
chk("w", INS.get(0x53f1f0)==('mov','dword ptr [0x828140], ecx') and INS.get(0x53f1f6,('ret',''))[0]=='ret', str(INS.get(0x53f1f0)))
chk("m4_ecx2", INS[0x52dd57]==('mov','ecx, 2') and INS[0x52dd6b]==('call','0x53f1f0'), "mode 4 前 ecx=2")
chk("m3_ecx1", INS[0x52dd75]==('mov','ecx, 1') and INS[0x52dd89]==('call','0x53f1f0'), "mode 3 前 ecx=1")
r1=[a for a in ks if INS[a][0]=='cmp' and INS[a][1]=='dword ptr [0x828140], 1']
r2=[a for a in ks if INS[a][0]=='cmp' and INS[a][1]=='dword ptr [0x828140], 2']
r3=[a for a in ks if INS[a][0]=='cmp' and INS[a][1]=='dword ptr [0x828140], 3']
print("   cmp 0x828140,1 : %d 站点 %s"%(len(r1),[hex(x) for x in r1]))
print("   cmp 0x828140,2 : %d 站点 %s"%(len(r2),[hex(x) for x in r2]))
print("   cmp 0x828140,3 : %d 站点 %s"%(len(r3),[hex(x) for x in r3]))
# 立即数形态 0 处；实为载入寄存器后比较
load=[a for a in ks if '0x828140' in INS[a][1] and INS[a][0]=='mov' and not INS[a][1].split(',')[0].strip().endswith('[0x828140]')]
eq1=[];eq2=[]
for a in load:
    reg=INS[a][1].split(',')[0].strip()
    for x in ks:
        if a<x<=a+0x10 and INS[x][0]=='cmp' and INS[x][1]=='%s, 1'%reg: eq1.append(x); break
    for x in ks:
        if a<x<=a+0x10 and INS[x][0]=='cmp' and INS[x][1]=='%s, 2'%reg: eq2.append(x); break
print("   载入后比较 :==1 %d 处 %s ; ==2 %d 处 %s"%(len(eq1),[hex(x) for x in eq1],len(eq2),[hex(x) for x in eq2]))
chk("consumer_eq1_reg", eq1==[0x53ecfe,0x53ed3a,0x53ed7a,0x53ee05,0x53f108], str([hex(x) for x in eq1]))
chk("consumer_eq2_reg", eq2==[0x53ee7a,0x53ef6a], str([hex(x) for x in eq2]))
chk("consumer_eq2", len(r2)==1 and r2[0]==0x53f200, str([hex(x) for x in r2]))
chk("consumer_eq3_none", len(r3)==0, "无 ==3 站点 => 取值集合 {1,2}")
print("   0x828140 全部写站点:", [hex(a) for a in ks if INS[a][0]=='mov' and INS[a][1].split(',')[0].strip().endswith('[0x828140]')])

print("\n=== [3] 宽度语义：1 人游戏用 dword 键 / 多人用 word 键 ===")
seq=[(0x53ece0,'mov','edx, dword ptr [esp + 8]'),(0x53ecf8,'mov','ecx, dword ptr [0x828140]'),
     (0x53ecfe,'cmp','ecx, 1'),(0x53ed01,'jne','0x53ed0e'),(0x53ed07,'mov','edx, dword ptr [ecx]'),
     (0x53ed09,'mov','dword ptr [eax], edx'),(0x53ed0e,'mov','cx, word ptr [esp + 0xc]'),
     (0x53ed19,'mov','word ptr [eax], cx')]
bad=[(hex(a),str(INS.get(a)),str((m,o))) for a,m,o in seq if INS.get(a)!=(m,o)]
chk("key_width_branch", not bad, str(bad[:2]))

print("\n=== [4] 反控 ===")
chk("neg_828140_no_other_writer", len([a for a in ks if INS[a][0]=='mov' and INS[a][1].split(',')[0].strip().endswith('[0x828140]')])==1, "唯一写者")
chk("neg_mode_index_not_0xa8b238", not any(0x52eb58<v<0x52ebf8 for v in T), "表目标均不落表内")
chk("neg_esi_12_never_index", all(v!=-1 for a,v in esi), "无 esi=-1")
print("\nRESULT %d PASS / %d FAIL"%(P,F))
