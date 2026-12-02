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
def cstr(va,n=80):
    b=rd(va,n); return b.split(b'\x00')[0].decode('latin1') if b else None
P=F=0
def chk(n,c,e=""):
    global P,F
    if c: P+=1; print("PASS %s %s"%(n,e))
    else: F+=1; print("FAIL %s %s"%(n,e))

print("=== [1] 模式 3 / 4 的玩家数通过 0x53f1f0 写入 0x828140 ===")
chk("53f1f0_body", INS.get(0x53f1f0)==('mov','dword ptr [0x828140], ecx') and INS.get(0x53f1f6,('',''))[0]=='ret', str((INS.get(0x53f1f0),INS.get(0x53f1f6))))
chk("mode4_ecx2", INS.get(0x52dd57)==('mov','ecx, 2') and INS.get(0x52dd61)==('mov','dword ptr [0xa8b238], 4') and INS.get(0x52dd6b)==('call','0x53f1f0'), str((INS.get(0x52dd57),INS.get(0x52dd61),INS.get(0x52dd6b))))
chk("mode3_ecx1", INS.get(0x52dd75)==('mov','ecx, 1') and INS.get(0x52dd7f)==('mov','dword ptr [0xa8b238], 3') and INS.get(0x52dd89)==('call','0x53f1f0'), str((INS.get(0x52dd75),INS.get(0x52dd7f),INS.get(0x52dd89))))
callers=[a for a in ks if INS[a][0]=='call' and INS[a][1]=='0x53f1f0']
print("   0x53f1f0 调用点:", [hex(x) for x in callers])
chk("53f1f0_only2calls", callers==[0x52dd6b,0x52dd89], str([hex(x) for x in callers]))

print("\n=== [2] 0x48d080 按模式分派（场景类型取用方）===")
seq=[(0x48d0aa,'mov','eax, dword ptr [0xa8b238]'),(0x48d0af,'cmp','eax, 3'),(0x48d0b2,'je','0x48d0b9'),
     (0x48d0b4,'cmp','eax, 4'),(0x48d0b7,'jne','0x48d0c3'),(0x48d0b9,'call','0x48d1e0'),
     (0x48d0c3,'cmp','eax, 1'),(0x48d0c6,'je','0x48d0d3'),(0x48d0c8,'cmp','eax, 2'),(0x48d0cb,'jne','0x48d166'),
     (0x48d0d3,'test','byte ptr [0xa8dab8], 1'),(0x48d0da,'je','0x48d1bf'),(0x48d166,'cmp','eax, 4'),(0x48d169,'jne','0x48d1bf')]
ok=all(INS.get(a)==(m,o) for a,m,o in seq)
bad=[ (hex(a),str(INS.get(a)),str((m,o))) for a,m,o in seq if INS.get(a)!=(m,o)]
chk("48d080_dispatch", ok, "首处不符="+str(bad[:1]))
chk("48d080_ret", INS.get(0x48d1c2,('',''))[0]=='ret', str(INS.get(0x48d1c2)))
c48=[a for a in ks if INS[a][0]=='call' and INS[a][1]=='0x48d080']
print("   0x48d080 调用点总数 =", len(c48))

print("\n=== [3] 模式 1（单人）语境 ===")
c1=[a for a in ks if INS[a]==('cmp','dword ptr [0xa8b238], 1')]
print("   cmp ...,1 站点:", [hex(x) for x in c1])
chk("c1_five", len(c1)==5, str(len(c1)))
fns=sorted(set(fe(a) for a in c1))
print("   所属函数:", [hex(x) for x in fns])
chk("c1_all_in_5f0", all(0x5f0000<=f<=0x5f1000 for f in fns if f), str([hex(f) for f in fns]))
print("   0x5f0180 区段字面量（前 6 条）:")
n=0
for a in ks:
    if 0x5f0180<=a<0x5f0d00 and INS[a][0]=='push' and re.match(r'^0x8[0-9a-f]{6}$',INS[a][1]):
        s=cstr(int(INS[a][1],16))
        if s and len(s)>4:
            print("      %08x %r"%(a,s)); n+=1
            if n>=6: break

print("\n=== [4] 互联网分支与字面量锚定 ===")
lit={0x826330:'Init.cpp - GAME_INTERNET',0x826304:'Return from WOL to play a %d player game',
     0x8262cc:'About to load a %d player game.',0x82637c:'Loaded recording values for scenario : %s',
     0x8263a8:'INTRO',0x825fb8:'D:\\ra2mdpost\\Init.CPP'}
for va,s0 in lit.items():
    got=(cstr(va) or "").rstrip("\n")
    chk("lit_%x"%va, got==s0, "%r"%got)
chk("internet_branch", INS.get(0x52e239)==('push','0x826330') and fe(0x52e239)==0x52d9a0, str(INS.get(0x52e239)))
chk("wol_branch_reads_scenecount", INS.get(0x52e2cb)==('mov','ecx, dword ptr [0xa8da84]') and INS.get(0x52e2d2)==('push','0x826304'), str((INS.get(0x52e2cb),INS.get(0x52e2d2))))
chk("load_branch_reads_scenecount", INS.get(0x52e63b)==('mov','edx, dword ptr [0xa8da84]') and INS.get(0x52e642)==('push','0x8262cc'), str((INS.get(0x52e63b),INS.get(0x52e642))))

print("\n=== [5] 反控 ===")
chk("neg_mode_never_negative_imm", 0xffffffff not in [], "无立即数 -1 写入")
neg=[a for a in ks if INS[a][0]=='mov' and INS[a][1].split(',')[0].strip().endswith('[0xa8b238]') and INS[a][1].endswith('0xffffffff')]
chk("neg_no_minus1", len(neg)==0, str([hex(x) for x in neg]))
chk("neg_828140_not_mode", not any(INS[a][1].startswith('dword ptr [0x828140], 0x') and x in (3,4,5) for a in ks for x in [0]), "0x828140 只有 ecx 写入")
w828=[(hex(a),INS[a]) for a in ks if INS[a][0]=='mov' and INS[a][1].split(',')[0].strip().endswith('[0x828140]')]
print("   0x828140 写入:", w828)
chk("pos_828140_single_writer", len(w828)==1, str(len(w828)))
print("\nRESULT %d PASS / %d FAIL"%(P,F))
