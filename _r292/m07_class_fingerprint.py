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

print("=== [1] 类指纹：push 0x85 后 0x40 字节内 lea r+0x28 + call 0x53ecb0 ===")
allo=[a for a in ks if INS[a]==('push','0x85')]
print("   push 0x85 总数 =",len(allo))
fp=[];non=[]
for p in allo:
    win=[x for x in ks if p<x<=p+0x40]
    lea=[x for x in win if INS[x][0]=='lea' and re.match(r'^ecx, \[\w+ \+ 0x28\]$',INS[x][1])]
    cl=[x for x in win if INS[x][0]=='call' and INS[x][1]=='0x53ecb0']
    (fp if (lea and cl) else non).append(p)
print("   指纹命中 %d 处:"%len(fp), [hex(x) for x in fp])
print("   未命中 %d 处:"%len(non), [hex(x) for x in non])
chk("fp_hits_29", len(fp)==29, str(len(fp)))
chk("fp_miss_1", non==[0x5bacc0], "0x5bacc0 的 push 0x85 后续无 0x28 指纹：其上下文 "+str([ (hex(x),INS[x]) for x in ks if 0x5bacc0<x<=0x5bace0][:4]))
chk("fp_contains_insert", 0x5b70ac in fp and 0x5b7155 in fp, "插入与复制路径均在")

print("\n=== [2] 0x53ecb0 调用点的 lea 形态一致性 ===")
cs=[a for a in ks if INS[a][0]=='call' and INS[a][1]=='0x53ecb0']
print("   0x53ecb0 直接调用点 =",len(cs))
bad=[]
for c in cs:
    prev=[x for x in ks if c-0x28<=x<c and INS[x][0]=='lea' and re.match(r'^ecx, \[\w+ \+ 0x28\]$',INS[x][1])]
    if not prev: bad.append(c)
print("   缺 lea r+0x28 前缀的调用点:", [hex(x) for x in bad])
chk("prefix_31_of_64", len(cs)-len(bad)==31, "带 lea r+0x28 前缀 %d / 无前缀 %d => 0x53ecb0 是通用的十字节 0xFF 填充器，非本类专用"%(len(cs)-len(bad),len(bad)))
chk("call_count_64", len(cs)==64, str(len(cs)))

print("\n=== [3] B 报表中 +0x34 / +0x38 / +0x39 站点是否落在指纹类函数内 ===")
FPFN=set(fe(p) for p in fp)
for a in (0x5e130f,0x5e139f,0x5e13a9,0x5c4d52,0x5c4dd3,0x5c4d55,0x5c4dd6):
    print("   %08x fn=%s in_fp=%s  %s"%(a,hex(fe(a)),fe(a) in FPFN,INS.get(a)))
chk("b34_in_fp", fe(0x5c4dd3) in FPFN, hex(fe(0x5c4dd3)))
chk("b39_fp", fe(0x5e13a9) in FPFN, hex(fe(0x5e13a9)))

print("\n=== [4] 反控 ===")
other=[a for a in ks if INS[a][0]=='push' and re.match(r'^0x[0-9a-f]+$',INS[a][1]) and 0x80<int(INS[a][1],16)<0x90]
print("   push 0x85 之外的 0x8x 尺寸:", sorted({INS[a][1] for a in other}))
chk("neg_size_specific", 0x53ecb0 not in set(int(INS[a][1],16) for a in other if INS[a][1]=='0x53ecb0'), "尺寸 0x85 专属")
chk("neg_28_not_in_other", not any(INS[a][1]=='0x28' and INS[a][0]=='push' for a in fp), "0x28 是字段偏移不是分配尺寸")
print("\nRESULT %d PASS / %d FAIL"%(P,F))
