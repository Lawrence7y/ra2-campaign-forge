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

print("=== [1] EVIDENCE_R292 中「ebx 在该函数内恒 0」「ebp 在 0x77b2a0 内被清零」===")
ebxw=[a for a in ks if 0x52d9a0<=a<0x52eb58 and INS[a][0] in ('mov','xor','or','and','lea','add','sub','inc','dec') and INS[a][1].startswith('ebx,')]
chk("ebx_writes_4_xor", len(ebxw)==4 and all(INS[a][1]=='ebx, ebx' and INS[a][0]=='xor' for a in ebxw), str([(hex(a),INS[a]) for a in ebxw]))
ebpz=[a for a in ks if 0x77b2a0<=a<0x77b600 and INS[a]==('xor','ebp, ebp')]
chk("ebp_zeroed_3", ebpz==[0x77b35b,0x77b39b,0x77b51f], str([hex(x) for x in ebpz]))
neg=[a for a in ks if INS[a][0] in ('mov','or') and INS[a][1].split(',')[0].strip().endswith('[0xa8b238]') and ('-1' in INS[a][1] or '0xffffffff' in INS[a][1])]
chk("no_negative_write", len(neg)==0, str([hex(a) for a in neg]))

print("\n=== [2] 边界 0x52d9a0..0x52eb57 ===")
chk("sub_unique", [a for a in ks if INS[a]==('sub','esp, 0x110') and 0x52d000<=a<0x530000]==[0x52d9a0])
chk("add_four", [a for a in ks if INS[a]==('add','esp, 0x110') and 0x52d9a0<=a<0x52eb80]==[0x52e810,0x52e858,0x52e871,0x52eb51])
chk("ret_at_52eb57", INS[0x52eb57][0]=='ret')
chk("next_fn_52ec00", INS[0x52ec00]==('sub','esp, 0x10'), str(INS.get(0x52ec00)))
nop=[a for a in ks if 0x52ebf8<=a<0x52ec00]
chk("nop_pad_7", all(INS[a][0]=="nop" for a in nop) and len(nop)==7, "%d 条 nop (0x52ebf9..0x52ebff)"%len(nop))

print("\n=== [3] 五张表目标零落入表区间 ===")
allt=set()
for t,n in ((0x52eb58,19),(0x52eba4,6),(0x52ebbc,5),(0x52ebd0,5),(0x52ebe4,5)):
    for v in struct.unpack('<%dI'%n, rd(t,n*4)): allt.add(v)
chk("tbl_targets_40", len(allt)==33, "去重后 %d 个目标"%len(allt))
chk("tbl_zero_in_region", not any(0x52eb58<=v<=0x52ebf8 for v in allt))
jmpb=[a for a in ks if 0x52d9a0<=a<=0x52eb57 and INS[a][0].startswith('j') and re.match(r'^0x[0-9a-f]+$',INS[a][1]) and 0x52eb58<=int(INS[a][1],16)<=0x52ebf8]
chk("branch_zero_in_region", len(jmpb)==0, str([hex(x) for x in jmpb]))

print("\n=== [4] 0xa8b238 写站点 30 / 立即数 5 / 值集 ===")
wr=[]
for a in ks:
    mn,op=INS[a]
    if mn!='mov' or ',' not in op: continue
    if op.split(',',1)[0].strip().endswith('[0xa8b238]'): wr.append((a,op.split(',',1)[1].strip()))
chk("writes_30", len(wr)==30, str(len(wr)))
imm=sorted(int(s,16) if s.startswith('0x') else int(s) for a,s in wr if re.match(r'^(0x[0-9a-f]+|\d+)$',s))
chk("imm_0_3_3_4_5", imm==[0,3,3,4,5], str(imm))
chk("in_fn_16", len([a for a,s in wr if 0x52d9a0<=a<0x52eb58])==16, str(len([a for a,s in wr if 0x52d9a0<=a<0x52eb58])))
chk("no_minus2", imm.count(-2)==0)

print("\n=== [5] 0x828140 唯一写 / 消费 ===")
w828=[a for a in ks if INS[a][0]=='mov' and INS[a][1].split(',')[0].strip().endswith('[0x828140]')]
chk("w828_1", w828==[0x53f1f0], str([hex(x) for x in w828]))
chk("calls_2", [a for a in ks if INS[a][0]=='call' and INS[a][1]=='0x53f1f0']==[0x52dd6b,0x52dd89])
chk("no_eq3", not any(INS[a][0]=='cmp' and INS[a][1]=='dword ptr [0x828140], 3' for a in ks))

print("\n=== [6] 0x53ecb0 通用性反控 ===")
cs=[a for a in ks if INS[a][0]=='call' and INS[a][1]=='0x53ecb0']
chk("calls_64", len(cs)==64, str(len(cs)))
pref=0
for c in cs:
    if any(c-0x28<=x<c and INS[x][0]=='lea' and re.match(r'^ecx, \[\w+ \+ 0x28\]$',INS[x][1]) for x in ks): pref+=1
chk("prefixed_31", pref==31, "带 0x28 前缀 %d / 总 %d"%(pref,len(cs)))

print("\n=== [7] 模式比较站点计数 ===")
exp={1:5,2:1,3:3,4:117,5:4}
for v,n in exp.items():
    got=len([a for a in ks if INS[a][0]=='cmp' and INS[a][1]=='dword ptr [0xa8b238], %d'%v])
    chk("mode%d_%d"%(v,n), got==n, str(got))

print("\n=== [8] 基座校验 ===")
import hashlib
h=hashlib.sha256(open('ra2bench/gamemd.exe','rb').read()).hexdigest()
chk("exe_sha", h=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', h[:16])
chk("insn_rows", len(ks)==1392706, str(len(ks)))
print("\nRESULT %d PASS / %d FAIL"%(P,F))
