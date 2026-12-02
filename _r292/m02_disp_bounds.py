import sys,re,bisect,struct
sys.path.insert(0,'_r287b')
from lib import rd, dis
INS={};ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
P=F=0
def chk(n,c,e=""):
    global P,F
    if c: P+=1; print("PASS %s %s"%(n,e))
    else: F+=1; print("FAIL %s %s"%(n,e))

print("=== [1] 0x52d9a0 边界（栈调整配对口径）===")
subs=[a for a in ks if INS[a]==('sub','esp, 0x110') and 0x52d000<=a<0x530000]
chk("one_sub_in_region", subs==[0x52d9a0], str([hex(x) for x in subs]))
adds=[a for a in ks if INS[a]==('add','esp, 0x110') and 0x52d9a0<=a<0x52eb80]
chk("epilogues_4", adds==[0x52e810,0x52e858,0x52e871,0x52eb51], str([hex(x) for x in adds]))
chk("ends_at_ret", INS.get(0x52eb57,('',''))[0].startswith('ret'), str(INS.get(0x52eb57)))
chk("size_0x11b7", 0x52eb57-0x52d9a0==0x11b7, hex(0x52eb57-0x52d9a0))
body=[a for a in ks if 0x52d9a0<=a<=0x52eb57]
print("   body=%d 条指令"%len(body))
tn=struct.unpack('<19I', rd(0x52eb58,19*4))
print("   tbl@0x52eb58 = %s"%(" ".join("%08x"%v for v in tn)))
chk("tbl_all_back_into_fn", all(0x52d9a0<=v<=0x52eb57 for v in tn), "越界=%s"%[hex(v) for v in tn if not 0x52d9a0<=v<=0x52eb57])
chk("tbl_jmpsite", INS.get(0x52dcd8)==('cmp','eax, 0x12') and INS.get(0x52dce1)==('jmp','dword ptr [eax*4 + 0x52eb58]'), str((INS.get(0x52dcd8),INS.get(0x52dce1))))
chk("tbl_index_formula", INS.get(0x52dcd5)==('lea','eax, [esi + 1]'), str(INS.get(0x52dcd5)))

print("\n=== [2] 0xa8b238 写站点分类 ===")
wr=[]
for a in ks:
    mn,op=INS[a]
    if mn!='mov' or ',' not in op: continue
    d,s=op.split(',',1)
    if d.strip().endswith('[0xa8b238]'): wr.append((a,s.strip()))
chk("total30", len(wr)==30, str(len(wr)))
imm=[(a,s) for a,s in wr if re.match(r'^(0x[0-9a-f]+|\d+)$',s)]
chk("imm5", len(imm)==5, str([(hex(a),s) for a,s in imm]))
vals=sorted(int(s,16) for a,s in imm)
chk("imm_vals", vals==[0,3,3,4,5], str(vals))
reg=[(a,s) for a,s in wr if not re.match(r'^(0x[0-9a-f]+|\d+)$',s)]
chk("reg25", len(reg)==25, str(len(reg)))
sites52=[a for a,s in wr if 0x52d9a0<=a<=0x52eb57]
chk("writes_in_fn16", len(sites52)==16, str(len(sites52)))
others=[(hex(a),s) for a,s in wr if not 0x52d9a0<=a<=0x52eb57]
print("   函数外写站点:", others)

print("\n=== [3] 立即数写站点上下文 ===")
for a,s in imm:
    print("  --- [0xa8b238] <- %s @ %08x ---"%(s,a))
    for x in ks:
        if a-0x10<=x<=a+0x10: print("      %08x %-9s %s"%(x,INS[x][0],INS[x][1]))

print("\n=== [4] 反控 ===")
chk("neg_no_imm2", 2 not in vals, "值 2 无立即数写入（全语料）")
chk("neg_imm_le5", max(vals)<=5, "最大立即数=%d"%max(vals))
reads=[a for a in ks if '0xa8b238' in INS[a][1] and not (INS[a][0]=='mov' and INS[a][1].split(',')[0].strip().endswith('[0xa8b238]'))]
chk("pos_reads", len(reads)>700, "非写引用=%d"%len(reads))
c_=[a for a in ks if INS[a]==('cmp','dword ptr [0xa8b238], 4')]
chk("cmp4_count", len(c_)==117, "cmp ...,4 共 %d"%len(c_))
print("\nRESULT %d PASS / %d FAIL"%(P,F))
