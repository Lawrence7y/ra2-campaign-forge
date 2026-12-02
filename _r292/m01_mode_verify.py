import sys, re, bisect, struct
sys.path.insert(0,'_r287b')
from lib import rd
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
SET=set(ks)
P=F=0
def chk(name, cond, extra=""):
    global P,F
    if cond: P+=1; print("PASS %s %s"%(name,extra))
    else: F+=1; print("FAIL %s %s"%(name,extra))
CALLT=sorted(set(int(m.group(1),16) for a in ks for m in [re.match(r'^0x([0-9a-f]+)$',INS[a][1])] if INS[a][0]=='call' and m))
def fent(a):
    i=bisect.bisect_right(CALLT,a)-1; return CALLT[i] if i>=0 else None

print("=== [1] 0xa8b238 全语料写站点（dst 形态，排除 cmp/test）===")
w=[]
for a in ks:
    mn,op=INS[a]
    if '0xa8b238' not in op: continue
    if mn in ('cmp','test'): continue
    if ',' not in op: continue
    dst,src=op.split(',',1)
    if dst.strip().endswith('[0xa8b238]'):
        w.append((a,mn,dst.strip(),src.strip()))
for a,mn,dst,src in w: print("  %08x fn=%-8s %-6s %s -> %s"%(a,hex(fent(a)),mn,dst,src))
chk("writes_total", len(w)==21, "got=%d"%len(w))
imm=[(a,s) for a,mn,d,s in w if re.match(r'^0x[0-9a-f]+$',s)]
print("  立即数写:", [(hex(a),s) for a,s in imm])
chk("imm_values", sorted(int(s,16) for a,s in imm)==[3,3,4,5], str(sorted(int(s,16) for a,s in imm)))
infn=[a for a,mn,d,s in w if fent(a)==0x52d9a0]
chk("in_52d9a0", len(infn)==16, "got=%d"%len(infn))

print("\n=== [2] 0x52d9a0 边界与身份 ===")
nxt=CALLT[bisect.bisect_right(CALLT,0x52d9a0)]
chk("next_entry", nxt==0x52f3f0, hex(nxt))
chk("size_0x1a50", 0x52f3f0-0x52d9a0==0x1a50)
def cstr(va,n=40):
    b=rd(va,n); return b.split(b'\x00')[0].decode('latin1') if b else None
chk("init_cpp_literal", cstr(0x825fb8).endswith("Init.CPP"), cstr(0x825fb8))
push_init=[a for a in ks if 0x52d9a0<=a<0x52f3f0 and INS[a]==('push','0x825fb8')]
chk("init_cpp_pushes", push_init==[0x52ddbf,0x52dddc,0x52ddf4,0x52e5f1], str([hex(x) for x in push_init]))
chk("intro_literal", cstr(0x8263a8)=='INTRO', cstr(0x8263a8))

print("\n=== [3] 调用者 ===")
cs=[a for a in ks if INS[a][0]=='call' and INS[a][1]=='0x52d9a0']
chk("callers", cs==[0x48cdd3,0x48cfaa], str([hex(x) for x in cs]))
chk("caller2_fn", fent(0x48cfaa)==0x48ccc0, hex(fent(0x48cfaa)))
chk("pre_reset", INS[0x48cf94]==('mov','dword ptr [0xa8b238], ebx'), str(INS.get(0x48cf94)))

print("\n=== [4] 跳转表 ===")
t=struct.unpack('<19I', rd(0x52eb58,19*4))
chk("tbl_count", len(t)==19)
chk("tbl_in_fn", all(0x52d9a0<=v<0x52f3f0 for v in t), str([hex(v) for v in t if not 0x52d9a0<=v<0x52f3f0]))
chk("idx_fn", INS.get(0x52dcd0)==('call','0x48d080') and INS.get(0x52dcd8)==('cmp','eax, 0x12') and INS.get(0x52dcdb)==('ja','0x52e446'), str((INS.get(0x52dcd0),INS.get(0x52dcd8),INS.get(0x52dcdb))))
for tn,n in ((0x52eba4,6),(0x52ebbc,5),(0x52ebd0,5),(0x52ebe4,5)):
    v=struct.unpack('<%dI'%n, rd(tn,n*4))
    print("  tbl %08x: %s"%(tn," ".join("%08x"%x for x in v)))
    chk("tbl%x_in_fn"%tn, all(0x52d9a0<=x<0x52f3f0 for x in v))

print("\n=== [5] 反控 ===")
g=0xa8b23c
h=[a for a in ks if '0xa8b23c' in INS[a][1]]
chk("neg_a8b23c_zero", len(h)==0, "hits=%d"%len(h))
chk("neg_no_ret_in_fn", not any(0x52d9a0<=a<0x52f3f0 and INS[a][0].startswith('ret') for a in ks), "no ret => 单出口巨型函数")
n_rd=[a for a in ks if '0xa8b238' in INS[a][1]]
chk("pos_reads_plenty", len(n_rd)>700, "total_refs=%d"%len(n_rd))

print("\nRESULT %d PASS / %d FAIL"%(P,F))
