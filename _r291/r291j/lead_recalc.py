#!/usr/bin/env python3
import hashlib,json,struct,sys
ROOT="/home/t628/projects/ra2-campaign-forge"
BIN=ROOT+"/ra2bench/gamemd.exe"; TSV=ROOT+"/_r281_lead/insn.tsv"; SYM=ROOT+"/out/reverse/symbols.json"
ok=[];bad=[]
def chk(name,cond,detail=""):
 (ok if cond else bad).append(name); print(("PASS" if cond else "FAIL"),name,detail)
def h(x):return "%08x"%x
b=open(BIN,"rb").read(); sha=hashlib.sha256(b).hexdigest()
chk("sha256",sha=="73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",sha)
import pefile
pe=pefile.PE(BIN,fast_load=True);IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections];pe.close()
def va2off(va):
 r=va-IB
 for va0,vs,raw,sz in secs:
  if va0<=r<va0+max(vs,sz):return raw+(r-va0)
 raise KeyError(hex(r))
def hexs(va,n):return b[va2off(va):va2off(va)+n].hex()
def dws(va,n):return list(struct.unpack("<"+"I"*n,b[va2off(va):va2off(va)+4*n]))
rows=[]
with open(TSV,encoding="utf-8",errors="replace") as f:
 for line in f:
  p=line.rstrip("\n").split("\t")
  if len(p)<4:continue
  try:a=int(p[0],16)
  except:continue
  rows.append((a,p[1],p[2],p[3]))
by_addr={r[0]:r for r in rows}
def ops(target):
 t=("%08x"%target).lower() if isinstance(target,int) else target.lower();n=0;hits=[]
 for r in rows:
  if t in r[3].lower():n+=1;hits.append(h(r[0]))
 return n,hits
# 1. 三处虚表安装点字节与位置
chk("vtable_write_5c9408",hexs(0x5c9408,6)=="c706f4e57e00")
chk("vtable_write_5c9420",hexs(0x5c9420,6)=="c701f4e57e00")
chk("vtable_write_5c9443",hexs(0x5c9443,6)=="c706f4e57e00")
# 2. 函数边界与形态
chk("ctor_call_base_5c9403",hexs(0x5c9403,5)=="e858c70000")
chk("ctor_ret_5c9411",hexs(0x5c9411,3)=="c21800")
chk("delete_proxy_5c9426_jmp",hexs(0x5c9426,5)=="e9f5c80000" and by_addr[0x5d5d20][2]=="push")
chk("dtor_call_base_5c9449",hexs(0x5c9449,5)=="e8d2c80000")
chk("dtor_delete_flag_5c944e",hexs(0x5c944e,5)=="f644240801")
chk("dtor_call_delete_5c9456",hexs(0x5c9456,5)=="e8e2f61f00")
chk("dtor_ret_5c9461",hexs(0x5c9461,3)=="c20400")
# 3. 静态直接引用计数（三路交叉）
def e8_targets():
 out={}
 for i in range(len(b)-5):
  if b[i]!=0xe8:continue
  rel=struct.unpack("<i",b[i+1:i+5])[0]
  # only .text region file offset mapping same as RVA for text
  if 0x1000<=i<0x1000+0x3e5000:
   out.setdefault(IB+i+5+rel,[]).append(IB+i)
 return out
e8=e8_targets()
for va in [0x5c9420,0x5c9440]:
 n_text=len([r for r in rows if r[2].lower()=="call" and r[3].strip().lower()=="0x%x"%va])
 n_e8=len(e8.get(va,[]))
 n_dw=sum(1 for off in range(0,len(b)-3,4) if off!=va2off(va) and off!=va2off(0x7ee5f4) and struct.unpack_from("<I",b,off)[0]==va)
 chk("direct_call_zero_"+h(va),n_text==0 and n_e8==0 and n_dw==0,"text=%d e8=%d dword_excl_vtable_slot=%d"%(n_text,n_e8,n_dw))
 if va==0x5c9440: chk("vtable_slot_holds_"+h(va),dws(0x7ee5f4,1)[0]==va)
# 4. 析构代理目标 0x5d5d20 的全部 13 条引用
refs=[(h(r[0]),r[2]) for r in rows if "0x5d5d20" in r[3].lower()]
chk("dtor_base_refs_13",len(refs)==13,str(len(refs)))
jumps=[r for r in rows if r[2].lower()=="jmp" and r[3].strip().lower()=="0x5d5d20"]
calls=[r for r in rows if r[2].lower()=="call" and r[3].strip().lower()=="0x5d5d20"]
chk("dtor_base_jumps_6",len(jumps)==6,str([h(r[0]) for r in jumps]))
chk("dtor_base_calls_7",len(calls)==7,str([h(r[0]) for r in calls]))
# 5. 错位反控
for va in [0x5c9421,0x5c9441,0x5d5d21,0x5d5d1f]:
 n=ops(va)[0]; chk("misalign_zero_"+h(va),n==0,str(n))
# 6. JSON 一致性
sym=json.load(open(SYM,encoding="utf-8",errors="replace"))["classes"]
hits=[(k,v) for k,v in sym.items() if str(v.get("vtable_va","")).upper()=="007EE5F4"]
chk("json_single_megawealth",len(hits)==1 and hits[0][0]=="Megawealth")
mega=hits[0][1]
vt=dws(0x7ee5f0,6)
chk("pe_slot0_5c9440",vt[1]==0x5c9440 and str(mega["vfuncs"][0]).upper()=="005C9440",h(vt[1]))
chk("pe_slot1_5c0e30",vt[2]==0x5c0e30 and str(mega["vfuncs"][1]).upper()=="005C0E30",h(vt[2]))
# 7. 函数形态：0x5d5d20 入口写 0x7eed60（基类虚表）
chk("dtor_base_sets_vtable",hexs(0x5d5d29,6)=="c70660ed7e00",hexs(0x5d5d29,6))
# 8. 0x5c9420 的 jmp 目标确认为 0x5d5d20
j=e8_targets()
jmp_target=0x5c9426+5+0xc8f5
chk("proxy_jmp_target",jmp_target==0x5d5d20,h(jmp_target))
print("SUMMARY",len(ok),"PASS",len(bad),"FAIL")
sys.exit(1 if bad else 0)
