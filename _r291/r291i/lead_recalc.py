#!/usr/bin/env python3
import hashlib,json,struct,os,sys
ROOT="/home/t628/projects/ra2-campaign-forge"
BIN=ROOT+"/ra2bench/gamemd.exe"; TSV=ROOT+"/_r281_lead/insn.tsv"; SYM=ROOT+"/out/reverse/symbols.json"
ok=[];bad=[]
def chk(name,cond,detail=""):
 (ok if cond else bad).append(name); print(("PASS" if cond else "FAIL"),name,detail)
def h(x):return "%08x"%x
b=open(BIN,"rb").read(); sha=hashlib.sha256(b).hexdigest()
chk("sha256",sha=="73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",sha)
import pefile
pe=pefile.PE(BIN,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(),s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]; pe.close()
chk("imagebase",IB==0x400000,hex(IB)); chk("text_map",secs[0][1]==0x1000 and secs[0][3]==0x1000,str(secs[0]))
def rva2off(rva):
 for n,va,vs,raw,sz in secs:
  if va<=rva<va+max(vs,sz): return raw+(rva-va)
 raise KeyError(hex(rva))
def va2off(va):return rva2off(va-IB)
def dws(va,n):
 o=va2off(va);return list(struct.unpack("<"+"I"*n,b[o:o+4*n]))
def cstr(va,n=0x80):
 o=va2off(va);return b[o:o+n].split(b"\0")[0].decode("ascii","replace")
sym=json.load(open(SYM,encoding="utf-8",errors="replace"))["classes"]
hits=[(k,v) for k,v in sym.items() if str(v.get("vtable_va","")).upper()=="007EE5F4"]
chk("json_single_vtable",len(hits)==1)
k,mega=hits[0]
chk("json_name_base",k=="Megawealth" and mega["bases"]==["Megawealth","MultiplayerGameMode"])
vt=dws(0x7ee5f0,8)
chk("pe_vftable_minus4",vt[0]==0x8063f8,hex(vt[0]))
chk("pe_vfuncs_head",[h(x) for x in vt[1:8]]==[x.lower() for x in mega["vfuncs"][:7]])
col=dws(0x8063f8,4); chk("pe_col_ptd",col[3]==0x82fce8)
name=cstr(0x82fce8+0xc); chk("pe_ptd_name",name=="Megawealth@@",name)
chk("pe_vftable_wrong_minus8",dws(0x7ee5ec,1)[0]!=0x8063f8,hex(dws(0x7ee5ec,1)[0]))
for v in ["007EEEBC","007EEEB0","007EEEA4","007EEE98","007EEE8C","007EEE80"]:
 kk,x=next((kk,x) for kk,x in sym.items() if str(x.get("vtable_va","")).upper()==v)
 nm=cstr(int(x["type_descriptor_va"],16)+0xc)
 chk("init_"+v,"Initializer" in nm and nm.endswith("MultiplayerGameMode@@") and "InitializerBase@MultiplayerGameMode" in x["bases"],nm)
rows=[]; calls=[]; refs7=[]
with open(TSV,encoding="utf-8",errors="replace") as f:
 for line in f:
  p=line.rstrip("\n").split("\t")
  if len(p)<4:continue
  try:a=int(p[0],16)
  except:continue
  rows.append((a,p[1],p[2],p[3]))
  if p[2].lower().startswith("call"):calls.append((a,p[3].strip().lower()))
  if "0x7ee5f4" in p[3].lower():refs7.append((a,p[1],p[2],p[3]))
direct=[a for a,t in calls if t=="0x5c93e0"]
chk("direct_call_5c93e0_zero",len(direct)==0,str([h(x) for x in direct]))
facalls=[a for a,t in calls if t=="0x7c8e17"]
chk("allocator_calls_present",len(facalls)>0,str(len(facalls)))
for fx in [0x5d8170,0x5d81b0,0x5d81f0,0x5d8230,0x5d8270,0x5d82b0]:
 body=[r for r in rows if fx<=r[0]<fx+0x60]
 imm=[r[3].strip() for r in body if r[2].lower()=="push" and r[3].strip().startswith("0x")]
 ret=[r for r in body if r[2].lower()=="ret"]
 chk("factory_shape_"+h(fx),len(imm)>=1 and any(r[3].strip()=="0x18" for r in ret),str(imm[:2]))
win=[r for r in rows if 0x5c93e0<=r[0]<0x5c9460]
bc=[r for r in win if r[0]==0x5c9403]
chk("ctor_call_base",len(bc)==1 and bc[0][3].strip()=="0x5d5b60")
w=[r for r in win if "0x7ee5f4" in r[3].lower()]
chk("ctor_vtable_write",len(w)>=1 and all(r[0]>=0x5c9403 for r in w),str([(h(r[0]),r[2],r[3]) for r in w]))
chk("vtable_ref_present",len(refs7)>=1,str([(h(r[0]),r[1],r[2],r[3]) for r in refs7]))
chk("vtable_misalign_zero",len([r for r in rows if "0x7ee5f5" in r[3].lower()])==0,"0")
chk("slot0_direct_call_zero",len([r for r in calls if r[1]=="0x5c9440"])==0,"indirect-only")
chk("mega_slot0_in_json",str(mega["vfuncs"][0]).upper()=="005C9440")
print("SUMMARY",len(ok),"PASS",len(bad),"FAIL")
sys.exit(1 if bad else 0)
