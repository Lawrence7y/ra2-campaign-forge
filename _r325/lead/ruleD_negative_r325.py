#!/usr/bin/env python3
# Lead independent rule-D recomputation for R325. One streaming pass, bounded memory.
import hashlib, os, re, struct, sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE = ROOT + "/ra2bench/gamemd.exe"
TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
TARGETS = {0x87cb98, 0x87cb9c, 0x87cba0, 0x87cba4}
NEG = {0x87cb99, 0x87cb9d, 0x87cba1, 0x87cba3, 0x87cba5}
OWN_STARTS = [0x7d482c, 0x7d4b92, 0x7d5a2e]
NEED_ROWS = {
 0x7d48de:("8b0da4cb8700","mov","dword ptr [0x87cba4]"),
 0x7d4b96:("8b0da4cb8700","mov","dword ptr [0x87cba4]"),
 0x7d5a32:("8b0da4cb8700","mov","dword ptr [0x87cba4]"),
 0x7d4b2c:("836402fc00","and","dword ptr [edx + eax - 4]"),
 0x7d4b46:("890f","mov","dword ptr [edi]"),
 0x7d5971:("836439fc00","and","dword ptr [ecx + edi - 4]"),
 0x7d48bd:("e8d0020000","call","0x7d4b92"),
 0x7d4a7b:("e812010000","call","0x7d4b92"),
 0x7d5903:("e826010000","call","0x7d5a2e"),
}
HEX = re.compile(r"0x([0-9a-fA-F]+)")

def toks(s): return set(int(x,16) for x in HEX.findall(s))
def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as f:
  for b in iter(lambda:f.read(1<<20),b""): h.update(b)
 return h.hexdigest()
def pe_map(data, va, image_base=0x400000):
 rva=va-image_base; pe=struct.unpack_from("<I",data,0x3c)[0]
 if data[pe:pe+4]!=b"PE\0\0": return None,None,None
 coff=pe+4; nsec=struct.unpack_from("<H",data,coff+2)[0]; osz=struct.unpack_from("<H",data,coff+16)[0]
 opt=coff+20; magic=struct.unpack_from("<H",data,opt)[0]
 if magic!=0x10b: return None,None,magic
 base=struct.unpack_from("<I",data,opt+28)[0]
 sec=opt+osz; secs=[]
 for i in range(nsec):
  s=sec+i*40; vs,va_s,rs,ra=struct.unpack_from("<IIII",data,s+8)
  name=data[s:s+8].rstrip(b"\0").decode("latin1")
  secs.append((name,va_s,vs,ra,rs))
  if va_s<=rva<va_s+max(vs,rs): return ra+(rva-va_s),name,base
 return None,secs,base

checks=[]
def chk(name, ok, detail=""):
 checks.append((name,bool(ok),detail))
 print(("PASS" if ok else "FAIL")+"\t"+name+"\t"+detail)

ts=sha(TSV); ps=sha(PE)
chk("tsv_sha",ts==TSV_SHA,ts)
chk("pe_sha",ps==PE_SHA,ps)
rows=0; refs=[]; neg={k:0 for k in NEG}; found={}
call_targets=[]; exact_writer_to_count=0; monotonic=True; prev_addr=-1
with open(TSV,"rb") as f:
 for raw in f:
  rows+=1
  line=raw.decode("utf-8","replace").rstrip("\r\n").split("\t")
  while len(line)<4: line.append("")
  a_s,by,mn,op=line[:4]
  try: a=int(a_s,16)
  except ValueError: a=-1
  if a>=0:
   if a<prev_addr: monotonic=False
   prev_addr=a
  t=toks(op)
  for n in (NEG & t): neg[n]+=1
  hit=TARGETS & t
  if hit: refs.append((a,by,mn,op,sorted(hit)))
  if a in NEED_ROWS:
   eb,em,eo=NEED_ROWS[a]
   found[a]=(by.lower()==eb,mn.strip().lower()==em,eo in op,by,mn,op)
  if mn.strip().lower()=="call":
   ct=t & set(OWN_STARTS)
   if ct: call_targets.append((a,by,op,sorted(ct)))
  if 0x87cba4 in t and mn.strip().lower() not in ("lea",) and op.strip():
   parts=[x.strip() for x in op.split(",")]
   if parts and "[" in parts[0] and "]" in parts[0] and "0x87cba4" in parts[0] and mn.strip().lower() in ("mov","movzx","movsx","add","sub","and","or","xor","inc","dec"):
    exact_writer_to_count+=1
chk("row_count",rows==1392706,str(rows))
chk("corpus_monotonic",monotonic,"")
chk("positive_rows",all(found.get(a,(False,False,False))[:3]==(True,True,True) for a in NEED_ROWS),str({hex(a):found.get(a) for a in NEED_ROWS if not found.get(a,(False,False,False))[:3]==(True,True,True)}))
chk("owner_start_calls",sorted((a,s) for a,by,op,tt in call_targets for s in tt)==[(0x7d48bd,0x7d4b92),(0x7d4a7b,0x7d4b92),(0x7d5903,0x7d5a2e)],str(call_targets))
chk("negative_tokens",all(v==0 for v in neg.values()),str({hex(k):v for k,v in neg.items()}))
chk("exact_global_writers_count",exact_writer_to_count==0,str(exact_writer_to_count))
chk("exact_ref_count",len(refs)==13,str(len(refs)))
per={a:sum(1 for r in refs if a in r[4]) for a in TARGETS}
chk("per_global_counts",per=={0x87cb98:4,0x87cb9c:4,0x87cba0:2,0x87cba4:99},str({hex(k):v for k,v in per.items()}))
with open(PE,"rb") as f: data=f.read()
off,secs,base=pe_map(data,0x87cb90)
chk("pe32_header",base==0x400000 and secs is not None,str(base))
chk("anchor_mapping",off==0x47cb90,hex(off) if off else "NONE")
if off is not None:
 blob=data[off:off+64]
 dv=[struct.unpack_from("<I",blob,i)[0] for i in range(0,24,4)]
 chk("anchor_dwords",dv==[8,0,3,7,999,10],str(dv))
 chk("anchor_hex",blob.hex()=="08000000000000000300000007000000780000000a00000002000000ec9b7f0008000000c09b7f0009000000949b7f000a000000709b7f0010000000449b7f00",blob.hex())
 for i,a in enumerate((0x87cb98,0x87cb9c,0x87cba0,0x87cba4),2):
  negoff,_,_=pe_map(data,a-0x100)
  nv=struct.unpack_from("<I",data,negoff)[0] if negoff else -1
  chk("negative_minus100_"+hex(a),nv!=dv[i],str(nv))
for rel in ["a/evidence.py","a/result.txt","a/SUMMARY_A.md","b/evidence.py","b/result.txt","b/SUMMARY_B.md"]:
 p=ROOT+"/_r325/"+rel
 b=open(p,"rb").read()
 chk("hygiene_"+rel,b.count(b"\r")==0 and b.count(b"`")==0,"cr=%d tick=%d sha=%s"%(b.count(b"\r"),b.count(b"`"),hashlib.sha256(b).hexdigest()[:16]))
ok=sum(1 for _,x,_ in checks if x); total=len(checks)
print("TOTAL\t%d/%d"%(ok,total))
sys.exit(0 if ok==total else 1)
