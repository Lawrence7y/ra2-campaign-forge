# R293AL delayed-audit main-session recalculation (read-only).
import struct, hashlib, sys, bisect, collections, json
from pathlib import Path
import pefile
ROOT=Path(__file__).resolve().parents[2]
raw=(ROOT/'ra2bench/gamemd.exe').read_bytes(); pe=pefile.PE(str(ROOT/'ra2bench/gamemd.exe')); IB=pe.OPTIONAL_HEADER.ImageBase
rows=[]
for line in (ROOT/'_r281_lead/insn.tsv').open():
 p=line.rstrip('\n').split('\t')
 if len(p)>=4: rows.append((int(p[0],16),bytes.fromhex(p[1]),p[2],p[3]))
by={a:(bs,mn,ops) for a,bs,mn,ops in rows}
addrs=[a for a,_,_,_ in rows]
P=F=0
def chk(n,g,e):
 global P,F
 if g==e:P+=1;print('PASS',n,repr(g)[:240])
 else:F+=1;print('FAIL',n,'got',repr(g)[:240],'exp',repr(e)[:240])
for f in ('_r293/r293al/audit/audit_report.txt','_r293/r293al/audit/audit_summary.json'):
 chk('exists_'+Path(f).name,(ROOT/f).exists(),True)
pat=bytes.fromhex('b9e8f78700'); pat2=bytes.fromhex('b9b8e88700')
rp=[]; rp2=[]
i=raw.find(pat)
while i>=0: rp.append(i); i=raw.find(pat,i+1)
i=raw.find(pat2)
while i>=0: rp2.append(i); i=raw.find(pat2,i+1)
def raw2va(p):
 for s in pe.sections:
  if s.PointerToRawData<=p<s.PointerToRawData+s.SizeOfRawData: return IB+s.VirtualAddress+p-s.PointerToRawData
rv=sorted({x for p in rp if (x:=raw2va(p)) is not None})
tsv=sorted(a for a,(bs,mn,ops) in by.items() if bs==pat)
tsv2=sorted(a for a,(bs,mn,ops) in by.items() if bs==pat2)
chk('raw_f7_count',len(rp),3693)
chk('tsv_f7_count',len(tsv),3691)
chk('raw_b8_count',len(rp2),28)
chk('tsv_b8_count',len(tsv2),28)
chk('raw_only_f7',[hex(x) for x in sorted(set(rv)-set(tsv))],['0x480ffe','0x4b0ffc'])
for va in (0x480ffe,0x4b0ffc):
 i=bisect.bisect_left(addrs,va)
 chk('desync_'+hex(va),(by[va-1][0].hex(),by[va][0].hex(),by[va+1][0].hex()),('51','b9','e8'))
chk('negative_control_4d42ec',by[0x4d42ec][0].hex(),'8d8e9c000000')
# final cardB target set and ret overlap detail
b=json.loads((ROOT/'_r293/r293al/cardB/summary.json').read_text())
chk('final_cardB_target_count',b['task2']['target_count'],10)
chk('final_true_boundary',b['task4']['true_boundary_count'],10)
rets=sorted(a for a,bs,mn,ops in rows if mn.startswith('ret'))
n=collections.defaultdict(lambda:{'f7':0,'b8':0})
for a,(bs,mn,ops) in by.items():
 if len(bs)==5 and bs[0]==0xb9:
  imm=struct.unpack('<I',bs[1:5])[0]
  if imm in (0x87f7e8,0x87e8b8):
   bnd=rets[bisect.bisect_right(rets,a)-1]; n[bnd]['f7' if imm==0x87f7e8 else 'b8']+=1
chk('ret_overlap_count',sum(1 for v in n.values() if v['f7'] and v['b8']),10)
chk('ret_overlap_detail',[(hex(x),n[x]['f7'],n[x]['b8']) for x in sorted(v for v in n if n[v]['f7'] and n[v]['b8'])],[(hex(x),f,b) for x,f,b in [(0x4d399c,14,1),(0x4d42eb,3,1),(0x4d485d,1,2),(0x4d5abb,22,2),(0x4dc8b4,9,1),(0x504aec,3,2),(0x5222c2,3,1),(0x64cd97,13,1),(0x685116,4,1),(0x74608c,3,1)]])
# PE raw/BSS check for the two global object addresses
def in_raw(va):
 for s in pe.sections:
  if IB+s.VirtualAddress<=va<IB+s.VirtualAddress+max(s.SizeOfRawData,s.Misc_VirtualSize):
   off=s.PointerToRawData+va-(IB+s.VirtualAddress)
   return s.PointerToRawData<=off<s.PointerToRawData+s.SizeOfRawData
 return False
chk('f7_bss',in_raw(0x87f7e8),False)
chk('b8_bss',in_raw(0x87e8b8),False)
print('TOTAL',P,'PASS',F,'FAIL')
sys.exit(1 if F else 0)
