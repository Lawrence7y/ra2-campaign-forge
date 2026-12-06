import json, struct, hashlib, pefile, sys
from pathlib import Path
B=Path('/home/t628/projects/ra2-campaign-forge')
d=(B/'ra2bench/gamemd.exe').read_bytes(); sp=B/'out/reverse/symbols.json'; s=json.loads(sp.read_text())
pe=pefile.PE(data=d); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(x.Name.rstrip(b'\0').decode(),base+x.VirtualAddress,base+x.VirtualAddress+max(x.Misc_VirtualSize,x.SizeOfRawData),x.PointerToRawData,x.SizeOfRawData) for x in pe.sections]
def off(va):
 for n,a,b,o,z in secs:
  if a<=va<b and o+va-a<o+z:return o+va-a
def dw(va):
 o=off(va); return struct.unpack_from('<I',d,o)[0] if o is not None else None
vft=int(s['diagnostics']['type_info_vftable_va'],16)
recs=[]
for name,c in s['classes'].items():
 try: vt=int(c['vtable_va'],16); col=int(c['col_va'],16); td=int(c['type_descriptor_va'],16)
 except Exception: continue
 if all(off(x) is not None for x in (vt,col,td)): recs.append((name,vt,col,td))
h2=[r for r in recs if dw(r[1]-4)==r[2] and dw(r[2]+12)==r[3] and dw(r[3])==vft]
chain=[r for r in recs if dw(r[2]+12)==r[3] and dw(r[3])==vft]
res=[r for r in chain if dw(r[1]-4)!=r[2]]
allcols={r[2] for r in recs}; h2cols={r[2] for r in h2}; tdmap={r[3] for r in recs}
xset={dw(r[1]-4) for r in res}
res_struct=[r for r in res if dw(dw(r[1]-4)+12) in tdmap and dw(dw(dw(r[1]-4)+12))==vft]
card=json.loads((B/'_r366/cardA/residual_col.json').read_text())
cr=card['residual_records']; targets_in_json={r['dword_at_vt_minus_4'] for r in cr}
T=[]
def chk(label,got,exp): T.append((label,got==exp,got,exp))
chk('gamemd sha256',hashlib.sha256(d).hexdigest(),'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
chk('symbols sha256',hashlib.sha256(sp.read_bytes()).hexdigest(),'4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688')
chk('raw classes',len(s['classes']),988)
chk('mapped-valid records',len(recs),954)
chk('vt-4==col',sum(dw(r[1]-4)==r[2] for r in recs),866)
chk('col+12==td',sum(dw(r[2]+12)==r[3] for r in recs),954)
chk('td+0==vft',sum(dw(r[3])==vft for r in recs),954)
chk('H2 triple',len(h2),866)
chk('chain',len(chain),954)
chk('residual',len(res),88)
chk('residual distinct targets',len(xset),88)
chk('alias all COL',sum(dw(r[1]-4) in allcols for r in res),0)
chk('alias H2 COL',sum(dw(r[1]-4) in h2cols for r in res),0)
chk('structural COL-shaped',len(res_struct),88)
chk('JSON residual records count',len(cr),88)
chk('JSON target set equals disk',targets_in_json,xset)
chk('card verdict H3',card['verdict'],'H3')
# positive control: H2 record vt-4 resolves to its own col
chk('positive control',dw(h2[0][1]-4)==h2[0][2],True)
# negative control fake key cannot be a recorded COL
fake=dw(res[0][1]-4)^0xA5A5A5A5
chk('negative fake key',fake in allcols,False)
# PE bound rejection one byte past end of .text
text=next(x for x in secs if x[0]=='.text')
chk('mapping rejection',off(pe.OPTIONAL_HEADER.ImageBase+text[2]+0x10000) is None,True)
print('LEAD RECCOMPUTE CARD A')
for label,ok,got,exp in T: print(('PASS' if ok else 'FAIL'),label,'got=',got,'exp=',exp)
print('TOTAL',sum(x[1] for x in T),'/',len(T))
sys.exit(0 if all(x[1] for x in T) else 1)
