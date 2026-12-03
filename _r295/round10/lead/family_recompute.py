#!/usr/bin/env python3
"""R295 round10 lead: independent family-window extension check. One run, all output."""
import pefile,struct,collections,hashlib,sys
EXE='ra2bench/gamemd.exe'
P=F=0
def chk(n,c,d=''):
 global P,F
 if c:P+=1;print('PASS %s %s'%(n,d))
 else:F+=1;print('FAIL %s %s'%(n,d))
pe=pefile.PE(EXE,fast_load=True);IB=pe.OPTIONAL_HEADER.ImageBase
def off(va):
 r=va-IB
 for s in pe.sections:
  if s.VirtualAddress<=r<s.VirtualAddress+s.SizeOfRawData:return s.PointerToRawData+r-s.VirtualAddress
def rd(va,n):
 o=off(va)
 if o is None:return None
 f=open(EXE,'rb');f.seek(o);d=f.read(n);f.close();return d
def d32(v):
 b=rd(v,4);return struct.unpack('<I',b)[0] if b else None
def nm(td):
 b=rd(td,96);return b[8:].split(b'\0')[0].decode('latin1','replace') if b else ''
h=hashlib.sha256(open(EXE,'rb').read()).hexdigest()
chk('exe_sha',h=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',h[:16])
tables=[]
for va in range(0x7ee800,0x7eec04,4):
 col=d32(va-4)
 if not col:continue
 f=[d32(col+4*i) for i in range(5)]
 if f[0]!=0 or not f[3] or not (0x812000<=f[3]<0x87e000):continue
 name=nm(f[3])
 if not name.startswith(('.?AV','.?AU')):continue
 slots=[d32(va+4*i) for i in range(7)]
 if not all(x is not None and 0x401000<=x<0x7e1000 for x in slots):continue
 tables.append((va,col,name,slots))
T=[0x7eea54,0x7eeb14,0x7eeb34,0x7eeb54]
print('TABLE_COUNT=%d'%len(tables))
chk('table_count_23',len(tables)==23,str(len(tables)))
for va,col,name,slots in tables:
 if va in T:print('TARGET vt=0x%x col=0x%x name=%s slots=%s'%(va,col,name,','.join(hex(x) for x in slots)))
occ=collections.Counter()
for va,col,name,slots in tables:occ.update(set(slots))
shared={v:c for v,c in occ.items() if c>1}
tsets={va:set(s) for va,col,name,s in tables if va in T}
touch=sorted({v for v in shared if any(v in ts for ts in tsets.values())})
print('SHARED_VALUES=%d TOUCHING_TARGET_VALUES=%d'%(len(shared),len(touch)))
print('TOUCHING='+','.join(hex(v) for v in touch))
chk('shared_value_count_16',len(shared)==16,str(len(shared)))
chk('touching_target_count_8',len(touch)==8,str(len(touch)))
# fake alignment: 0x7eeb00 sits inside the 0x7eeaf4 table window
sib=next((s for va,c,n,s in tables if va==0x7eeaf4),None)
chk('fake_window_shift',sib is not None and sib[3]==0x5d1550 and d32(0x7eeaf4+0xc)==0x5d1550,'fake slot0 equals real slot3')
print('FAMILY_TOTAL=%d PASS/%d FAIL'%(P,F))
print('DONE')
sys.exit(1 if F else 0)
