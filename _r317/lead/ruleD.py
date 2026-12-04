#!/usr/bin/env python3
"""Lead rule-D: one sweep, all C1/C2 evidence, no whole-text detail."""
import pefile, capstone, hashlib, json, pathlib
B=pathlib.Path('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe').read_bytes()
pe=pefile.PE(data=B,fast_load=False); IB=pe.OPTIONAL_HEADER.ImageBase
s=next(x for x in pe.sections if x.Name.rstrip(b'\0')==b'.text')
TVA=IB+s.VirtualAddress; TR=s.PointerToRawData; TS=s.Misc_VirtualSize
def rd(va,n): return B[TR+(va-TVA):TR+(va-TVA)+n]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False
IMP={}
for d in pe.DIRECTORY_ENTRY_IMPORT:
 for i in d.imports:
  if i.name: IMP[i.address]=(d.dll.decode(),i.name.decode())
TOK=[0x7e1278,0x7e127c,0x7e12a4,0x7e1294,0x7e1298,0x87c584,0xb78b9c,0x87c2a8,
     0x7cfb13,0x7c946e,0x7cfe1c,0x7cfecd,0x7d06be,0xb782c8,0xb782c4,0x7d06e8]
out={'sha':hashlib.sha256(B).hexdigest(),'ib':hex(IB),'text':[hex(TVA),hex(TR),hex(TS)],
     'imports':{hex(a):IMP.get(a) for a in [0x7e1278,0x7e127c,0x7e12a4,0x7e1294,0x7e1298]},
     'bodies':{},'sweep':{},'calls':{}}
# body decode with detail=False for exact bytes
FUNCS=[0x7cfe1c,0x7cfecd,0x7d06be,0x7d06e8]
for f in FUNCS:
 rows=[]
 for r in md.disasm(rd(f,6000),f):
  rows.append(r)
  if r.mnemonic=='ret': break
 t={hex(a):0 for a in TOK}
 for r in rows:
  for a in TOK:
   if f'0x{a:x}' in r.op_str: t[hex(a)]+=1
 out['bodies'][hex(f)]={'n':len(rows),'bytes':sum(len(r.bytes) for r in rows),
  'first':rows[0].bytes.hex(),'last':rows[-1].bytes.hex(),'last_addr':hex(rows[-1].address),
  'hex':''.join(r.bytes.hex() for r in rows),'tokens':t,
  'calls':[{'at':hex(r.address),'b':r.bytes.hex(),'to':r.op_str,'imp':IMP.get(int(r.op_str,16)) if r.op_str.startswith('0x') else None} for r in rows if r.mnemonic=='call']}
# one sweep: token rows only. Call xrefs use a raw E8 relative-target scan
# for exactness and to avoid chunk-boundary desync.
census={hex(a):[] for a in TOK}
for base in range(TVA,TVA+TS,0x10000):
 for r in md.disasm(rd(base,min(0x10000,TVA+TS-base)),base):
  for a in TOK:
   if f'0x{a:x}' in r.op_str:
    census[hex(a)].append([hex(r.address),r.bytes.hex(),r.mnemonic+' '+r.op_str])
callx={hex(a):[] for a in [0x7cfe1c,0x7cfecd,0x7d06be,0x7d06e8,0x7cfb13]}
i=TR; end=TR+s.SizeOfRawData-5
while i<end:
 j=B.find(b'\xe8',i,end)
 if j<0: break
 import struct as _st
 dest=TVA+j-TR+5+_st.unpack_from('<i',B,j+1)[0]
 if hex(dest) in callx: callx[hex(dest)].append([hex(TVA+j-TR),B[j:j+5].hex()])
 i=j+1
out['callx']=callx
out['census_counts']={k:len(v) for k,v in census.items()}
out['setter_token_rows']=census[hex(0x7d06be)]
out['thunk_token_rows']=census[hex(0x7d06e8)]
out['slot_token_rows']=census[hex(0xb782c8)]
out['c1iat_rows']={hex(a):census[hex(a)] for a in [0x7e1278,0x7e127c,0x7e12a4,0x7e1294]}
# controls
out['controls']={
 'sha': out['sha']==hashlib.sha256(B).hexdigest(),
 'heaprealloc_import': IMP.get(0x7e12a4)==('KERNEL32.dll','HeapReAlloc'),
 'heapfree_import': IMP.get(0x7e127c)==('KERNEL32.dll','HeapFree'),
 'c1_calls_from_pool': [x for x in callx['0x7cfe1c'] if x[0]=='0x7cfbdf'] and [x for x in callx['0x7cfecd'] if x[0]=='0x7cfbee'],
 'setter_zero_xrefs': len(callx['0x7d06be'])==0,
 'thunk_three_xrefs': len(callx['0x7d06e8'])==3,
 'setter_zero_token_rows': len(census['0x7d06be'])==0,
}
print(json.dumps(out,indent=1))
