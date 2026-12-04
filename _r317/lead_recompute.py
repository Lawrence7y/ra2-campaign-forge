import hashlib, pefile, struct, json
from pathlib import Path
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
exp={'insn':'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
     'exe':'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
     'sym':'4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688'}
def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
paths={'insn':'_r281_lead/insn.tsv','exe':'ra2bench/gamemd.exe','sym':'out/reverse/symbols.json'}
out={'hashes':{k:sha(ROOT/f) for k,f in paths.items()}}
out['hash_match']={k:out['hashes'][k]==exp[k] for k in exp}
rows=[]; malformed=blank=0
with open(ROOT/'_r281_lead/insn.tsv','r',encoding='utf-8',errors='replace') as f:
    for line in f:
        if not line.strip(): blank+=1; continue
        p=line.rstrip('\n').split('\t')
        if len(p)!=4: malformed+=1; continue
        rows.append((p[0].strip().lower(),p[1].strip(),p[2].strip(),p[3].strip()))
out['physical_rows']=len(rows); out['malformed']=malformed; out['blank']=blank
def window(lo,hi):
    li,hi=int(lo,16),int(hi,16)
    return [list(r) for r in sorted([r for r in rows if li<=int(r[0],16)<=hi],key=lambda r:int(r[0],16))]
out['window_7d4870_7d48d0']=window('7d4870','7d48d0')
def tok(hexaddr):
    return [list(r) for r in rows if hexaddr.lower() in r[3].lower()]
def exact(hexaddr):
    t='0x'+hexaddr.lower()
    return [list(r) for r in rows if t in r[3].lower()]
out['tokens']={a:exact(a) for a in ['87cb20','87cba0','87cba4','7c9430','7d0a20','7d48de','7d4b96','7d5a32']}
out['token_counts']={a:len(v) for a,v in out['tokens'].items()}
def xref(target):
    t='0x'+target.lower()
    return [list(r) for r in rows if r[2]=='call' and r[3].lower() in (t,target.lower())]
out['xrefs']={a:xref(a) for a in ['7c9430','7d0a20']}
# window controls
W=out['window_7d4870_7d48d0']
out['controls']={}
out['controls']['POS-A1']=any(r[2]=='call' and '0x7c9430' in r[3].lower() for r in W) and any(r[2]=='call' and '0x7d0a20' in r[3].lower() for r in W)
out['controls']['POS-A2']=any(any(t in r[3].lower() for t in ('[esi + 0x50]','[esi+0x50]')) and r[2] in ('mov','add','sub','xor','or','and') and r[3].lower().split(',')[0].strip() in ('dword ptr [esi + 0x50]','[esi + 0x50]','dword ptr [esi+0x50]','[esi+0x50]') for r in W)
out['controls']['NEG-A1']=len(exact('7d4891'))==0
out['controls']['NEG-A2']=not any('0x87cba4' in r[3].lower() for r in W)
out['controls']['POS-B1']=len(out['tokens']['87cba4'])==3
# PE bounded reads
pe=pefile.PE(str(ROOT/'ra2bench/gamemd.exe'))
data=Path(ROOT/'ra2bench/gamemd.exe').read_bytes()
ib=pe.OPTIONAL_HEADER.ImageBase
def pe_read(va,n=32):
    va_i=va if va>ib else ib+va
    s=next((s for s in pe.sections if s.VirtualAddress<=va_i-ib<s.VirtualAddress+s.Misc_VirtualSize),None)
    if not s: return {'section':None}
    off=s.PointerToRawData+(va_i-ib-s.VirtualAddress)
    b=data[off:off+n]
    d=[hex(x) for x in struct.unpack('<'+'I'*(n//4),b)] if len(b)>=n else []
    return {'section':s.Name.decode(errors='replace').rstrip('\x00'),'va':hex(va_i),'fileoff':hex(off),'bytes':b.hex(),'dwords':d}
anchors=['7d4888','7d488d','7d4890','7d4892','7d4898','7d48a0','7d48a9','7d48b1','7d48de','7c9430','7d0a20','87cb20','87cba0','87cb98','87cb9c','87cba4','87cba8','7d4b92','7d5a2e']
out['pe_anchors']={a:pe_read(int(a,16),32) for a in anchors}
out['controls']['POS-B2']=out['pe_anchors']['87cba4']['dwords'][0] if out['pe_anchors']['87cba4']['dwords'] else None
# write rows to 87cba4
write_mn={'mov','add','sub','inc','dec','xchg','and','or','xor','shl','shr'}
out['writes_87cba4']=[list(r) for r in rows if r[2] in write_mn and r[3].lower().split(',')[0].strip() in ('0x87cba4','87cba4')]
out['controls']['NEG-B1']=len(out['writes_87cba4'])==0
out['controls']['NEG-B2']=len(exact('87cba5'))==0
# aligned pointer scan in .data/.rdata
targets={0x7d48de,0x7d4b92,0x7d5a2e,0x7d0a20}
ptr_hits=[]
for sec in pe.sections:
    if sec.Name.rstrip(b'\x00') not in (b'.data',b'.rdata'): continue
    base=ib+sec.VirtualAddress
    raw=sec.PointerToRawData; sz=min(sec.SizeOfRawData,sec.Misc_VirtualSize)
    for off in range(0,sz-3,4):
        v=struct.unpack_from('<I',data,raw+off)[0]
        if v in targets: ptr_hits.append({'va':hex(base+off),'fileoff':hex(raw+off),'value':hex(v)})
out['ptr_hits']=ptr_hits
out['q1_verdict']='H1' if all(out['controls'][k] for k in ['POS-A1','POS-A2','NEG-A1','NEG-A2']) else 'H2'
out['q2_verdict']='H1' if (out['writes_87cba4'] or ptr_hits) else 'H2'
Path(ROOT/'_r317/lead_ruleD.py').write_text('from pathlib import Path\nimport json\nDATA='+json.dumps(out,indent=2)+'\nif __name__=="__main__":\n print(json.dumps(DATA,indent=2))\n')
print(json.dumps({k:out[k] for k in ['hash_match','physical_rows','malformed','blank','token_counts','xrefs','controls','writes_87cba4','ptr_hits','q1_verdict','q2_verdict']},indent=2))
