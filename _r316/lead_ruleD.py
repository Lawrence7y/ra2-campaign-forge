import hashlib, pefile, json, re
from pathlib import Path
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
R=ROOT/'lead/next_re_20261117_r14/_r316'
exp={'insn':'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
     'exe':'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
     'sym':'4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688'}
def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
out={'hashes':{k:(sha(ROOT/f) if (f:={'insn':'_r281_lead/insn.tsv','exe':'ra2bench/gamemd.exe','sym':'out/reverse/symbols.json'}[k]) else '') for k in exp}}
out['hash_match']={k:out['hashes'][k]==exp[k] for k in exp}
rows=[]
malformed=blank=0
with open(ROOT/'_r281_lead/insn.tsv','r',encoding='utf-8',errors='replace') as f:
    for line in f:
        if not line.strip():
            blank+=1; continue
        p=line.rstrip('\n').split('\t')
        if len(p)!=4:
            malformed+=1; continue
        rows.append((p[0].strip().lower(),p[1].strip(),p[2].strip(),p[3].strip()))
out['physical_rows']=len(rows); out['malformed']=malformed; out['blank']=blank
byaddr={a:(a,b,m,o) for a,b,m,o in rows}

def body(start,ret):
    si,ri=int(start,16),int(ret,16)
    sel=sorted([r for r in rows if si<=int(r[0],16)<=ri],key=lambda r:int(r[0],16))
    return sel
out['body_counts']={}
for nm,s,e in [('7d482c','7d482c','7d4974'),('7d4a10','7d4a10','7d4b91'),('7d4b92','7d4b92','7d4bce'),('7d5a2e','7d5a2e','7d5a5f')]:
    b=body(s,e); out['body_counts'][nm]=len(b)
    out.setdefault('bodies',{})[nm]=[list(x) for x in b]

def window(lo,hi):
    li,hi=int(lo,16),int(hi,16)
    return [list(r) for r in sorted([r for r in rows if li<=int(r[0],16)<=hi],key=lambda r:int(r[0],16))]
out['windows']={n:window(*rng) for n,rng in {
 '48d0_48f0':('7d48d0','7d48f0'),
 '4b10_4b50':('7d4b10','7d4b50'),
 '4880_48b5':('7d4880','7d48b5'),
 '4a10_4a70':('7d4a10','7d4a70')}.items()}

toks=['0x87cba4','0x87cba0','0x87cb20','0x7d4a10','0x7d4a0e','0xb782dc','0xb782e0','0xb782e4','0xb782e8','0x7c9430','0x87cb98','0x87cb9c']
out['token_rows']={t:[list(r) for r in rows if t in r[3].lower()] for t in toks}
out['token_counts']={t:len(v) for t,v in out['token_rows'].items()}

def xref(target):
    return [list(r) for r in rows if r[2]=='call' and r[3].lower() in (target,'0x'+target)]
out['xrefs']={t:xref(t) for t in ['7d4a10','7d4a0e','7d4b92','7d5a2e','7c9430','7d0a20','7d140b','7d48df','7d4a11']}
out['jmp_to_7d4a10']=[list(r) for r in rows if r[2]=='jmp' and r[3].lower() in ('7d4a10','0x7d4a10')]

# PE anchors and .data globals
pe=pefile.PE(str(ROOT/'ra2bench/gamemd.exe'))
anch=['7d48de','7d48e7','7d4b20','7d4b42','7d4888','7d48b0','87cba4','87cb20','7d4a10','7d4a0e','7d4a16','b782dc','b782e0','b782e4','b782e8','7dc703']
out['pe_anchors']={}
for a in anch:
    va=int(a,16)
    s=next((s for s in pe.sections if s.VirtualAddress<=va-pe.OPTIONAL_HEADER.ImageBase<s.VirtualAddress+s.Misc_VirtualSize),None)
    if s:
        delta=va-pe.OPTIONAL_HEADER.ImageBase-s.VirtualAddress
        fo=s.PointerToRawData+delta
        b=Path(ROOT/'ra2bench/gamemd.exe').read_bytes()[fo:fo+16]
        out['pe_anchors'][a]={'section':s.Name.decode(errors='replace').rstrip('\x00'),'rva':hex(va-pe.OPTIONAL_HEADER.ImageBase),'fileoff':hex(fo),'bytes16':b.hex()}
    else: out['pe_anchors'][a]={'section':None}

# controls
c={}
b1=out['bodies']['7d482c']; b2=out['bodies']['7d4a10']
c['NEG_A1_no_87cba4_write']=all('87cba4' not in r[3].lower() or r[2] not in ('mov','add','inc','sub') or '[' in r[3] for r in rows)
# stricter: any written dword at 0x87cba4 -> operand dest [0x87cba4]
c['NEG_A1_strict']=len([r for r in rows if '0x87cba4' in r[3].lower() and (r[3].lower().startswith('[') or '[' in r[3].split(',')[0])])==0
c['POS_A1_stride']=any(r[0]=='7d48e7' and r[2]=='add' and '0xc' in r[3].lower() for r in rows)
c['POS_A2_zero_store']=any(r[0]=='7d4b2c' and r[2]=='and' and '[' in r[3] for r in rows)
c['NEG_A2_no_zero_loop_in_body1']=len([r for r in b1 if '7d4b20'<=r[0]<='7d4b42'])==0
c['POS_B1_all_globals']=all(out['token_counts'][g]>=1 for g in ['0xb782dc','0xb782e0','0xb782e4','0xb782e8'])
c['POS_B2_cmp_ebp8']=any(r[2]=='cmp' and ('ebp' in r[3].lower()) for r in b2)
c['NEG_B1_no_call']=len(out['xrefs']['7d4a10'])==0 and len(out['jmp_to_7d4a10'])==0
c['NEG_B2_fake']=len(out['xrefs']['7d4a11'])==0
out['controls']=c
(R/'lead').mkdir(exist_ok=True)
(R/'lead'/'ruleD_recompute.json').write_text(json.dumps(out,indent=1),encoding='utf-8')
print('HASHES',out['hash_match'])
print('ROWS',out['physical_rows'],'malformed',malformed,'blank',blank)
print('BODY',out['body_counts'])
print('TOKENS',out['token_counts'])
print('XREFS',{k:len(v) for k,v in out['xrefs'].items()},'jmp',len(out['jmp_to_7d4a10']))
print('CONTROLS',c)
print('ANCHORS', {k:v.get('bytes16') for k,v in out['pe_anchors'].items()})
