import os,json,hashlib,struct,pefile
base='/home/t628/projects/ra2-campaign-forge'
pep=base+'/ra2bench/gamemd.exe';tsp=base+'/_r281_lead/insn.tsv';sjp=base+'/out/reverse/symbols.json'
def sha(p):
 h=hashlib.sha256()
 with open(p,'rb') as f:
  for b in iter(lambda:f.read(1<<20),b''):h.update(b)
 return h.hexdigest()
rows=[]
with open(tsp,'r',encoding='utf-8',errors='replace') as f:
 for line in f:
  pp=line.rstrip('\n').split('\t')
  if len(pp)>=4:rows.append(pp)
idx={r[0]:i for i,r in enumerate(rows)}
def body(start):
 i=idx['%x'%start];out=[]
 for r in rows[i:]:
  out.append(r)
  if r[2]=='ret':break
 return out
def token(tok):return [r for r in rows if tok in r[3]]
def xrefs(target):return [r for r in rows if r[2] in ('call','jmp') and r[3]=='0x%x'%target]
pe=pefile.PE(pep,fast_load=True)
d=pe.__data__
def rd(va,n=4):
 rva=va-pe.OPTIONAL_HEADER.ImageBase
 for s in pe.sections:
  if s.VirtualAddress<=rva<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData):
   off=s.PointerToRawData+(rva-s.VirtualAddress);return d[off:off+n]
def cstr(va):return rd(va,80).split(b'\0')[0].decode('ascii','replace')
pe.parse_data_directories()
imp={}
for e in pe.DIRECTORY_ENTRY_IMPORT:
 dll=e.dll.decode(errors='replace') if isinstance(e.dll,bytes) else str(e.dll)
 for x in e.imports:
  nm=x.name.decode(errors='replace') if isinstance(x.name,bytes) else str(x.name)
  imp[x.address]=(dll,nm)
bA=body(0x595ce0);bB=body(0x5ad9f0);bH1=body(0x7d4b92);bH2=body(0x7d5a2e)
prevs=[r for r in rows if int(r[0],16)<0x596274 and r[2]=='ret']
start_i=idx[max(prevs,key=lambda r:int(r[0],16))[0]]+1
bCALL=[]
for r in rows[start_i:]:
 bCALL.append(r)
 if r[2]=='ret':break
js=json.load(open(sjp))
cl={k:[(n,i.get('bases'),i.get('vfuncs')) for n,i in js['classes'].items() if i.get('vtable_va')==k] for k in ['007ED94C','007ED92C']}
vals={hex(a):struct.unpack('<I',rd(a,4))[0] for a in [0x87cb98,0x87cb9c,0x87cba0,0x87cba4]}
out={'sha':{k:sha(p) for k,p in [('pe',pep),('tsv',tsp),('symbols',sjp)]},'rows':len(rows),'image_base':hex(pe.OPTIONAL_HEADER.ImageBase),
 'body_595ce0':{'count':len(bA),'first':bA[0],'last':bA[-1],'bytes':sum(len(bytes.fromhex(r[1])) for r in bA),'store_7ed94c':[r for r in bA if '0x7ed94c' in r[3]],'calls':[r[3] for r in bA if r[2]=='call'],'push_140':[r for r in bA if r[1]=='6840010000' and r[2]=='push'],'heapalloc_iat':[r for r in bA if '0x7e1278' in r[3]]},
 'body_5ad9f0':{'count':len(bB),'first':bB[0],'last':bB[-1],'vptr':[r for r in bB if '0x7ed92c' in r[3]],'calls_7c8e17':[r for r in bB if r[2]=='call' and r[3]=='0x7c8e17']},
 'tokens':{hex(t):token('0x%x'%t) for t in [0x7ed94c,0x7ed92c,0x7ed94d,0x7ed92d,0x87cb98,0x87cb9c,0x87cba4,0x87cb99,0x87cb9d,0x87cba5]},
 'xrefs':{hex(t):xrefs(t) for t in [0x595ce0,0x5ad9f0,0x596274,0x7c8e17,0x7d4b92,0x7d5a2e]},
 'symbols':cl,
 'caller_body':{'first':bCALL[0],'last':bCALL[-1],'count':len(bCALL),'callsite':[r for r in bCALL if r[3]=='0x595ce0'],'globals':[r for r in bCALL if any(('0x%x'%a) in r[3] for a in [0xabe154,0xabe150])],'iat':[r for r in bCALL if any(('0x%x'%a) in r[3] for a in [0x7e1208,0x7e1108,0x7e1104])]},
 'imports':{hex(a):imp.get(a) for a in [0x7e1208,0x7e1108,0x7e1104]},
 'strings':{hex(a):cstr(a) for a in [0x82bb0c,0x82bb24,0x829abc]},
 'helper1':{'count':len(bH1),'last':bH1[-1],'stride':[r for r in bH1 if 'ecx + ecx*2' in r[3] or 'edx + edi*4' in r[3]],'inc':[r for r in bH1 if r[1]=='83c00c' and r[2]=='add'],'key4':[r for r in bH1 if '[edx + 4]' in r[3] or '[eax + 4]' in r[3]]},
 'helper2':{'count':len(bH2),'last':bH2[-1],'stride':[r for r in bH2 if 'ecx + ecx*2' in r[3] or 'edx + ecx*4' in r[3]],'inc':[r for r in bH2 if r[1]=='83c00c' and r[2]=='add'],'key0':[r for r in bH2 if '[edx]' in r[3] or '[eax]' in r[3]]},
 'pe_dwords':vals,'pe_bytes':{hex(a):rd(a,32).hex() for a in [0x595cf4,0x5ad9f0]},
 'symbol_dword_matches':{a:[(n,k) for n,i in js['classes'].items() for k in ['vtable_va','col_va','type_descriptor_va'] if i.get(k) and int(i[k],16)==v] for a,v in vals.items()}}
checks=[]
def ck(n,c):checks.append([n,bool(c)])
ck('sha_pe',out['sha']['pe']=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476');ck('sha_tsv',out['sha']['tsv']=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e');ck('sha_symbols',out['sha']['symbols']=='4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688');ck('rows',out['rows']==1392706)
ck('bodyA_ends_ret',out['body_595ce0']['last'][2]=='ret');ck('bodyA_store',len(out['body_595ce0']['store_7ed94c'])==1 and out['body_595ce0']['store_7ed94c'][0][0]=='595cf4');ck('bodyA_call_base',any(x=='0x5ad9f0' for x in out['body_595ce0']['calls']));ck('bodyA_3_push140',len(out['body_595ce0']['push_140'])==3);ck('bodyA_no_heapalloc',len(out['body_595ce0']['heapalloc_iat'])==0)
ck('bodyB_vptr',len(out['body_5ad9f0']['vptr'])==1 and out['body_5ad9f0']['vptr'][0][0]=='5ada08');ck('bodyB_no_7c8e17',len(out['body_5ad9f0']['calls_7c8e17'])==0)
ck('tokens_7ed94c',len(out['tokens']['0x7ed94c'])==1);ck('tokens_7ed92c',len(out['tokens']['0x7ed92c'])==4);ck('fake_vptr_zero',len(out['tokens']['0x7ed94d'])==0 and len(out['tokens']['0x7ed92d'])==0)
ck('xref_595ce0_sole',len(out['xrefs']['0x595ce0'])==1 and out['xrefs']['0x595ce0'][0][0]=='596274');ck('xref_5ad9f0_sole',len(out['xrefs']['0x5ad9f0'])==1 and out['xrefs']['0x5ad9f0'][0][0]=='595cef');ck('xref_7c8e17_2832',len(out['xrefs']['0x7c8e17'])==2832)
ck('symbol_derived',len(out['symbols']['007ED94C'])==1 and 'DynamicVectorClass' in out['symbols']['007ED94C'][0][0]);ck('symbol_base',len(out['symbols']['007ED92C'])==1 and 'VectorClass' in out['symbols']['007ED92C'][0][0] and 'DynamicVector' not in out['symbols']['007ED92C'][0][0])
ck('caller_callsite',len(out['caller_body']['callsite'])==1 and out['caller_body']['callsite'][0][0]=='596274');ck('caller_iat',len(out['caller_body']['iat'])>=3);ck('imports',out['imports']['0x7e1208']==('KERNEL32.dll','FindFirstFileA') and out['imports']['0x7e1108']==('KERNEL32.dll','CreateDirectoryA') and out['imports']['0x7e1104']==('KERNEL32.dll','CopyFileA'));ck('strings',out['strings']['0x82bb0c']=='rmcache\\*.mmp' and out['strings']['0x82bb24']=='RandomMap' and out['strings']['0x829abc']=='RandMap.img')
ck('h1_stride',len(out['helper1']['stride'])>=3 and len(out['helper1']['inc'])>=1 and len(out['helper1']['key4'])>=2);ck('h2_stride',len(out['helper2']['stride'])>=3 and len(out['helper2']['inc'])>=1 and len(out['helper2']['key0'])>=2);ck('h1_two_callers',len(out['xrefs']['0x7d4b92'])==2);ck('h2_one_caller',len(out['xrefs']['0x7d5a2e'])==1)
ck('globals_reads_only',all(not r[2].startswith('mov') or not r[3].startswith('dword ptr [0x87') for t in ['0x87cb98','0x87cb9c','0x87cba4'] for r in out['tokens'][t]));ck('fake_globals_zero',all(len(out['tokens'][t])==0 for t in ['0x87cb99','0x87cb9d','0x87cba5']));ck('disk_vals',list(vals.values())==[3,7,0x78,10]);ck('record12',vals['0x87cba0']//vals['0x87cba4']==12);ck('symbol_dword_no_alias',all(not v for v in out['symbol_dword_matches'].values()))
out['checks']=checks;out['pass']=sum(1 for _,v in checks if v);out['fail']=sum(1 for _,v in checks if not v)
with open(base+'/_r322/lead/ruleD_final.json','w',encoding='utf-8') as f:json.dump(out,f,ensure_ascii=False,indent=2)
print('out',base+'/_r322/lead/ruleD_final.json','rows',out['rows'],'PASS',out['pass'],'FAIL',out['fail'])
for n,v in checks:
 if not v:print('FAIL',n)
