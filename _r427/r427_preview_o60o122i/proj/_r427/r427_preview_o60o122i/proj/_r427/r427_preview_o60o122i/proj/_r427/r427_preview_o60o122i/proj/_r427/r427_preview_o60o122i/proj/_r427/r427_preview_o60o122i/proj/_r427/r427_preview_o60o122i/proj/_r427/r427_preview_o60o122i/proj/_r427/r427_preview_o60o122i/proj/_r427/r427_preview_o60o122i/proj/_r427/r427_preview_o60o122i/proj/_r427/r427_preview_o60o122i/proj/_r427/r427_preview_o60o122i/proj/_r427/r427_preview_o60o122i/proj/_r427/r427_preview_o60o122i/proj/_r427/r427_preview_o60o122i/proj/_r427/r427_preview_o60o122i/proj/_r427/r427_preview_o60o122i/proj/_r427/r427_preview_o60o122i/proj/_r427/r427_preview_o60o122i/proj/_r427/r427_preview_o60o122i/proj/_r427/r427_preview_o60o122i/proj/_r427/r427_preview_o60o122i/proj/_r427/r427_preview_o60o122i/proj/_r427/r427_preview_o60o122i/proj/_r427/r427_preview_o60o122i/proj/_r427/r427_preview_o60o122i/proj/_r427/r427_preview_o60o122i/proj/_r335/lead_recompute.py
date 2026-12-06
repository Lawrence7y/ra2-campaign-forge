import pefile,pathlib,hashlib
root=pathlib.Path("/home/t628/projects/ra2-campaign-forge")
tsv=root/"_r281_lead/insn.tsv"; pe_path=root/"ra2bench/gamemd.exe"
checks=[]
def ck(name,ok,val): checks.append((name,bool(ok),val))
h=hashlib.sha256(tsv.read_bytes()).hexdigest(); ck("corpus_sha",h=="3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",h)
peh=hashlib.sha256(pe_path.read_bytes()).hexdigest(); ck("pe_sha",peh=="73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",peh)
pe=pefile.PE(str(pe_path),fast_load=True); pe.full_load(); imp={}
for d in pe.DIRECTORY_ENTRY_IMPORT:
 for im in d.imports: imp[im.address]=(d.dll.decode("latin1"),im.name.decode("latin1") if im.name else None)
for va,api in ((0x7e1278,"HeapAlloc"),(0x7e1298,"HeapCreate"),(0x7e1190,"HeapDestroy"),(0x7e127c,"HeapFree"),(0x7e1294,"VirtualAlloc")):
 ck("import_"+hex(va),imp.get(va,(None,None))[1]==api,imp.get(va))
data=pe_path.read_bytes()
for va,raw in ((0x7e1278,"700c4100"),(0x7e1298,"e20c4100"),(0x7e1190,"5cff4000"),(0x7cf78c,"ff157812"),(0x7cf6c2,"ff159812"),(0x7cf6e0,"ff159011"),(0x7cd885,"e8b20000")):
 off=pe.get_offset_from_rva(va-pe.OPTIONAL_HEADER.ImageBase); got=data[off:off+4].hex(); ck("raw_"+hex(va),got==raw,got)
rows={}; phys=0; bad=0; refs={0x7e1278:[],0x7e1298:[],0x7e1190:[]}
for line in tsv.open(errors="replace"):
 phys+=1; f=line.rstrip("\n").split("\t")
 if len(f)<4: bad+=1; continue
 try: a=int(f[0],16)
 except ValueError: bad+=1; continue
 rows[a]=(f[1],f[2],f[3])
 for x in refs:
  if hex(x)[2:] in f[3]: refs[x].append((a,f[2]))
ck("rows",phys==1392706 and bad==0,(phys,bad))
for a in (0x7cf78c,0x7cf6c2,0x7cf6e0,0x7cd885,0x7cd80e,0x7cd90b): ck("row_"+hex(a),a in rows,rows.get(a))
for lo,hi,n in ((0x7cf77f,0x7cf79b,8),(0x7cf6b1,0x7cf6e8,17),(0x7cd80f,0x7cd90b,81)):
 c=sum(1 for a in rows if lo<=a<=hi); ck("body_"+hex(lo)+"_rows",c==n,c)
for va,n in ((0x7e1278,6),(0x7e1298,2),(0x7e1190,4)): ck("refs_"+hex(va),len(refs[va])==n,refs[va])
ck("field50_in_body",sum(1 for a in rows if 0x7cd80f<=a<=0x7cd90b and "0x50" in rows[a][2])==0,0)
ck("no_fake_0x7ffffff0",0x7ffffff0 not in rows,"absent")
ck("no_fake_import",0x7e1296 not in imp,"absent")
for p in sorted((root/"_r335").rglob("*")):
 if p.is_file():
  b=p.read_bytes(); ck("hygiene_"+p.relative_to(root).as_posix(),b.count(b"\r")==0 and b.count(bytes([96]))==0,(b.count(b"\r"),b.count(bytes([96]))))
pos=sum(1 for _,ok,_ in checks if ok); neg=len(checks)-pos
print("CHECKS",len(checks),"PASS",pos,"FAIL",neg)
for n,ok,v in checks:
 if not ok: print("FAIL",n,v)
print("VERDICT_H2_NAMED_HEAP_API_NO_OBJECT_TRANSFER",all(ok for _,ok,_ in checks))
