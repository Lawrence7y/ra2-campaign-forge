import pefile, struct, subprocess, re, os, json, hashlib, bisect, collections
P='ra2bench/gamemd.exe'; OUT='_r265/work_A'
os.makedirs(OUT,exist_ok=True)
pe=pefile.PE(P); IB=pe.OPTIONAL_HEADER.ImageBase
secs={}
for s in pe.sections:
    n=s.Name.rstrip(b'\0').decode('latin1')
    secs[n]=(IB+s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData)
tname=[n for n in secs if n.lower().startswith('.text')][0]
tva,tvs,trs,tpr=secs[tname]
data=open(P,'rb').read(); raw=data[tpr:tpr+trs]
print('=== SECTIONS ===')
for n,v in secs.items(): print('%-10s VA=%08x VS=%08x RAW=%08x PTR=%08x'%(n,*v))
print('=== EXE SHA256 ===',hashlib.sha256(data).hexdigest())
print('=== TEXT %08x..%08x rawsize=%08x ==='%(tva,tva+tvs,trs))
heads=[0x87e180,0x87e250,0x87e1b8]
scalars=[0x87e28c+4*i for i in range(11)]
ctrl=[0x87e184,0x87e254,0x87e1bc]
groups=[('HEAD',h) for h in heads]+[('SCALAR',s) for s in scalars]+[('CTRL',c) for c in ctrl]
hits={}
for kind,t in groups:
    pat=struct.pack('<I',t); out=[]; i=0
    while True:
        j=raw.find(pat,i)
        if j<0: break
        out.append(tva+j); i=j+1
    hits[(kind,t)]=out
print('=== RAW BYTE HITS (before instruction-boundary filtering) ===')
for (kind,t),v in hits.items(): print('%s %08x count=%d %s'%(kind,t,len(v),' '.join('%08x'%x for x in v)))
# full text disassembly once
full=OUT+'/full_text.asm'
with open(full,'w') as f:
    subprocess.run(['i686-w64-mingw32-objdump','-d','-M','intel','--start-address='+hex(tva),'--stop-address='+hex(tva+tvs),P],stdout=f,stderr=subprocess.DEVNULL,check=True)
ins_re=re.compile(r'^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2} )+)\s*(.*)$')
hit_by_va={}
for (kind,t),vas in hits.items():
    for v in vas: hit_by_va.setdefault(v,[]).append((kind,t))
hvas=sorted(hit_by_va)
recs=[]; cands=[]; labels=[]; cnt=0; prev_ret=False; mnems=collections.Counter()
with open(full) as f:
    for line in f:
        s=line.strip()
        if re.match(r'^[0-9a-fA-F]{8} <.*>:\s*$',s):
            labels.append((int(s.split()[0],16),s)); cands.append(int(s.split()[0],16)); continue
        m=ins_re.match(line)
        if not m: continue
        ia=int(m.group(1),16); nb=len(m.group(2).split()); txt=m.group(3).strip()
        if prev_ret: cands.append(ia)
        parts=txt.split(None,1); mnem=parts[0] if parts else ''; ops=parts[1] if len(parts)>1 else ''
        mnems[mnem]+=1
        prev_ret=mnem.startswith('ret') or mnem in ('iretw','iretd','iret')
        lo=bisect.bisect_left(hvas,ia); hi=bisect.bisect_right(hvas,ia+nb-1)
        for k in range(lo,hi):
            v=hvas[k]
            for kind,t in hit_by_va[v]:
                hx='%x'%t
                mm=re.search(r'PTR ds:0x'+hx+r'\b',ops,re.I)
                if not mm:
                    # immediate-to-register or other form
                    acc='?' if not re.search(r'\b0x'+hx+r'\b',txt,re.I) else 'IMM'
                else:
                    first=ops.split(',',1)[0]
                    if re.search(r'PTR ds:0x'+hx+r'\b',first,re.I):
                        acc='W' if not re.match(r'^(cmp|test|bt|bts|btr|btc)\b',mnem) else 'R'
                    else: acc='R'
                recs.append(dict(kind=kind,target=t,hitva=v,insva=ia,off=v-ia,bytes=m.group(2).strip(),text=txt,mnem=mnem,acc=acc,ops=ops,cnt=cnt))
        cnt+=1
cands=sorted(set(cands)); labelmap=dict(labels)
def fstart(ia):
    i=bisect.bisect_right(cands,ia)-1
    return cands[i] if i>=0 else tva
for r in recs: r['func']=fstart(r['insva']); r['label']=labelmap.get(r['func'],'')
print('=== PARSE STATS === instructions=%d labels=%d funccands=%d refs=%d'%(cnt,len(labels),len(cands),len(recs)))
print('=== LABEL SAMPLE ==='); [print('%08x %s'%x) for x in labels[:15]]
with open(OUT+'/evidence.txt','w') as f:
    f.write('# Instruction-level references (kind target hitVA insVA offset bytes mnem acc func label text)\n')
    for r in sorted(recs,key=lambda x:(x['target'],x['insva'])):
        f.write('%s %08x hit=%08x ins=%08x off=%d [%s] %-6s acc=%-3s func=%08x %s | %s\n'%(
            r['kind'],r['target'],r['hitva'],r['insva'],r['off'],r['bytes'],r['mnem'],r['acc'],r['func'],r['label'],r['text']))
    f.write('\n# Per-target valid reference counts\n')
    c=collections.Counter((r['kind'],r['target']) for r in recs)
    for (kind,t),n in sorted(c.items(),key=lambda x:x[0][1]): f.write('%s %08x %d\n'%(kind,t,n))
    f.write('\n# Functions referencing each target\n')
    ft=collections.defaultdict(set)
    for r in recs: ft[(r['kind'],r['target'])].add(r['func'])
    for k in sorted(ft,key=lambda x:x[1]): f.write('%s %08x funcs=%s\n'%(k[0],k[1],' '.join('%08x'%x for x in sorted(ft[k]))))
    f.write('\n# All mnemonics touching any target, grouped by function\n')
    fm=collections.defaultdict(list)
    for r in recs: fm[r['func']].append(r)
    for fun in sorted(fm):
        f.write('\nFUNC %08x %s\n'%(fun,labelmap.get(fun,'')))
        for r in sorted(fm[fun],key=lambda x:x['insva']): f.write('  %08x [%s] %-6s %s %08x | %s\n'%(r['insva'],r['bytes'],r['mnem'],r['kind'],r['target'],r['text']))
# base-load negative control: search for mov reg,0x87e180 (immediate into register, no ds:)
print('=== NEGCTRL2: instructions with literal 0x87e180 as operand (not ds:) ===')
with open(full) as f:
    for line in f:
        if re.search(r'\b0x87e180\b',line,re.I) and 'PTR ds:' not in line: print(line.strip())
print('=== NEGCTRL2b: any ds:[reg+disp] whose base reg was loaded with 0x87e180 near it ===')
with open(full) as f:
    lines=f.readlines()
for i,line in enumerate(lines):
    if re.search(r'\bmov\s+(eax|ebx|ecx|edx|esi|edi|ebp|esp),0x87e1(80|b8|250?)\b',line,re.I): print('BASELOAD line%d: %s'%(i+1,line.strip()))
