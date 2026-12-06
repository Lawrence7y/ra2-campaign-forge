import re,json,collections
LO,HI=0xabefc0,0xabf018
pat_abs=re.compile(r'\b0(x?)([0-9a-f]{8})\b')
lines=open('/tmp/text_r262_a.txt','r',errors='replace')
cur=None; hits=collections.defaultdict(list); nins=0
linepat=re.compile(r'^\s+([0-9a-f]{5,8}):\t([0-9a-f ]+)\t(.*)$')
for ln in lines:
    m=linepat.match(ln)
    if not m: continue
    nins+=1
    a=int(m.group(1),16); txt=m.group(3).strip()
    for mm in re.finditer(r'0x([0-9a-fA-F]{1,8})',txt):
        v=int(mm.group(1),16)
        if LO<=v<=HI:
            hits[v].append((a,txt))
print('instructions parsed',nins)
print('slots referenced',len(hits))
out={}
for v in sorted(hits):
    out['%08x'%v]=[['%08x'%a,t] for a,t in hits[v]]
    print('%08x n=%d'%(v,len(hits[v])))
    for a,t in hits[v][:12]: print('   %08x  %s'%(a,t))
json.dump(out,open('s1_cluster_census.json','w'),indent=1)
