import re, hashlib, sys
TSV='_r281_lead/insn.tsv'
targets=['7e5b88','7e5ba0','7e5bc4','499cc0','499da0','49ee10','7c8b3d','4c9150']
# exact token regex: standalone hex token in operands/bytes fields
hits={t:[] for t in targets}
rep_movsd=[]
rep_movs=[]
n=0
sha=hashlib.sha256()
with open(TSV,'rb') as f:
    for raw in f:
        n+=1
        sha.update(raw)
        s=raw.decode('utf-8','replace').split('\t')
        if len(s)<4: continue
        addr, by, mn, op = s[0], s[1], s[2].strip(), s[3].strip()
        for t in targets:
            if re.search(r'(?<![0-9a-fA-F])'+t+r'(?![0-9a-fA-F])', op) or re.search(r'(?<![0-9a-fA-F])'+t+r'(?![0-9a-fA-F])', by):
                if len(hits[t])<40: hits[t].append((addr,by,mn,op))
        if mn.startswith('rep') and 'movs' in mn:
            if len(rep_movsd)<60: rep_movsd.append((addr,by,mn,op))
        if mn in ('movsd','movs') and len(rep_movs)<20:
            rep_movs.append((addr,by,mn,op))
print('rows',n,'sha256',sha.hexdigest())
for t in targets:
    print('\n=== TARGET',t,'sample',len(hits[t]),'===')
    for h in hits[t][:12]: print('\t'.join(h))
print('\n=== rep movs sample',len(rep_movsd),'===')
for h in rep_movsd[:20]: print('\t'.join(h))
