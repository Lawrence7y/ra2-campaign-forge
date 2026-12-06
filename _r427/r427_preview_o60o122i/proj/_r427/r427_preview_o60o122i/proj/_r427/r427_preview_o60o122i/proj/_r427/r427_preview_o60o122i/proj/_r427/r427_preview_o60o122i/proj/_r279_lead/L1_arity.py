# R279 lead: slot arity from call-site push counts (streaming)
import re, collections
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
SLOTS={0x00,0x0c,0x2c,0x48}
pat=re.compile(r'^dword ptr \[(e[a-z]{2})(?: \+ (0x[0-9a-f]+|\d+))?\]$')
def parse(op):
    m=pat.match(op)
    if not m: return None,None
    d=m.group(2)
    return m.group(1), 0 if d is None else (int(d,16) if d.startswith('0x') else int(d))
res=collections.defaultdict(list); win=[]; total=0
with open(TSV,encoding='utf-8',errors='replace') as f:
    for line in f:
        total+=1
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        a,mn,ops=p[0],p[2],p[3]
        if mn=='call':
            reg,dsp=parse(ops)
            if reg is not None and dsp in SLOTS:
                res[dsp].append((a,reg,[w[:] for w in win[-10:]]))
        win.append((a,mn,ops))
print('total insn lines',total)
for dsp in sorted(res):
    lst=res[dsp]; cnt=collections.Counter()
    for a,reg,w in lst:
        n=0
        for (wa,wm,wo) in reversed(w):
            if wm=='push':
                if wo.startswith('esp'): break   # stack-local tail
                n+=1
            else: break
        cnt[n]+=1
    print(f'\n=== disp {dsp:#04x}: {len(lst)} sites ; push-count dist {dict(sorted(cnt.items()))}')
    for a,reg,w in lst[:10]:
        print(f'  {a} [{reg}] pre: '+' | '.join(f'{wm} {wo}' for _,wm,wo in w[-6:]))
