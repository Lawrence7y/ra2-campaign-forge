import re, io, bisect, json, collections
ADDR=re.compile(r'^\s*([0-9a-f]{6,16}):\t(.*)$')
rows={}
for line in io.open('/tmp/r92_intel.txt',encoding='utf-8',errors='replace'):
    m=ADDR.match(line)
    if m: rows[int(m.group(1),16)]=m.group(2).strip()
addr=sorted(rows)
print('insns',len(addr))
d=json.load(open('_r92/vt_this_r92.json'))
disputed=[r for r in d['rows'] if r['class']=='PX' and r['why']!='vt-base-not-this']
print('disputed',len(disputed))
# which of these have a call immediately preceding the writer chain?
for r in disputed:
    va=int(r['site'],16); reg=r['reg']
    i=bisect.bisect_left(addr,va)
    win=addr[max(0,i-30):i]
    calls=[w for w in win if rows[w].startswith('call')]
    near=[(hex(w),rows[w]) for w in win[-6:]]
    print(r['site'],reg,r['why'][:20],'ncalls_in30=',len(calls),'lastcall=',hex(calls[-1]) if calls else None)
