import os,hashlib,re
BASE='R17_LEAD_BASELINE'
p='lead/next_re_20261117_r14/check_disc.py'
def sha(x): return hashlib.sha256(open(x,'rb').read()).hexdigest()
src=open(p,'rb').read(); old=sha(p); assert src.count(b'\r')==0
b=os.path.join(BASE,'check_disc.py.r293c_c16.bak')
fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
with os.fdopen(fd,'wb') as f: f.write(src)
assert sha(b)==old
t=src.decode('utf-8')

# 1) measure the two new sections' body bytes from R14_COMMON
rc=open('lead/next_re_20261117_r14/R14_COMMON.md',encoding='utf-8',errors='replace').read()
cur=None;buf=[];out=[]
for l in rc.split('\n'):
    m=re.match(r'^##\s+2\.(\d+)\b',l)
    if m:
        if cur is not None: out.append((cur,len('\n'.join(buf).encode('utf-8'))))
        cur=int(m.group(1)); buf=[l]
    elif cur is not None: buf.append(l)
if cur is not None: out.append((cur,len('\n'.join(buf).encode('utf-8'))))
size=dict(out)
NEW={360:size[360]//2, 361:size[361]//2}   # same convention as the table: half of the measured body
print('measured',{k:size[k] for k in NEW},'-> floors half:',NEW)

# 2) write them into C16_FLOORS (insert after the 359 entry)
anchor=re.search(r'(\n    359: \d+,\n)',t)
assert anchor, 'anchor not found'
ins=''.join('\n    %d: %d,\n'%(k,NEW[k]) for k in sorted(NEW))
t=t[:anchor.end()]+''.join('    %d: %d,\n'%(k,NEW[k]) for k in sorted(NEW))+t[anchor.end():]

# 3) recompute the floor-table pin
i=t.find('C16_FLOORS = {'); j=t.find('\n}',i)
body=t[i+len('C16_FLOORS = {'):j]
pairs={int(k):int(v) for k,v in re.findall(r'(\d+)\s*:\s*(\d+)',body)}
norm='\n'.join('%d:%d'%(k,pairs[k]) for k in sorted(pairs))
newsha=hashlib.sha256(norm.encode()).hexdigest()
oldsha=re.search(r"C16_FLOORS_SHA256 = '(\w{64})'",t).group(1)
assert t.count(oldsha)==1
t=t.replace(oldsha,newsha)
open(p,'wb').write(t.encode('utf-8'))
back=open(p,'rb').read(); assert back.count(b'\r')==0
print('check_disc.py %s -> %s ; entries now %d ; floor pin %s -> %s'%(old[:8],sha(p)[:8],len(pairs),oldsha[:8],newsha[:8]))
