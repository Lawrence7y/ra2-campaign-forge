import re
p='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/R14_COMMON.md'
s=open(p,'rb').read().decode('utf-8')
cur=None; buf=[]; res=[]
for l in s.split('\n'):
    m=re.match(r'^##\s+2\.(\d+)\b',l)
    if m:
        if cur is not None: res.append((cur,len('\n'.join(buf).encode('utf-8'))))
        cur=int(m.group(1)); buf=[l]
    elif cur is not None: buf.append(l)
if cur is not None: res.append((cur,len('\n'.join(buf).encode('utf-8'))))
print('sections',len(res),'last 6',res[-6:])
