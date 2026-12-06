import os,re
D='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
rc=open(D+'/R14_COMMON.md','rb').read().decode('utf-8')
curb=None;buf=[]
secs=[]
for l in rc.split('\n'):
    m=re.match(r'^##\s+2\.(\d+)\b',l)
    if m:
        if curb is not None: secs.append((curb,len('\n'.join(buf).encode('utf-8'))))
        curb=int(m.group(1));buf=[l]
    elif curb is not None: buf.append(l)
if curb is not None: secs.append((curb,len('\n'.join(buf).encode('utf-8'))))
print('last 8:',secs[-8:])
print('total 2.x sections',len(secs))
