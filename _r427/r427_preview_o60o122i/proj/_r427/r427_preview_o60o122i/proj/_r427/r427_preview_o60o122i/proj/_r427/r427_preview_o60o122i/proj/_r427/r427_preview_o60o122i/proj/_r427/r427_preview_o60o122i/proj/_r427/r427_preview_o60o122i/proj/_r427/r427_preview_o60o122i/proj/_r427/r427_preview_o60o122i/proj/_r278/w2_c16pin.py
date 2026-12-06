# R278 C16 重钉：把新节 2.332 纳入 C16_FLOORS（floor = 实测字节数下取整一半），并重算表 sha
import re, hashlib, os, shutil
CD='lead/next_re_20261117_r14/check_disc.py'
R14='lead/next_re_20261117_r14/R14_COMMON.md'
src=open(CD,'rb').read().decode('utf-8')
# 1) 用 check_disc 自己的切分规则实测每节字节
rc=open(R14,'rb').read().decode('utf-8')
sec_re=re.compile(r'^##\s+2\.(\d+)\b')
lines=rc.split('\n')
starts=[]; cur=None; buf=[]
for l in lines:
    m=sec_re.match(l)
    if m:
        if cur is not None: starts.append((cur,len(('\n'.join(buf)).encode('utf-8'))))
        cur=int(m.group(1)); buf=[l]
    elif cur is not None:
        buf.append(l)
if cur is not None: starts.append((cur,len(('\n'.join(buf)).encode('utf-8'))))
d=dict(starts)
print('measured sections',len(d),'last',max(d))
sz=d[332]
floor=sz//2
print('2.332 measured bytes =',sz,'-> floor =',floor)
# 2) 旧表自洽校验：用旧表重建旧 sha，必须等于旧常量
old_block=re.search(r'C16_FLOORS = \{(.*?)\n\}', src, re.S).group(1)
old=dict((int(a),int(b)) for a,b in re.findall(r'(\d+):\s*(\d+)', old_block))
OLD_SHA='690efae681236f98b75ab3b224ae33f42921ef36a66c4c74d9290a21acf475e5'
norm='\n'.join('%d:%d'%(k,old[k]) for k in sorted(old))
s=hashlib.sha256(norm.encode()).hexdigest()
print('old table entries',len(old),'recomputed sha',s[:16],'expect',OLD_SHA[:16],'match',s==OLD_SHA)
assert s==OLD_SHA, 'old table self-consistency FAILED'
# 3) 独占备份
bak='R17_LEAD_BASELINE/check_disc.py.before_r288_C16_20261201.bak'
fd=os.open(bak, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o644); os.write(fd,src.encode()); os.close(fd)
print('BAK',bak,len(src))
# 4) 新表 = 旧表 + 332:floor
new=dict(old); new[332]=floor
new_norm='\n'.join('%d:%d'%(k,new[k]) for k in sorted(new))
NEW_SHA=hashlib.sha256(new_norm.encode()).hexdigest()
print('new entries',len(new),'new sha',NEW_SHA)
# 5) 原地替换：表尾 331: 4377, -> 加一行；并换常量
assert src.count('\n    331: 4377,\n}')==1
src2=src.replace('\n    331: 4377,\n}','\n    331: 4377,\n    332: %d,\n}'%floor)
assert src2.count(OLD_SHA)==1
src2=src2.replace(OLD_SHA,NEW_SHA)
assert src2!=src
fd=os.open(CD, os.O_WRONLY|os.O_TRUNC); os.write(fd,src2.encode()); os.close(fd)
back=open(CD,'rb').read().decode()
assert back==src2
print('WROTE',CD,len(src),'->',len(src2),'CR',back.count('\r'))
