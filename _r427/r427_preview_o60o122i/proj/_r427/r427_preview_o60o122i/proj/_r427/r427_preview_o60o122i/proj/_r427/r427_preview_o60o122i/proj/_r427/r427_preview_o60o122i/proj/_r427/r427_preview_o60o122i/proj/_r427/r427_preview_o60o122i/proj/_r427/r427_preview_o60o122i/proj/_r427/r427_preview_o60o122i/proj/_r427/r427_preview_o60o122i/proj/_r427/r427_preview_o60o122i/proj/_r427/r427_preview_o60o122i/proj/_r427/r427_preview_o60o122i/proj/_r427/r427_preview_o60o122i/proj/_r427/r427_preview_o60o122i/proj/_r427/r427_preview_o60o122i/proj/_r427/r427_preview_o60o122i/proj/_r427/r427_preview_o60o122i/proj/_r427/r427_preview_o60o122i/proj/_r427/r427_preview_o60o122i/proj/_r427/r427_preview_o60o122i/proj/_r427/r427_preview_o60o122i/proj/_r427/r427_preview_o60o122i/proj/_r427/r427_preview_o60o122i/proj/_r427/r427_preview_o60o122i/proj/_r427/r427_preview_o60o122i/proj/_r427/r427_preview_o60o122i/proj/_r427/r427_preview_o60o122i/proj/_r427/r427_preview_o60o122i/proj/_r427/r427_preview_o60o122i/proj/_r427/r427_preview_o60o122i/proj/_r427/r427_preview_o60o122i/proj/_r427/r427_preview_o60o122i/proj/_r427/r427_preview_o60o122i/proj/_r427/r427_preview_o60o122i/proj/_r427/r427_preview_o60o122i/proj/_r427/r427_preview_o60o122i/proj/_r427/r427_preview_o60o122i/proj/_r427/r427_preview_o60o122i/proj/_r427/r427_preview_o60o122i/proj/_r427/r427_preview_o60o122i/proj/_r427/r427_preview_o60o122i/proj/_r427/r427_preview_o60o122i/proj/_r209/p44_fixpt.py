# -*- coding: utf-8 -*-
"""修正指针文件：sha 行与声明轮次行（p43 的 sha 替换串写错，未命中）。"""
import hashlib,os,re,json
R='/home/t628/projects/ra2-campaign-forge'; T=R+'/lead/next_re_20261117_r14'; BASE=R+'/R17_LEAD_BASELINE'
PT=T+'/FACT_INDEX_CURRENT.md'
raw=open(T+'/R17_R131_FACTINDEX_V613/FACT_INDEX.tsv','rb').read(); newsha=hashlib.sha256(raw).hexdigest()
j=json.load(open(R+'/_r209/p42.json'))
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
b=open(PT,'rb').read(); s=b.decode()
ck('F1 指针路径已是 V613',s.count('R17_R131_FACTINDEX_V613')>=2)
ck('F2 字节行已是新值','| 字节数 | %d |'%len(raw) in s)
m=re.search(r'\| sha256 \| ([0-9a-f]{64}) \|',s)
ck('F3 找到 sha 行',m is not None, m.group(1)[:16] if m else None)
old=m.group(1)
ck('F4 旧 sha == V612 sha',old==j['v612_sha'],[old[:16],j['v612_sha'][:16]])
if fails: print('[ABORT]',fails); raise SystemExit(1)
dst='%s/FACT_INDEX_CURRENT.md.before_r209s9b_PTfix_20261129.bak'%BASE
fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(b)
ck('F5 备份独占创建',os.path.exists(dst)); ck('F6 备份逐字节相等',open(dst,'rb').read()==b)
s=s.replace('| sha256 | %s |'%old,'| sha256 | %s |'%newsha,1)
s=re.sub(r'\| 声明轮次 \| R\d+S\d+（V61\d） \|','| 声明轮次 | R209S9（V613） |',s)
open(PT,'wb').write(s.encode())
c=open(PT,encoding='utf-8').read()
ck('F7 回读 sha 为新值',newsha in c)
ck('F8 回读轮次行 =R209S9（V613）','| 声明轮次 | R209S9（V613） |' in c)
ck('F9 回读路径 V613 且字节数一致','R17_R131_FACTINDEX_V613' in c and '| 字节数 | %d |'%len(raw) in c)
print('[DONE] newsha=%s bytes=%d'%(newsha[:16],len(raw)))
print('FAILS=%d'%len(fails))
