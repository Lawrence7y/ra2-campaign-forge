#!/usr/bin/env python3
"""R292 C16_FLOORS 重钉：加入 §2.367/§2.368/§2.369，下界=实测//2，重算表 sha；xb 备份+回读校验。"""
import re,hashlib,os,sys
ROOT='/home/t628/projects/ra2-campaign-forge'
CD=f'{ROOT}/lead/next_re_20261117_r14/check_disc.py'
R14=f'{ROOT}/lead/next_re_20261117_r14/R14_COMMON.md'
fails=[]
def ck(nm,c,d=''):
    if not c: fails.append(nm)
    print(('PASS ' if c else 'FAIL ')+nm+((' | '+str(d)) if d!='' else ''))
s=open(R14,'rb').read().decode('utf-8')
hs=[(m.start(),m.group(0)) for m in re.finditer(r'(?m)^## .*$',s)]
sizes={}
for i,(p,h) in enumerate(hs):
    m=re.findall(r'\d+\.(\d+)',h)
    if not m: continue
    num=int(m[0]); end=hs[i+1][0] if i+1<len(hs) else len(s)
    sizes[num]=len(s[p:end].encode('utf-8'))
for n in (367,368,369): ck(f'SIZE_{n}>0',sizes.get(n,0)>0,sizes.get(n))
srcb=open(CD,'rb').read()
sha_old=hashlib.sha256(srcb).hexdigest(); cr_old=srcb.count(b'\r')
src=srcb.decode('utf-8')
bak=f'{ROOT}/R17_LEAD_BASELINE/check_disc.py.r292_c16pin.bak'
with open(bak,'xb') as f: f.write(srcb)
ck('BAK xb',open(bak,'rb').read()==srcb)
for n in (367,368,369): ck(f'{n}尚未入表',not re.search(r'\n    %d:'%n,src))
i=src.index('C16_FLOORS = {'); j=src.index('\n}',i)
tbl=src[i:j]
new=''.join(f'\n    {n}: {sizes[n]//2},' for n in (367,368,369))
src2=src[:i]+tbl+new+src[j:]
m=re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]{64})'",src2)
ck('找到 sha 常量',m is not None)
ns={}; exec(compile(tbl+new+'\n}','<t>','exec'),ns)
T=ns['C16_FLOORS']
norm='\n'.join(f'{k}:{T[k]}' for k in sorted(T))
sha_new=hashlib.sha256(norm.encode()).hexdigest()
src3=src2[:m.start(1)]+sha_new+src2[m.end(1):]
ck('条目数 354->357',len(T)==357,len(T))
ck('floor==实测//2',all(T[n]==sizes[n]//2 for n in (367,368,369)),[(n,T[n],sizes[n]//2) for n in (367,368,369)])
ck('sha 变更',sha_new!=m.group(1),sha_new[:16])
with open(CD,'wb') as f: f.write(src3.encode())
back=open(CD,'rb').read()
ck('回读 CR 未变',back.count(b'\r')==cr_old,(back.count(b'\r'),cr_old))
ck('回读新 sha',sha_new.encode() in back)
ck('回读旧 sha 不在',m.group(1).encode() not in back)
print('check_disc.py sha',sha_old[:16],'->',hashlib.sha256(back).hexdigest()[:16])
print('SUMMARY fails=%d %s'%(len(fails),fails))
sys.exit(1 if fails else 0)
