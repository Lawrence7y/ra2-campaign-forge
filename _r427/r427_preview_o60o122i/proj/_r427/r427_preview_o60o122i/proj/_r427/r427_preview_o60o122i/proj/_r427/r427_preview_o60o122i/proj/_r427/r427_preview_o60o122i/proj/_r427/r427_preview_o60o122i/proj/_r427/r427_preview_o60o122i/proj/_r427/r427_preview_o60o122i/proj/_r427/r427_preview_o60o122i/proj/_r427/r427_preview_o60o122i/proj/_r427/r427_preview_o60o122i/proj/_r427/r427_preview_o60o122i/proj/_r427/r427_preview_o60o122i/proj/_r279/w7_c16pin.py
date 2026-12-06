# -*- coding: utf-8 -*-
"""R279: 把 C16 补钉节 323（2.323 实测字节，下界取半），并重算 C16_FLOORS_SHA256。"""
import os,re,hashlib,time,sys
ROOT='/home/t628/projects/ra2-campaign-forge'
CD=ROOT+'/lead/next_re_20261117_r14/check_disc.py'
BASE=ROOT+'/R17_LEAD_BASELINE'
T=ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md'
fails=[]
def ck(n,c,d=''):
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
    if not c: fails.append(n)
b=open(T,'rb').read(); t=b.decode('utf-8')
i=t.index('## 2.323')
sec=t[i:]
size=len(sec.encode('utf-8'))
print('2.323 measured bytes=%d'%size)
ck('C0 size 合理',size>2000,size)
src=open(CD,encoding='utf-8').read()
m=re.search(r'^C16_FLOORS = \{\n(.*?)^\}',src,re.M|re.S)
ck('C1 找到 C16_FLOORS 表',m is not None)
body=m.group(1)
ck('C2 表中无 323',not re.search(r'^\s*323:',body,re.M))
ck('C3 表中有 322',re.search(r'^\s*322:',body,re.M) is not None)
floor=size//2
oldsha=re.search(r"^C16_FLOORS_SHA256 = '([0-9a-f]{64})'",src,re.M).group(1)
oldmap=dict((int(a),int(v)) for a,v in re.findall(r'^\s*(\d+): (\d+),',body,re.M))
ck('C3b 旧表项数 310',len(oldmap)==310,len(oldmap))
ck('C3c 正控：旧表复算 sha == 旧钉值',
   hashlib.sha256('\n'.join('%d:%d'%(k,oldmap[k]) for k in sorted(oldmap)).encode()).hexdigest()==oldsha,
   oldsha[:16])
if fails: print('[ABORT]',fails); sys.exit(1)
dst='%s/%s.before_r279_c16pin_%s.bak'%(BASE,os.path.basename(CD),time.strftime('%Y%m%d_%H%M%S'))
fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(open(CD,'rb').read())
ck('C4 备份独占创建',os.path.exists(dst),dst)
anchor='    322: %d,\n'%oldmap[322]
ck('C5 锚点 322 行命中 1 次',body.count(anchor)==1,body.count(anchor))
newbody=body.replace(anchor,anchor+'    323: %d,\n'%floor)
ck('C6 插入命中 1 次',newbody.count('323:')==1 and newbody!=body)
newmap=dict(oldmap); newmap[323]=floor
ck('C7 新表项数 311',len(newmap)==311,len(newmap))
newsha=hashlib.sha256('\n'.join('%d:%d'%(k,newmap[k]) for k in sorted(newmap)).encode()).hexdigest()
ck('C8 新 sha != 旧 sha',newsha!=oldsha,(oldsha[:16],newsha[:16]))
nsrc=src.replace(body,newbody)
ck('C9 表体替换命中 1 次',nsrc!=src)
nsrc=nsrc.replace("C16_FLOORS_SHA256 = '%s'"%oldsha,"C16_FLOORS_SHA256 = '%s'"%newsha)
ck('C10 新 sha 已写入',"C16_FLOORS_SHA256 = '%s'"%newsha in nsrc)
open(CD,'wb').write(nsrc.encode('utf-8'))
chk=open(CD,encoding='utf-8').read()
ck('C11 回读含 323 与新 sha','    323: %d,'%floor in chk and newsha in chk)
print('floor=%d newsha=%s'%(floor,newsha))
print('FAILS',fails)
sys.exit(1 if fails else 0)
