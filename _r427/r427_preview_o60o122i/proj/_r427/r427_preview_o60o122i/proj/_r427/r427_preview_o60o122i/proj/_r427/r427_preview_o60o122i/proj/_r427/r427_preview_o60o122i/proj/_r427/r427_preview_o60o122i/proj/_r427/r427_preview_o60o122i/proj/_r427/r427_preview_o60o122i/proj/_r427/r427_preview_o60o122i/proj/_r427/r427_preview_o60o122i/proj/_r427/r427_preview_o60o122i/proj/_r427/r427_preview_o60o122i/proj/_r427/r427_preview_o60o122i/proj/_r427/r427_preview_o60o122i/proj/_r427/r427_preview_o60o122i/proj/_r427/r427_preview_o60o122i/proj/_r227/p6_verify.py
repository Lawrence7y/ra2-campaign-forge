# -*- coding: utf-8 -*-
"""R227 p6：收口四件套 + FACT 指针 + 门禁常量 + 断言总数 一次性验证。"""
import hashlib, re, os, subprocess, sys
ROOT='/home/t628/projects/ra2-campaign-forge'; TIER=ROOT+'/lead/next_re_20261117_r14'
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
for name,path,cr in (('R14',TIER+'/R14_COMMON.md',1081),('GOAL',ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md',337),
                     ('LOCK',ROOT+'/lead/LEAD_LOCK',137),('BOARD',TIER+'/STATUS_BOARD.md',0),
                     ('ARCH',TIER+'/BOARD_ARCHIVE.md',2952)):
    b=open(path,'rb').read(); ck('S1 %s CR=%d'%(name,cr),b.count(b'\r')==cr,b.count(b'\r'))
bb=open(TIER+'/STATUS_BOARD.md','rb').read()
ck('S2 BOARD 行数 <= 300',bb.count(b'\n')<=300,bb.count(b'\n'))
pt=open(TIER+'/FACT_INDEX_CURRENT.md',encoding='utf-8').read()
d=re.search(r'\| 版本目录 \| (R17_R131_FACTINDEX_V\d+) \|',pt).group(1)
sha=re.search(r'\| sha256 \| ([0-9a-f]{64}) \|',pt).group(1)
nb=int(re.search(r'\| 字节数 \| (\d+) \|',pt).group(1))
b=open(TIER+'/'+d+'/FACT_INDEX.tsv','rb').read()
ck('S3 指针目录 = V608',d=='R17_R131_FACTINDEX_V608',d)
ck('S4 sha 与现盘一致',hashlib.sha256(b).hexdigest()==sha)
ck('S5 字节数一致',len(b)==nb,(len(b),nb))
ck('S6 LEDGER CR=0',b.count(b'\r')==0)
ff=open(ROOT+'/_r160/facts_floors.py',encoding='utf-8').read()
ck('S7 facts_floors EXPECT_CUR -> V608','R17_R131_FACTINDEX_V608' in ff)
ck('S8 facts_floors CUR_SHA256 == 现盘',sha in ff)
ck('S9 facts_floors TOTAL_BYTES == %d'%nb,('TOTAL_BYTES = %d'%nb) in ff)
gr=open(ROOT+'/_r161/gate_runner.py',encoding='utf-8').read()
ck('S10 gate_runner LEDGER -> V608','R17_R131_FACTINDEX_V608' in gr)
cd=open(TIER+'/check_disc.py',encoding='utf-8').read()
m=re.search(r'C16_FLOORS = \{(.*?)\n\}',cd,re.S)
tbl={}
for ln in m.group(1).split('\n'):
    ln=ln.strip()
    if not ln: continue
    k,v=ln.split(':'); tbl[int(k)]=int(v.strip().rstrip(','))
sh=hashlib.sha256('\n'.join('%d:%d'%(k,tbl[k]) for k in sorted(tbl)).encode()).hexdigest()
pin=re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]{64})'",cd).group(1)
ck('S11 C16_FLOORS 227 节且 235 已钉',len(tbl)==227 and 235 in tbl,(len(tbl),235 in tbl))
ck('S12 C16 pin 自洽',sh==pin,(sh[:16],pin[:16]))
secs=[];cur=None;buf=[]
for l in open(TIER+'/R14_COMMON.md',encoding='utf-8').read().split('\n'):
    mm=re.match(r'^## (2\.(\d+))\b',l)
    if mm:
        if cur is not None: secs.append((cur,len('\n'.join(buf).encode())))
        cur=int(mm.group(2)); buf=[l]
    elif cur is not None: buf.append(l)
if cur is not None: secs.append((cur,len('\n'.join(buf).encode())))
dd=dict(secs)
ck('S13 C16 钉的 235 大小 == 实测',tbl[235]==dd[235],(tbl[235],dd[235]))
ck('S14 R14 末节 = 235',secs[-1][0]==235,secs[-1])
ck('S15 2.234 仍 >= 1000',dd[234]>=1000,dd[234])
ck('S16 GOAL 末节 = §1285',[l for l in open(ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md',encoding='utf-8').read().split('\n') if l.startswith('## §')][-1].startswith('## §1285'))
ck('S17 LEAD_LOCK 末段 = QZE',open(ROOT+'/lead/LEAD_LOCK',encoding='utf-8').read().rstrip().rsplit('\n## QZ',1)[1].startswith('E'))
ck('S18 BOARD 含第 227 轮','第 227 轮' in bb.decode())
ck('S19 R14 字节 == 2014456',os.path.getsize(TIER+'/R14_COMMON.md')==2014456,os.path.getsize(TIER+'/R14_COMMON.md'))
# 断言总数实测
tot=0; fail=0; parts=[]
for f in ('m20_suite.py','m29_suite2.py','m35_suite3.py','m33_dead.py','m37_audit_recheck.py'):
    p=subprocess.run([sys.executable,'_r227/'+f],capture_output=True,text=True,timeout=900,cwd=ROOT,encoding='utf-8',errors='replace')
    ms=re.findall(r'SUMMARY\w* PASS=(\d+) FAIL=(\d+)',p.stdout)
    if not ms:
        a=len(re.findall(r'^\s*PASS ',p.stdout,re.M)); bb2=len(re.findall(r'^\s*FAIL ',p.stdout,re.M))
        parts.append((f,a,bb2,'fallback-counted')); tot+=a; fail+=bb2
        if p.returncode!=0: fail+=1
        continue
    a,bb2=int(ms[-1][0]),int(ms[-1][1]); tot+=a; fail+=bb2; parts.append((f,a,bb2))
for x in parts: print('   ',x)
ck('S20 五套断言合计 FAIL==0',fail==0,parts)
ck('S21 断言总数 >= 80',tot>=80,tot)
print('[断言统计] total=%d fail=%d'%(tot,fail))
print('\nSUMMARY PASS=%d FAIL=%d'%(21-len(fails),len(fails)))
print('[SUCCESS]' if not fails else '[FAILS] %s'%fails)
