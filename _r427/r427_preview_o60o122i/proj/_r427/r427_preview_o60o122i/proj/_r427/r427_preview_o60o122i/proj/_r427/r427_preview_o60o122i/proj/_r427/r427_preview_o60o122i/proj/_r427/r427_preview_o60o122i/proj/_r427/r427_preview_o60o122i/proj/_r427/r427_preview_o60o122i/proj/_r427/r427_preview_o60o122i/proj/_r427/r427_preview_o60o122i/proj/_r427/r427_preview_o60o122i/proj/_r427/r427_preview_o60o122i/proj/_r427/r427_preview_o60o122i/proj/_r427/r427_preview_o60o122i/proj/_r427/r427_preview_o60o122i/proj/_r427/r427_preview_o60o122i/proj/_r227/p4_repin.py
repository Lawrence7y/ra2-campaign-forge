# -*- coding: utf-8 -*-
"""R227 p4：FACT_INDEX 指针与门禁重钉（V607 -> V608）。先写目录（p3 已完成）后改指针。"""
import hashlib, os, ast, json
ROOT='/home/t628/projects/ra2-campaign-forge'; TIER=ROOT+'/lead/next_re_20261117_r14'; BASE=ROOT+'/R17_LEAD_BASELINE'
FF=ROOT+'/_r160/facts_floors.py'; GR=ROOT+'/_r161/gate_runner.py'
PT=TIER+'/FACT_INDEX_CURRENT.md'
NEWD='R17_R131_FACTINDEX_V608'; OLDD='R17_R131_FACTINDEX_V607'
TSV=TIER+'/'+NEWD+'/FACT_INDEX.tsv'
raw=open(TSV,'rb').read(); newsha=hashlib.sha256(raw).hexdigest()
OLDSHA='e1e464af306d930da8354068bafb6bf5c7d2f487f93091178c1bc36d088eca44'; OLDB=326951
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
def bak(path,tag):
    b=open(path,'rb').read()
    base='%s/%s.before_r227_%s'%(BASE,os.path.basename(path),tag)
    for i in range(10):
        dst=base+(('_%d'%i) if i else '')+'_20261129.bak'
        if os.path.exists(dst):
            if open(dst,'rb').read()==b: return b,dst
            continue
        fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        with os.fdopen(fd,'wb') as f: f.write(b)
        return b,dst
    raise SystemExit('bak exhausted')
print('新 V608 sha=%s bytes=%d'%(newsha,len(raw)))
ck('P1 V608 CR=0 且字节增长',raw.count(b'\r')==0 and len(raw)>OLDB,len(raw))
ck('P1b sha != V607',not newsha.startswith('e1e464af'))
ck('P1c V607 现盘未被动',len(open(TIER+'/'+OLDD+'/FACT_INDEX.tsv','rb').read())==OLDB)
src=open(FF,encoding='utf-8').read(); tree=ast.parse(src); G={}
for node in tree.body:
    if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
        nm=node.targets[0].id
        if nm in ('GRADES','FLOORS','EVID','EVIDB','LOST','ITEMS','UNIQ','LOST_ITEMS','LOST_UNIQ',
                  'CUR_SHA256','TOTAL_BYTES','MASTER_SHA256'):
            try: G[nm]=ast.literal_eval(node.value)
            except Exception as e: print('  skip',nm,e)
ck('P2 AST 取到 12 个常量',len(G)==12,sorted(G))
def canon_g(d): return '\n'.join("    '%s': '%s',"%(k,d[k]) for k in sorted(d))
def canon_f(d): return '\n'.join("    '%s': (%d, %d),"%(k,d[k][0],d[k][1]) for k in sorted(d))
def canon_e(d): return '\n'.join("    '%s': [%s],"%(k,', '.join("'%s'"%x for x in d[k])) for k in sorted(d))
def canon_l(d): return '\n'.join("    '%s': %d,"%(k,d[k]) for k in sorted(d))
def master_of(cur,tot):
    return hashlib.sha256(('\n'.join([cur,str(tot),canon_g(G['GRADES']),canon_f(G['FLOORS']),canon_e(G['EVID']),
        canon_l(G['EVIDB']),canon_l(G['LOST']),str(G['ITEMS']),str(G['UNIQ']),str(G['LOST_ITEMS']),str(G['LOST_UNIQ'])])).encode()).hexdigest()
m_new=master_of(newsha,len(raw)); m_old=master_of(OLDSHA,OLDB)
ck('P3 正控 用旧 CUR/TOTAL 复算 == 旧 MASTER',m_old==G['MASTER_SHA256'],(m_old[:16],G['MASTER_SHA256'][:16]))
ck('P4 新 MASTER != 旧 MASTER',m_new!=G['MASTER_SHA256'])
if fails: print('[ABORT-before-write]',fails); raise SystemExit(1)
def apply(path,tag,reps):
    b,dst=bak(path,tag); ck('P5 %s 备份独占创建'%tag,os.path.exists(dst),dst)
    s=b.decode()
    for old,new in reps:
        ck('P6 %s 旧值命中 1 次 : %s...'%(tag,old[:40]),s.count(old)==1,s.count(old))
        s=s.replace(old,new)
    open(path,'wb').write(s.encode())
    back=open(path,'rb').read().decode()
    for old,new in reps: ck('P7 %s 回读含新值'%tag,new in back)
    return s
apply(FF,'FF',[("EXPECT_CUR = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%OLDD,"EXPECT_CUR = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%NEWD),
               ("CUR_SHA256 = '%s'"%G['CUR_SHA256'],"CUR_SHA256 = '%s'"%newsha),
               ('TOTAL_BYTES = %d'%G['TOTAL_BYTES'],'TOTAL_BYTES = %d'%len(raw)),
               ("MASTER_SHA256 = '%s'"%G['MASTER_SHA256'],"MASTER_SHA256 = '%s'"%m_new)])
print('[FF] EXPECT_CUR / CUR_SHA256 / TOTAL_BYTES / MASTER_SHA256 已重钉 -> V608')
apply(GR,'GR',[("LEDGER = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%OLDD,"LEDGER = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%NEWD)])
print('[GR] LEDGER -> V608')
apply(PT,'PT',[(OLDD,NEWD),(OLDSHA,newsha),('| 字节数 | %d |'%OLDB,'| 字节数 | %d |'%len(raw)),
               ('| 声明轮次 | R226（V607） |','| 声明轮次 | R227（V608） |'),
               ('| 声明依据 |','| 声明依据 | **R227 再升 V608**（obj+0xf2/+0xf3 闭合为 VQHD 头 +0x0A/+0x0B：12 条字段搬移的源集合只含 hdr+0x00/0x04/0x06/0x08/0x0c/0x20，故 0xf2/0xf3 永久保持文件原值；槽对键 (f2<<8)|f3 判 0x402/0x404 = (BlockW,BlockH) 二元组，同函数 word[+0xee]/word[+0xf0] 除得宏块网格；0x7c301c 因单栈参 arg1 bit1 恒 0 而静态不可达；0x408095 经基址对齐流证实为真指令起点即 R226 判错；0x7bf190 体内零 call 0x7be940 订正 R226），区间改为 **530..608**；')])
print('[PT] 指针 -> V608')
pt=open(PT,'rb').read().decode()
ck('P8 指针目录 = V608',NEWD in pt)
ck('P9 指针 sha 一致',newsha in pt)
ck('P10 指针字节数一致','| 字节数 | %d |'%len(raw) in pt)
json.dump(dict(newsha=newsha,bytes=len(raw),master=m_new,old_master=G['MASTER_SHA256']),open(ROOT+'/_r227/p4.json','w'),indent=1)
print('[OK] new_master=%s'%m_new[:16])
print('[SUMMARY] fails=%s'%(fails if fails else 'NONE'))
