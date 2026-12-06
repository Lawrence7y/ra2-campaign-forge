# -*- coding: utf-8 -*-
"""R226 p4：FACT_INDEX 指针与门禁重钉（V606 -> V607）。先写目录（p3 已完成）后改指针。"""
import hashlib, os, ast, json
ROOT='/home/t628/projects/ra2-campaign-forge'; TIER=ROOT+'/lead/next_re_20261117_r14'; BASE=ROOT+'/R17_LEAD_BASELINE'
FF=ROOT+'/_r160/facts_floors.py'; GR=ROOT+'/_r161/gate_runner.py'
PT=TIER+'/FACT_INDEX_CURRENT.md'
NEWD='R17_R131_FACTINDEX_V607'; OLDD='R17_R131_FACTINDEX_V606'
TSV=TIER+'/'+NEWD+'/FACT_INDEX.tsv'
raw=open(TSV,'rb').read(); newsha=hashlib.sha256(raw).hexdigest()
OLDSHA='62d9133a54081fc3512afee1638b48551adc83dfa577ef00ef5ddd3bb11c1308'; OLDB=320076
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
def bak(path,tag):
    b=open(path,'rb').read()
    base='%s/%s.before_r226_%s'%(BASE,os.path.basename(path),tag)
    for i in range(10):
        dst=base+(('_%d'%i) if i else '')+'_20261129.bak'
        if os.path.exists(dst):
            if open(dst,'rb').read()==b: return b,dst
            continue
        fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        with os.fdopen(fd,'wb') as f: f.write(b)
        return b,dst
    raise SystemExit('bak exhausted')
print('新 V607 sha=%s bytes=%d'%(newsha,len(raw)))
ck('P1 V607 CR=0 且字节增长',raw.count(b'\r')==0 and len(raw)>OLDB,len(raw))
ck('P1b sha != V606',not newsha.startswith('62d9133a'))
ck('P1c V606 现盘未被动（先写目录不改旧）',len(open(TIER+'/'+OLDD+'/FACT_INDEX.tsv','rb').read())==OLDB)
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
        ck('P6 %s 旧值命中 1 次 : %s…'%(tag,old[:40]),s.count(old)==1,s.count(old))
        s=s.replace(old,new)
    open(path,'wb').write(s.encode())
    back=open(path,'rb').read().decode()
    for old,new in reps: ck('P7 %s 回读含新值'%tag,new in back)
    return s
apply(FF,'FF',[("EXPECT_CUR = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%OLDD,"EXPECT_CUR = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%NEWD),
               ("CUR_SHA256 = '%s'"%G['CUR_SHA256'],"CUR_SHA256 = '%s'"%newsha),
               ('TOTAL_BYTES = %d'%G['TOTAL_BYTES'],'TOTAL_BYTES = %d'%len(raw)),
               ("MASTER_SHA256 = '%s'"%G['MASTER_SHA256'],"MASTER_SHA256 = '%s'"%m_new)])
print('[FF] EXPECT_CUR / CUR_SHA256 / TOTAL_BYTES / MASTER_SHA256 已重钉 -> V607')
apply(GR,'GR',[("LEDGER = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%OLDD,"LEDGER = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%NEWD)])
print('[GR] LEDGER -> V607')
apply(PT,'PT',[(OLDD,NEWD),(OLDSHA,newsha),('| 字节数 | %d |'%OLDB,'| 字节数 | %d |'%len(raw)),
               ('| 声明轮次 | R225（V606） |','| 声明轮次 | R226（V607） |'),
               ('| 声明依据 |','| 声明依据 | **R226 再升 V607**（消费者真实入口定位：`0x7c2cfa`/`0x7c3746` 实为 NOP 填充、真入口 `0x7c2d00`(962 B)/`0x7c3750`(真实 208 B)；`0x7c2590` 定性为 VQA 容器工厂、对象大小 0x7dc、零填长度 = 分配长度；this 来自容器 `obj+0x200`、其唯一写者 0x75ea39/0x75eca4 同对象写 vftable 0x7f6bf4；`0x7c3710` 三字节取值器把 `0x108` 暴露给两个消费者并与 1/4 比较），区间改为 **530..607**；')])
print('[PT] 指针 -> V607')
pt=open(PT,'rb').read().decode()
ck('P8 指针目录 = V607',NEWD in pt)
ck('P9 指针 sha 一致',newsha in pt)
ck('P10 指针字节数一致','| 字节数 | %d |'%len(raw) in pt)
json.dump(dict(newsha=newsha,bytes=len(raw),master=m_new,old_master=G['MASTER_SHA256']),open(ROOT+'/_r226/p4.json','w'),indent=1)
print('[OK] new_master=%s'%m_new[:16])
print('[SUMMARY] fails=%s'%(fails if fails else 'NONE'))
