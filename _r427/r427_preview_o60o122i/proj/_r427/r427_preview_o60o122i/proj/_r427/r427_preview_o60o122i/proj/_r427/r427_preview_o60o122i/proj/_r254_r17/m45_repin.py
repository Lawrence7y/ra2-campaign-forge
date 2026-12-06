# -*- coding: utf-8 -*-
"""R254: re-pin facts_floors / gate_runner / FACT_INDEX_CURRENT -> V625 (pointer moved last)."""
import os, hashlib, ast, json, re
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=ROOT+'/lead/next_re_20261117_r14'
BASE=ROOT+'/R17_LEAD_BASELINE'
FF=ROOT+'/_r160/facts_floors.py'; GR=ROOT+'/_r161/gate_runner.py'; PT=TIER+'/FACT_INDEX_CURRENT.md'
OLDD='R17_R131_FACTINDEX_V624'; NEWD='R17_R131_FACTINDEX_V625'
NEWTSV=TIER+'/'+NEWD+'/FACT_INDEX.tsv'
raw=open(NEWTSV,'rb').read(); newsha=hashlib.sha256(raw).hexdigest()
fails=[]
def ck(n,c,d=''):
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
    if not c: fails.append(n)
def bak(path,tag):
    b=open(path,'rb').read()
    base='%s/%s.before_r254_%s'%(BASE,os.path.basename(path),tag)
    for i in range(20):
        dst=base+(('_%d'%i) if i else '')+'.bak'
        if os.path.exists(dst):
            if open(dst,'rb').read()==b: return b
            continue
        fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        with os.fdopen(fd,'wb') as f: f.write(b)
        return b
    raise SystemExit('bak exhausted '+tag)
txt=raw.decode('utf-8'); lines=txt.split('\n')
data=[l.split('\t') for l in lines[1:] if l.strip()]
ck('P0 rows=61', len(data)==61, len(data))
row={r[0]:r for r in data}; f58=row['F58']
ck('P0b F58 5 cols', len(f58)==5, len(f58))
src=open(FF,encoding='utf-8').read()
tree=ast.parse(src); G={}
for node in tree.body:
    if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
        nm=node.targets[0].id
        if nm in ('GRADES','FLOORS','EVID','EVIDB','LOST','ITEMS','UNIQ','LOST_ITEMS','LOST_UNIQ',
                  'CUR_SHA256','TOTAL_BYTES','MASTER_SHA256'):
            try: G[nm]=ast.literal_eval(node.value)
            except Exception as e: print('  skip',nm,e)
ck('P1 AST 12 consts', len(G)==12, len(G))
canon_g=lambda d:'\n'.join("    '%s': '%s',"%(k,d[k]) for k in sorted(d))
canon_f=lambda d:'\n'.join("    '%s': (%d, %d),"%(k,d[k][0],d[k][1]) for k in sorted(d))
canon_e=lambda d:'\n'.join("    '%s': [%s],"%(k,', '.join("'%s'"%x for x in d[k])) for k in sorted(d))
canon_eb=lambda d:'\n'.join("    '%s': %d,"%(k,d[k]) for k in sorted(d))
canon_l=lambda d:'\n'.join("    '%s': %d,"%(k,d[k]) for k in sorted(d))
def master_of(cur,tot,gr,fl,ev,eb,lo,it,un,li,lu):
    return hashlib.sha256(('\n'.join([cur,str(tot),canon_g(gr),canon_f(fl),canon_e(ev),
        canon_eb(eb),canon_l(lo),str(it),str(un),str(li),str(lu)])).encode()).hexdigest()
m_old=master_of(G['CUR_SHA256'],G['TOTAL_BYTES'],G['GRADES'],G['FLOORS'],G['EVID'],G['EVIDB'],
                G['LOST'],G['ITEMS'],G['UNIQ'],G['LOST_ITEMS'],G['LOST_UNIQ'])
ck('P2 positive control: old consts reproduce pinned MASTER', m_old==G['MASTER_SHA256'],
   (m_old[:16],G['MASTER_SHA256'][:16]))
def strip_note(s):
    s=s.strip()
    if s.endswith(')'):
        d=0
        for i in range(len(s)-1,-1,-1):
            if s[i]==')': d+=1
            elif s[i]=='(':
                d-=1
                if d==0: return s[:i].strip()
    return s
def resolvable(p):
    for c in (p,'lead/'+p,TIER+'/'+p):
        if os.path.exists(os.path.join(ROOT,c)): return True
    return False
new_evid=[strip_note(x).replace('\\','/').strip() for x in f58[3].split(';') if x.strip()]
old_evid=G['EVID'].get('F58',[])
PINNED='F58' in G['EVID']
ck('P3 EVID prefix preserved', (not PINNED) or new_evid[:len(old_evid)]==old_evid, (PINNED,len(old_evid)))
lost=[p for p in new_evid if not resolvable(p)]
ck('P4 every new evidence path resolvable', not lost, lost[:5])
NEWFLOOR=(len(f58[1].encode()),len(f58[4].encode()))
ck('P5 new floors >= old', NEWFLOOR[0]>=G['FLOORS']['F58'][0] and NEWFLOOR[1]>=G['FLOORS']['F58'][1], NEWFLOOR)
NEWEVIDB=len(f58[3].encode())
items=[]
for r in data:
    fid=r[0]
    ev = new_evid if fid=='F58' else G['EVID'].get(fid)
    if ev is None: continue
    items.extend((fid,p) for p in ev)
exp_items=G['ITEMS']+(len(new_evid)-len(old_evid))
ck('P6 item count grows only by F58 delta', len(items)==exp_items, (len(items),G['ITEMS'],len(new_evid)-len(old_evid)))
old_uniq=set(p for r in data if r[0]!='F58' for p in G['EVID'].get(r[0],[]))
exp_uniq=len(old_uniq|set(new_evid))
uniq=set(p for _,p in items)
ck('P6b uniq recomputed', len(uniq)==exp_uniq, (len(uniq),exp_uniq))
lostall=[p for _,p in items if not resolvable(p)]
lostc={}
for p in lostall: lostc[p]=lostc.get(p,0)+1
ck('P7 lost multiset unchanged', lostc==(G['LOST'] if isinstance(G['LOST'],dict) else {}),
   (len(lostc),len(G['LOST'])))
GR2=dict(G['GRADES']); FL2=dict(G['FLOORS']); FL2['F58']=NEWFLOOR
EV2=dict(G['EVID']); EV2['F58']=new_evid
EB2=dict(G['EVIDB']); EB2['F58']=NEWEVIDB
m_new=master_of(newsha,len(raw),GR2,FL2,EV2,EB2,G['LOST'],len(items),len(uniq),G['LOST_ITEMS'],G['LOST_UNIQ'])
ck('P8 new MASTER differs', m_new!=G['MASTER_SHA256'], m_new[:16])
print('newsha=%s bytes=%d ITEMS=%d UNIQ=%d F58floor=%r EVIDB58=%d lost=%d'%(
    newsha,len(raw),len(items),len(uniq),NEWFLOOR,NEWEVIDB,len(lostc)))
if fails:
    print('[ABORT-before-write]',fails); raise SystemExit(1)
def repl_block(text,name,canon_body):
    pat=re.compile(r"%s = \{\n.*?\n\}\n"%name, re.S)
    m=pat.search(text); assert m, name
    return text[:m.start()]+"%s = {\n%s\n}\n"%(name,canon_body)+text[m.end():]
b=bak(FF,'FF'); s=b.decode()
s=s.replace("EXPECT_CUR = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%OLDD,
            "EXPECT_CUR = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%NEWD)
ck('P9 EXPECT_CUR replaced', NEWD in s)
s=repl_block(s,'FLOORS',canon_f(FL2))
s=repl_block(s,'EVID',lambda:None) if False else repl_block(s,'EVID',canon_e(EV2))
s=repl_block(s,'EVIDB',canon_eb(EB2))
s=s.replace("ITEMS = %d"%G['ITEMS'],"ITEMS = %d"%len(items))
s=s.replace("UNIQ = %d"%G['UNIQ'],"UNIQ = %d"%len(uniq))
s=s.replace("CUR_SHA256 = '%s'"%G['CUR_SHA256'],"CUR_SHA256 = '%s'"%newsha)
s=s.replace("TOTAL_BYTES = %d"%G['TOTAL_BYTES'],"TOTAL_BYTES = %d"%len(raw))
s=s.replace("MASTER_SHA256 = '%s'"%G['MASTER_SHA256'],"MASTER_SHA256 = '%s'"%m_new)
open(FF,'wb').write(s.encode())
print('[FF] FLOORS/EVID/EVIDB/ITEMS/UNIQ/sha/bytes/MASTER/EXPECT_CUR -> V625')
b=bak(GR,'GR'); s2=b.decode()
old="LEDGER = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%OLDD
ck('P10 gate_runner LEDGER hit once', s2.count(old)==1, s2.count(old))
s2=s2.replace(old,"LEDGER = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%NEWD)
open(GR,'wb').write(s2.encode()); print('[GR] LEDGER -> V625')
b=bak(PT,'PT'); t=b.decode()
ck('P11 pointer names old dir', t.count(OLDD)>=1, t.count(OLDD))
t=t.replace(OLDD,NEWD)
t=t.replace(G['CUR_SHA256'],newsha)
t=t.replace('| 字节数 | %d |'%G['TOTAL_BYTES'],'| 字节数 | %d |'%len(raw))
t=t.replace('| 声明轮次 | R253（V624','| 声明轮次 | R254（V625（F58 追加 R254 RTTI 完整性与 COL+4=voff 组）；历史：R253（V624')
t=t.replace('| 声明依据 |','| 声明依据 | **R254 升 V625**（COL 指针扫法独立重推 1214 个 vtable、与 lawA 对称差 0；'
  'TD 全在 .data，限 .rdata 则 0 张可命名；954 类名 = 954 张 voff==0 主表、260 张 voff!=0 次级表、每组恰 1 张主表（打乱后 691/954）；'
  'COL+4=voff 有 ctor 字节链直证；存点 3737/4394 直接命中、29 条内部指针、341 条绝对形，nz 子集 98.52%，打乱 51.79%、+4 位移 1.00%；'
  '979/1214 终止位即下一 COL，+1 后掉到 7；260 张次级表只 36 种内容、4 个元组覆盖 228 张；'
  '.rdata 内 702 个未覆盖 .text 指针全部归因 IAT 336 + ASCII 36 + 非 RTTI 函数表 330），区间改为 **530..625**；',1)
open(PT,'wb').write(t.encode())
r=open(PT,'rb').read()
ck('P12 pointer CR/LF and content', NEWD.encode() in r and newsha.encode() in r)
json.dump(dict(newsha=newsha,bytes=len(raw),master=m_new,items=len(items),uniq=len(uniq),
  f58=NEWFLOOR,evidb58=NEWEVIDB,added_evid=len(new_evid)-len(old_evid),lost=len(lostc)),
  open(ROOT+'/_r254_r17/m/repin.json','w'),indent=1)
print('[OK] re-pin complete')
