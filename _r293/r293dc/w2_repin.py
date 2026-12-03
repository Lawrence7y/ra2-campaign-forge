import os,hashlib,re
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=ROOT+'/lead/next_re_20261117_r14'
BASE=TIER+'/R17_LEAD_BASELINE'
TS='20261203T121500'
OLD='R17_R131_FACTINDEX_V655'; NEW='R17_R131_FACTINDEX_V656'
OLDSHA='fa278da9ed81ac006ea9ba722e1b7a186268e5e0ed4e81e3ca7eedd2650a270a'
NEWSHA='62fe21c2fde124e2f0cd5a039e5b72b0d3561d636f652af001324aeb203ccd1d'
OLDB='568459'; NEWB='570696'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
def wxbak(path,tag):
    src=open(path,'rb').read(); old=sha(path); assert src.count(b'\r')==0
    b=os.path.join(BASE,os.path.basename(path)+'.r293dc_'+tag+'_'+TS+'.bak')
    fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
    with os.fdopen(fd,'wb') as f: f.write(src)
    assert sha(b)==old
    return src,old
def patch(path,rules,tag):
    src,old=wxbak(path,tag)
    t=src.decode('utf-8')
    for pat,rep,cnt in rules:
        n=len(re.findall(pat,t,re.M)); assert n==cnt,'%s %r %d!=%d'%(path,pat,n,cnt)
        t=re.sub(pat,rep,t,flags=re.M)
    open(path,'wb').write(t.encode('utf-8'))
    back=open(path,'rb').read(); assert back.count(b'\r')==0
    print('  %-24s %s -> %s'%(os.path.basename(path),old[:8],sha(path)[:8]))
# facts_floors.py (at ROOT/_r160)
p=ROOT+'/_r160/facts_floors.py'
patch(p,[(re.escape(OLD),NEW,1),(re.escape(OLDSHA),NEWSHA,1),(r'^TOTAL_BYTES = '+OLDB+r'$','TOTAL_BYTES = '+NEWB,1)],'floors')
# gate_runner.py pins V654 -> V656
p=TIER+'/_r161/gate_runner.py'
patch(p,[(r'R17_R131_FACTINDEX_V654',NEW,1)],'runner')
# FACT_INDEX_CURRENT.md
p=TIER+'/FACT_INDEX_CURRENT.md'
src,old=wxbak(p,'pointer')
t=src.decode('utf-8')
for a,b in ((OLD,NEW),(OLDSHA,NEWSHA),(OLDB,NEWB)):
    n=t.count(a); assert n>=1,(a,n)
    t=t.replace(a,b)
# update declaration text: R291 -> R293DC append marker at start of the long declaration field
t=t.replace('| 声明轮次 | R291（','| 声明轮次 | R293（V656（F01 追加 R293DC 组：七个 MultiplayerGameMode Initializer 虚表字节-backed 且两两不同，F01 链再证；slot0/slot1 函数体结构同构、类特异常量与 callee 不同；子类 vptr 安装点不在 12 体内须另证）；历史：R291（',1)
assert NEW in t and NEWSHA in t and NEWB in t
open(p,'wb').write(t.encode('utf-8'))
back=open(p,'rb').read(); assert back.count(b'\r')==0
print('  pointer %s -> %s'%(old[:8],sha(p)[:8]))
print('REPIN DONE')
