import os,hashlib,re
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
P=F=0
def chk(n,c,e=""):
    global P,F
    if c: P+=1; print("PASS %s %s"%(n,e))
    else: F+=1; print("FAIL %s %s"%(n,e))
R14='lead/next_re_20261117_r14/R14_COMMON.md'
LED='lead/GOAL_THREE_TARGETS_20261018.md'
LCK='lead/LEAD_LOCK'
BRD='lead/next_re_20261117_r14/STATUS_BOARD.md'
spec=[(R14,1081,'## 2.360'),(LED,337,'## §1413'),(LCK,137,'=== SEGMENT SP · R292'),(BRD,0,'## R292（2026-12-02）')]
for p,cr,marker in spec:
    d=open(p,'rb').read()
    chk("%s cr"%os.path.basename(p), d.count(b'\r')==cr, "cr=%d want %d"%(d.count(b'\r'),cr))
    chk("%s marker"%os.path.basename(p), marker.encode() in d, marker)
    chk("%s lf"%os.path.basename(p), d.count(b'\n')>0, "lf=%d"%d.count(b'\n'))
chk("board_le_300", open(BRD,'rb').read().count(b'\n')<=300, "lf=%d"%open(BRD,'rb').read().count(b'\n'))
print()
# FACT_INDEX pin consistency
import subprocess
ND='lead/next_re_20261117_r14/R17_R131_FACTINDEX_V651/FACT_INDEX.tsv'
NS=sha(ND); NB=os.path.getsize(ND)
chk("fact_sha", NS=='08093277a9015ddb143d0fe0ae839e52c128ac654962a49336befb0c212d242a', NS[:16])
chk("fact_bytes", NB==552522, str(NB))
t=open('_r160/facts_floors.py').read()
chk("floors_dir", 'R17_R131_FACTINDEX_V651' in t)
chk("floors_sha", NS in t)
chk("floors_bytes", 'TOTAL_BYTES = %d'%NB in t)
chk("floors_master", '0454c11d654cc8a10bfe4e1ecdf9d15fec2fb2171ddc3fcece3baf16f6c92b3e' in t)
t=open('_r161/gate_runner.py').read()
chk("runner_dir", 'R17_R131_FACTINDEX_V651' in t)
t=open('lead/next_re_20261117_r14/FACT_INDEX_CURRENT.md').read()
chk("pointer_dir", t.count('R17_R131_FACTINDEX_V651')==2)
chk("pointer_sha", NS in t)
chk("pointer_bytes", str(NB) in t)
print()
for cmd,lab in ((['python3','_r160/facts_floors.py'],'facts_floors'),
                (['python3','lead/next_re_20261117_r14/check_disc.py'],'check_disc'),
                (['python3','_r161/gate_runner.py'],'gate_runner')):
    r=subprocess.run(cmd,capture_output=True,text=True,cwd='.')
    chk("%s_exit0"%lab, r.returncode==0, "exit=%d"%r.returncode)
print()
# evidence artifacts
for p in ('_r292/EVIDENCE_R292.md','_r292/A_REPORT.md','_r292/B_REPORT.md','_r292/C_AUDIT.md'):
    chk("exists %s"%p, os.path.exists(p), "%d B"%os.path.getsize(p))
    d=open(p,encoding='utf-8').read()
    chk("no_backtick %s"%os.path.basename(p), '`' not in d.split('\n')[0], "首行无反引号")
print("\nRESULT %d PASS / %d FAIL"%(P,F))
