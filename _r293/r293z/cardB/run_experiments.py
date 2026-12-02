# -*- coding: utf-8 -*-
"""R293Z-CardB 沙箱实验：C20 正反控 + R128/R129 自然触发；全部在 tmp/sb_final 副本上。"""
import os,io,shutil,subprocess,hashlib,json
ROOT=os.path.abspath(os.path.join(os.path.dirname(__file__),'..','..','..'))
TMP=os.path.join(os.path.dirname(__file__),'tmp')
SB=os.path.join(TMP,'sb_final')
GATE=os.path.join(SB,'lead/next_re_20261117_r14/check_disc.py')
R14=os.path.join(SB,'lead/next_re_20261117_r14')
def run(label):
    p=subprocess.run(['python3',GATE],cwd=SB,capture_output=True,text=True)
    fs=[l.strip() for l in (p.stdout+p.stderr).splitlines() if l.lstrip().startswith('FAIL ')]
    r={'label':label,'exit':p.returncode,'fail_lines':fs}
    print(label,'exit',p.returncode,'fails',len(fs))
    for f in fs: print('  ',f[:160])
    return r
if __name__=='__main__':
    r=[]
    r.append(run('baseline'))
    # R128: 产物插入自述行
    p3=os.path.join(R14,'R17_R61_FACTINDEX_V58/anchor_check.txt')
    b=open(p3,encoding='utf-8').read()
    open(p3,'w',encoding='utf-8').write('DISC_RECHECK discipline=3 at=2026-12-03T00:00:00+08:00\n'+b)
    r.append(run('R128_selfdesc'))
    open(p3,'w',encoding='utf-8').write(b)
    # R129 grepcount / rows / missing
    p15=os.path.join(R14,'_r38/settle_iat.py'); b15=open(p15,encoding='utf-8').read()
    open(p15,'w',encoding='utf-8').write(b15.replace('所在节分布','所在节分XXX'))
    r.append(run('R129_grepcount')); open(p15,'w',encoding='utf-8').write(b15)
    p22=os.path.join(R14,'R17_R84_T1_NARRATIVE/should_exclude.tsv'); b22=open(p22,encoding='utf-8',newline='').read()
    open(p22,'w',encoding='utf-8',newline='').write(''.join(b22.splitlines(keepends=True)[:-1]))
    r.append(run('R129_rows')); open(p22,'w',encoding='utf-8',newline='').write(b22)
    os.remove(p3); r.append(run('R129_missing')); open(p3,'w',encoding='utf-8').write(b)
    json.dump(r,open(os.path.join(TMP,'experiment_results.json'),'w'),ensure_ascii=False,indent=2)
