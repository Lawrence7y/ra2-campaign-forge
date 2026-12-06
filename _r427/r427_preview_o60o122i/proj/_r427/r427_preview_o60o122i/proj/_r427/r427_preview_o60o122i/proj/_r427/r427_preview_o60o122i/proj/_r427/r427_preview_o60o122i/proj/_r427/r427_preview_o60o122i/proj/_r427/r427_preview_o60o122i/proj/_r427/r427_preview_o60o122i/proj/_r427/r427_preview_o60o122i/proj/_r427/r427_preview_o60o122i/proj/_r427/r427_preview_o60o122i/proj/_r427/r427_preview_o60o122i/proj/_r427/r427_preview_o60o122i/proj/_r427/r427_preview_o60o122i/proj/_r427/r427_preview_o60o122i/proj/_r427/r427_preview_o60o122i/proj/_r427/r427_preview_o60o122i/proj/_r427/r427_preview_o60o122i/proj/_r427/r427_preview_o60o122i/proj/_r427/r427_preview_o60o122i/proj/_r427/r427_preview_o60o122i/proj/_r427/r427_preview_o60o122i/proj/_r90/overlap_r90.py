# -*- coding: utf-8 -*-
"""R90: 轮次是否重叠 —— 用两组独立文件（_cards 卡 mtime vs 看板快照 mtime+内容）测。"""
import os,re,glob,io,json,datetime,sys
R14=os.path.dirname(os.path.abspath(__file__)); R14=os.path.join(os.path.dirname(R14),'lead','next_re_20261117_r14')
BASE=os.path.join(R14,'R17_LEAD_BASELINE')
def mt(p): return datetime.datetime.fromtimestamp(os.path.getmtime(p)).replace(microsecond=0)
# 1) 快照：文件名轮次 + 写入时刻 + 内容里最大的「第 N 轮」标题
hdr=re.compile(r'^>?\s*(?:\U0001F4E6\s*)?##\s*.*?第\s*(\d+)\s*轮', re.M)
snaps={}
for p in glob.glob(os.path.join(BASE,'STATUS_BOARD.before_r*.md')):
    m=re.match(r'STATUS_BOARD\.before_r(\d+)(?:_(\d{6}))?\.md$', os.path.basename(p))
    if not m: continue
    N=int(m.group(1)); t=io.open(p,'rb').read().decode('utf-8','replace')
    hs=[int(x) for x in hdr.findall(t)]
    snaps.setdefault(N,[]).append((mt(p), max(hs) if hs else None, os.path.basename(p)))
# 2) 卡：文件名里的轮次 + 写入时刻（只看 R\\d+- 前缀的卡）
cards={}
for p in glob.glob(os.path.join(R14,'_cards','*.md')):
    b=os.path.basename(p); m=re.match(r'R(\d{1,3})[-_]', b)
    if not m: continue
    cards.setdefault(int(m.group(1)),[]).append((mt(p), b))
out=[]
for N in sorted(snaps):
    first=min(snaps[N])
    out.append({'round':N,'snap_at':first[0].isoformat(),'max_hdr_in_snap':first[1],'snap':first[2],
                'cards':len(cards.get(N,[])),
                'first_card_at':min(cards[N])[0].isoformat() if cards.get(N) else None,
                'max_hdr_eq_N_minus_1': first[1]==N-1})
json.dump(out, open('/home/t628/projects/ra2-campaign-forge/_r90/snaps_r90.json','w'), ensure_ascii=False, indent=1)
# 主结论 1：before_rN 的内容最大轮次 == N-1 ?
eq=[o for o in out if o['max_hdr_in_snap'] is not None]
ok=[o for o in eq if o['max_hdr_eq_N_minus_1']]
bad=[o for o in eq if not o['max_hdr_eq_N_minus_1']]
print('snapshots with parseable headers: %d ; max_hdr==N-1: %d ; else: %d'%(len(eq),len(ok),len(bad)))
print('exceptions:', [(o['round'],o['max_hdr_in_snap']) for o in bad])
# 主结论 2：第 N 轮的第一张卡是否早于 before_rN 的写入时刻（=上一轮尚未结账就开了下一轮）
ov=[]
for o in out:
    if o['first_card_at'] is None: continue
    fc=datetime.datetime.fromisoformat(o['first_card_at']); st=datetime.datetime.fromisoformat(o['snap_at'])
    if fc < st: ov.append((o['round'], o['first_card_at'], o['snap_at'], (st-fc).total_seconds()))
print('rounds whose first card predates before_rN snapshot: %d'%len(ov))
for r in ov: print('  R%02d card=%s < snap=%s  early by %.0fs'%r)
json.dump(ov, open('/home/t628/projects/ra2-campaign-forge/_r90/overlap_r90.json','w'), ensure_ascii=False, indent=1)
