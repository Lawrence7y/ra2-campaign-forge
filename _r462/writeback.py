#!/usr/bin/env python3
"""R462 four-piece writeback with wx backups, SHA/CR assertions, board archive, C16 repin, gate."""
from pathlib import Path
import hashlib, re, subprocess, sys, time, os
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
D=ROOT/'lead/next_re_20261117_r14'
BK=ROOT/'R17_LEAD_BASELINE'
TS=time.strftime('%Y%m%dT%H%M%S')

def sha(b):return hashlib.sha256(b).hexdigest()
def crlf(b):return (b.count(b'\r'),b.count(b'\n'))

# pre-write expected SHAs measured this round
EXPECT={
 'R14_COMMON.md':'c9d7b1c31e99c17d13b0176476dc8b1cd5ef7b1b779d9dee57045dc9cc7298ae',
 'STATUS_BOARD.md':'a93b97eb510f05bc9c76de83d6e10cd1cc5d83c97d2671ab096ef0c1f62d4014',
 'BOARD_ARCHIVE.md':'e1f58bb0e5c007a41dbc442774cebe6768a303d60818e556d8269b182b1ed2d1',
 'check_disc.py':'6d2bc9124bb98bf877ce137e3c94585c416108e4cb701c385bd557fb90b9a69d',
 'GOAL_THREE_TARGETS_20261018.md':'6439ca8b72cde0ae9011ac6856408875b40ca8384b109e98427a6fb6518059b3',
 'LEAD_LOCK':'b7d74495bb50318a1c96ee02b37456a5d6d08ce1428706deb9128717f7952881',
}
EXPECT_CR={'R14_COMMON.md':1081,'STATUS_BOARD.md':0,'BOARD_ARCHIVE.md':2952,
           'check_disc.py':0,'GOAL_THREE_TARGETS_20261018.md':337,'LEAD_LOCK':137}

def wx_backup(path,tag):
    old=path.read_bytes()
    assert sha(old)==EXPECT[path.name],(path.name,'pre-sha',sha(old))
    assert old.count(b'\r')==EXPECT_CR[path.name],(path.name,'pre-cr',crlf(old))
    bp=BK/(path.name+f'.R462_{tag}_{TS}.wx.bak')
    with open(bp,'xb') as f:f.write(old)
    assert bp.read_bytes()==old
    return bp,old

def atomic_write(path,newdata):
    tmp=path.with_suffix(path.suffix+'.r462tmp')
    with open(tmp,'wb') as f:f.write(newdata);f.flush();os.fsync(f.fileno())
    os.replace(tmp,path)
    rb=path.read_bytes();assert rb==newdata,(path.name,'readback')
    return sha(rb)

# ---- STEP 1: board archive (264 lines -> remove earliest 2 sections R408/R409) ----
SB=D/'STATUS_BOARD.md'; BA=D/'BOARD_ARCHIVE.md'
_,sb=wx_backup(SB,'ARCHIVE_BOARD')
_,ba=wx_backup(BA,'ARCHIVE_TARGET')
lines=sb.decode('utf8').splitlines(keepends=True)
assert sb.count(b'\n')==264
end=next(i for i,l in enumerate(lines) if l.startswith('## R410'))
move=''.join(lines[:end]); rest=''.join(lines[end:])
assert '## R408' in move and '## R409' in move and move.count('## R')==2, ('archive sections',move[:100])
assert rest.startswith('## R410')
# archive is CRLF-dominant; append LF-only moved text with leading newline; CR count must stay 2952
new_ba=ba+(('\n'+move) if not ba.endswith(b'\n') else move).encode('utf8')
assert new_ba.count(b'\r')==2952,('archive CR',new_ba.count(b'\r'))
new_sb=rest.encode('utf8')
assert new_sb.count(b'\r')==0 and new_sb.count(b'\n')==264-move.count('\n')
b1=atomic_write(SB,new_sb); b2=atomic_write(BA,new_ba)
print('ARCHIVE_OK board_old_lf=264 board_new_lf=%d archive_cr=2952 archive_new_lf=%d'%(new_sb.count(b'\n'),new_ba.count(b'\n')))

# ---- STEP 2: four-piece append ----
R14_ADD='''## 2.750 R17 R462 静态二进制新事实：0x7CC8DA/0x7CE014 两处三参调用者 H2 异构，否证 R461 游标推广

- 可区分问题：0x7CC8DA/0x7CE014 是否与 R461 的 0x7C9549/0x7C9660 同型（单一缓冲区游标推进），还是另一种实参/写回形态。区分观察：三 push 源与 call 后 0x40 字节内 [esi]/[esi+4]/[ebp+8]/ebx 写集合。
- 两卡（2529 A HY4-free 请80/实12轮，2530 B 请80/实3轮，均无 OVERTIME）交付 _r462/cardA_evidence.txt+cardA_summary.md、cardB_evidence.txt+cardB_summary.md。
- 主会话规则 D 复算 _r462/main_recompute.txt：EXE sha 73201cc0...67476/len 4825360 一致；0x7CC8DA e841410000 与 0x7CE014 e8072a0000 逐点 rel32 自洽落 0x7D0A20，紧随 add esp,0xC；裸 E8 全 .text 命中 11 处与 R460/R461 一致，两处均在集合内；错锚 0x7D0A21/随机锚 0x7D0A22/deadbeef 命中 0；e841410000=2、e8072a0000=2、入口字节=2。
- 本轮实测实参三元组：0x7CC8DA=[push 0xAC(0x7cc8c8), push [0x87C1E0](0x7cc8d3), push ebx(0x7cc8d9)]，ebx 来自本窗 call 0x7C9430 返回；0x7CE014=[push 6(0x7ce00a), push 0xB782B8(0x7ce00c), push [ebp+0x10](0x7ce011)]，producer 窗口外不明。
- 写回集：两处均 NOT FOUND sub [esi+4],edi / add [esi],edi / write [esi] / write [esi+4] / write [ebp+8]。0x7CC8DA 在 call 后算 sub [ebp-8],esi 写局部变量并经 mov [eax],edi(0x7cc8fb) / mov [ecx+eax],edi(0x7cc919) 间接写；0x7CE014 call 后 0x40 内只有 add esp,0xC 与 cmp [ebp+0x14],0 及兄弟调用 0x7CE02C，无内存写。
- 结论 H2：两处彼此异构且与 R461 两处异构，不能推广为同一对象游标推进。H3 仅作静态边界注记：无运行期对象身份/别名证据，不断言字段用途。已排除：R461 游标签名适用、两处同构、aligned 3 处否定 11。
- 主会话复算订正：固定 va-16 回溯的 boundary_ok 对 0x7D5EDC 假阴性（起点落在前置 jmp disp8 中间），独立 back=32/48/64 复核证实该处 call 合法；11 处集合不变。卡 B 摘要 push_norm 与实际三 push 的口径差异已标明，裁定以主会话复算为准。
- 不写 FACT_INDEX/EXE；未启动 gamemd.exe、未整段 .text detail、无孤儿进程。

'''.encode()
LED_ADD='''## §1796 R17 第 462 轮台账补记

- 静态主攻：0x7CC8DA/0x7CE014 判 H2 异构，两处 push 三元组与 call 后写回均与 R461 游标模型不同；主会话规则 D 复算 _r462/main_recompute.txt 校验 EXE sha、两处 rel32、11 处集合、反控与写回 NOT FOUND 均通过。
- 两卡：2529 A（HY4-free 请80/实12轮）、2530 B（请80/实3轮）无 OVERTIME；产物 _r462/。
- 0x7D5EDC 边界回溯假阴性已在主会话复算中订正，11 处集合不变。
- 未改 EXE/FACT_INDEX/DISC_RECHECK；未动态；无孤儿。
'''.encode()
LOCK_ADD='''## ACY · R17 第 462 轮（2026-12-06）· 0x7CC8DA/0x7CE014 H2 异构闭合与看板归档

- 基准：R14_COMMON §2.750 CR=1081 | 台账 §1796 CR=337 | LEAD_LOCK ACY CR=137 | 看板 264 行→归档 R408/R409 后追加 R462 CR=0 | 归档 CR=2952。
- 本轮卡：2529 A HY4-free 80/实12轮、2530 B HY4-free 80/实3轮，均 succeeded/OVERTIME 否；主会话规则 D 复算 _r462/main_recompute.txt。
- 静态新事实：0x7CC8DA/0x7CE014 判 H2，R461 游标签名（sub [esi+4],edi / add [esi],edi / write [esi]/[esi+4]/[ebp+8]）两处均 NOT FOUND；三 push 源分别为 [0xAC,[0x87C1E0],ebx] 与 [6,0xB782B8,[ebp+0x10]]；0x7CC8DA 经局部 [ebp-8] 与间接指针写回，0x7CE014 无紧邻内存写。二者不能合并为同一对象游标推进，H3 仅作静态边界。
- 主会话复算订正：固定回溯 16B 对 0x7D5EDC 边界假阴性，back=32/48/64 证实合法 call；11 处集合与 R460/R461 一致。
- 写入：四件套 wx 备份+sha/CR 断言；看板先归档 R408/R409 两段再追加；C16 新增 750 floor 显式重钉；未改 EXE/FACT_INDEX/DISC_RECHECK；未启动 EXE/整段 detail；无孤儿。
'''.encode()
BOARD_ADD='''## R17 第 462 轮（2026-12-06）
- 静态主攻：0x7CC8DA/0x7CE014 判 H2 异构，R461 游标签名两处全缺；三 push 源与写回各不相同，不能合并为同一对象游标推进。主会话规则 D 复算 _r462/main_recompute.txt。
- 两卡：2529 A（HY4-free 请80/实12轮）、2530 B（请80/实3轮）无 OVERTIME；0x7D5EDC 边界回溯假阴性已订正，11 处集合不变。
- 写入四件套 wx 备份+sha/CR 断言；C16 新增 750 floor 显式重钉；未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py；未动态，无孤儿。
'''.encode()

# R14 (CR must stay 1081): append LF-only; file is mixed CR/LF; appending LF-only preserves CR
p=D/'R14_COMMON.md'; _,old=wx_backup(p,'R14')
assert old.endswith(b'\n')
new=old+R14_ADD
assert new.count(b'\r')==1081
h=atomic_write(p,new); print('R14_OK old_sha',sha(old)[:12],'new_sha',h[:12],'cr',crlf(new))

# Board: append after archive
p=D/'STATUS_BOARD.md'; old=p.read_bytes()
assert sha(old)==b1 and old.count(b'\r')==0
new=old+BOARD_ADD
assert new.count(b'\r')==0 and new.count(b'\n')<=300,('board lines',new.count(b'\n'))
h=atomic_write(p,new); print('BOARD_OK new_lf',new.count(b'\n'),'new_sha',h[:12])

# Ledger (CR=337)
p=ROOT/'lead/GOAL_THREE_TARGETS_20261018.md'; _,old=wx_backup(p,'LEDGER')
new=old+LED_ADD; assert new.count(b'\r')==337
h=atomic_write(p,new); print('LEDGER_OK new_sha',h[:12],'cr',crlf(new))

# LEAD_LOCK (CR=137)
p=ROOT/'lead/LEAD_LOCK'; _,old=wx_backup(p,'LOCK')
new=old+LOCK_ADD; assert new.count(b'\r')==137 and b'## ACY' in LOCK_ADD
h=atomic_write(p,new); print('LOCK_OK new_sha',h[:12],'cr',crlf(new))

# ---- STEP 3: C16 repin (add section 750 floor = len(R14_ADD)) ----
p=D/'check_disc.py'; _,old=wx_backup(p,'C16')
s=old.decode('utf8')
m=re.search(r"    749: 124,\n\n\}",s)
assert m,('C16 anchor',s[s.find('C16_FLOORS'):s.find('C16_FLOORS')+80])
floor=len(R14_ADD)
s2=s[:m.start()]+f"    749: 124,\n    750: {floor},\n\n}}"+s[m.end():]
mm=re.search(r"C16_FLOORS = \{(.*?)\n\}",s2,re.S); assert mm
pairs=dict((int(k),int(v)) for k,v in re.findall(r'(\d+):\s*(\d+)',mm.group(1)))
norm='\n'.join(f'{k}:{pairs[k]}' for k in sorted(pairs))
newsha=hashlib.sha256(norm.encode()).hexdigest()
s2=re.sub(r"C16_FLOORS_SHA256 = '[0-9a-f]{64}'",f"C16_FLOORS_SHA256 = '{newsha}'",s2,count=1)
assert s2.count('\r')==0
h=atomic_write(p,s2.encode('utf8'))
print('C16_OK floor_750=%d new_sha=%s count=%d'%(floor,newsha,len(pairs)))

# ---- STEP 4: gate regression ----
r=subprocess.run([sys.executable,'check_disc.py'],cwd=D,capture_output=True,text=True,timeout=180)
out=r.stdout+r.stderr
(ROOT/'_r462/gate_final.out').write_text(out)
print('GATE_RC',r.returncode)
for line in out.splitlines():
    if 'C16d' in line or 'PASS ' in line or 'FAIL' in line or 'C15 content floor' in line or 'C19' in line or 'C20' in line:
        print('GATE:',line[:200])
assert r.returncode==0,('gate failed',out[-2000:])
