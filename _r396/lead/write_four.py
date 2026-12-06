#!/usr/bin/env python3
"""R396 four-piece append with wx backups, sha/CR assertions, board archiving."""
from pathlib import Path
import hashlib, time
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
BASE=ROOT/'R17_LEAD_BASELINE'
R14=ROOT/'lead/next_re_20261117_r14'
targets={
 'R14_COMMON.md': (R14/'R14_COMMON.md', 1081),
 'GOAL_THREE_TARGETS_20261018.md': (ROOT/'lead/GOAL_THREE_TARGETS_20261018.md',337),
 'LEAD_LOCK': (ROOT/'lead/LEAD_LOCK',137),
 'STATUS_BOARD.md': (R14/'STATUS_BOARD.md',0),
 'BOARD_ARCHIVE.md': (R14/'BOARD_ARCHIVE.md',2952),
}
adds={
 'R14_COMMON.md': '\n## 2.683（R396 · 2026-12-06）\n\n- 静态主攻：0x7d06e8 三处直接调用者参数与 setter 临界区夹写实证。skipdata 对齐口径：0x7c9461 末次 ff742404 push [esp+4]；0x7d1063/0x7d33df 末次 56 push esi；三者前均有 cmp [0xb782c4],0 守卫。setter 0x7d06c1 e82fd3ffff call 0x7cd9f5（Enter 经 IAT 0x7e11e8 @0x7cda4d）、0x7d06d7 e87ad3ffff call 0x7cda56（Leave 经 IAT 0x7e11ec @0x7cda63）；a3 c8 82 b7 00 写在 0x7d06d2 严格夹在两调用之间，两个 helper 均索引 0x87c2a8（a8 c2 87 00 原始命中 4 处）。R394 关于 0x7c9430 为 e803000000 的叙述被否证，真实首 4 字节 ff35c482。\n',
 'GOAL_THREE_TARGETS_20261018.md': '\n## §1730（R396 · 2026-12-06）\n\n- R396 回调链实证：三处 thunk 调用者参数不同（栈槽/esi/esi），临界区 Enter/Leave 与 IAT 映射矫正。主会话 lead_recompute 26/26、recompute2 4/4、recompute3 7/7、audit_recompute 13/13 PASS；任务 2305/2306/2307 分别 5/27/18 harness 轮，2306 OVERTIME（8.65min vs 8min）。\n',
 'LEAD_LOCK': '\n## AAK · R17 第 396 轮（2026-12-06）· thunk 调用者参数与临界区夹写链实证\n\n- 任务 2305(Card A，HY4-free 请求80/harness5轮/自报4，无OVERTIME)：三调用点参数 0x7c9461 push [esp+4]、0x7d1063/0x7d33df push esi；判 H2 分歧值。R394 叙述 0x7c9430 e803000000 被否证，真实字节 ff35c482b700。任务 2306(Card B，请求80/harness27轮/OVERTIME 8.65min vs 8min)：判 H1 夹写，setter 两 E8 解析 0x7cd9f5/0x7cda56，a3 写在两调用之间，helper 索引 0x87c2a8；修正 IAT 0x7e11e8=Enter/0x7e11ec=Leave。任务 2307(Audit，HY4-free 请求65/harness18轮/自报10，无OVERTIME)：A4 REFUTED、B2 导入目标 QUALIFIED，其余 CONFIRMED；审计结论由主会话 audit_recompute 13/13 独立复算。主会话 lead_recompute 26/26、recompute2 4/4、recompute3 7/7 PASS。看板 261 行先归档最早 2 段，追加后 252 行；五项 CR OK(1081/137/337/0/2952)。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。\n',
 'STATUS_BOARD.md': '\n## R396（2026-12-06）\n\n- 静态主攻：0x7d06e8 三处调用者参数实证（0x7c9461 push [esp+4]；0x7d1063/0x7d33df push esi）；setter 0x7d06c1/0x7d06d7 两调用夹住 a3 c8 82 b7 00 写入，IAT 0x7e11e8=Enter/0x7e11ec=Leave，helper 索引 0x87c2a8。任务 2305/2306/2307 分别 5/27/18 harness 轮，2306 OVERTIME（8.65min vs 8min），主会话 26/26+4/4+7/7+13/13 PASS 复算。看板归档最早 2 段后追加 252 行；CR OK(1081/137/337/0/2952)；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。\n',
}
stamp=time.strftime('%Y%m%dT%H%M%S')
# board archiving: move first 2 sections (through line 13, before R353) to archive
board=targets['STATUS_BOARD.md'][0]
old=board.read_bytes()
lines=old.splitlines(keepends=True)
assert len(lines)==261,(len(lines),)
assert lines[0].startswith(b'## R351') and lines[13].startswith(b'## R353'),(lines[0],lines[13])
archive_bytes=b''.join(lines[:13])
archive_old=targets['BOARD_ARCHIVE.md'][0].read_bytes()
assert archive_old.count(b'\r')==2952
new_archive=archive_old+archive_bytes
assert new_archive.count(b'\r')==2952
new_board=b''.join(lines[13:])+adds['STATUS_BOARD.md'].encode()
assert new_board.count(b'\r')==0
# wx backups for both
for path,content in [(targets['BOARD_ARCHIVE.md'][0],archive_old),(board,old)]:
    bak=BASE/f'{path.name}.r396.{stamp}.wx.bak'
    with bak.open('xb') as f: f.write(content)
    assert bak.read_bytes()==content
# write archive then board
targets['BOARD_ARCHIVE.md'][0].write_bytes(new_archive)
board.write_bytes(new_board)
assert board.read_bytes()==new_board and targets['BOARD_ARCHIVE.md'][0].read_bytes()==new_archive
print('board archived lines',len(lines[:13]),'new board lines',len(new_board.splitlines()))
for name,(path,cr) in targets.items():
    if name in ('STATUS_BOARD.md','BOARD_ARCHIVE.md'):
        b=path.read_bytes(); print(name,'cr',b.count(b'\r'),'lines',len(b.splitlines()))
        continue
    old=path.read_bytes(); old_sha=hashlib.sha256(old).hexdigest()
    assert old.count(b'\r')==cr,(name,old.count(b'\r'),cr)
    bak=BASE/f'{path.name}.r396.{stamp}.wx.bak'
    with bak.open('xb') as f: f.write(old)
    assert bak.read_bytes()==old
    new=old+adds[name].encode()
    assert new.count(b'\r')==cr,(name,'new cr',new.count(b'\r'))
    with path.open('wb') as f: f.write(new)
    back=path.read_bytes(); assert back==new
    print(name,'oldsha',old_sha,'newsha',hashlib.sha256(back).hexdigest(),'cr',back.count(b'\r'))
