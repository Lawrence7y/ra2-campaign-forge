#!/usr/bin/env python3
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
}
adds={
 'R14_COMMON.md': '\n## 2.682（R395 · 2026-12-06）\n\n- 静态主攻：0xb782c8 回调槽静态写与 setter 证据。0x7d06be 起有界解码，0x7d06d2 为 a3 c8 82 b7 00 mov dword ptr [0xb782c8],eax；0x7d06ca/0x7d06e2/0x7d06e8 三处 READ。该 VA 位于 .data 虚拟尾部 BSS，文件偏移 0x7782c8 超出 rawsize 0x6c000，无初始化文件 dword。skipdata 重同步扫描直接调用 thunk 0x7d06e8 三处：0x7c9461、0x7d1063、0x7d33df；0x7c9442 首指令为 837c2404e0 cmp [esp+4],-0x20，不是直接调用者。\n',
 'GOAL_THREE_TARGETS_20261018.md': '\n## §1729（R395 · 2026-12-06）\n\n- R395 回调槽实证：0xb782c8 静态 WRITE 在 0x7d06d2，文件镜像为 BSS 零填充；直接 thunk 调用者 skipdata 口径为 3 处。主会话 25/25 控制 PASS，审计复核 6 项中 5 CONFIRMED、1 REFUTED（审计 B1 的恰好两调用者）。\n',
 'LEAD_LOCK': '\n## AAJ · R17 第 395 轮（2026-12-06）· 0xb782c8 静态 setter 写入与三处 thunk 调用者实证\n\n- 任务 2301(Card A，HY4-free 请求80/harness34轮/自报14，无OVERTIME)：存在静态 WRITE 0x7d06d2 a3c882b700，setter 0x7d06be..0x7d06e1 受 0x7cd9f5/0x7cda56 临界区保护；槽位 .data BSS 零填充。任务 2302(Card B，请求80/harness1轮/OVERTIME：14.95min vs 8min)：lite 1150117 指令，直接调用者 2 处，结果数字由主会话复核补充。任务 2303(Audit，请求65/harness13轮/自报11，无OVERTIME)：A6 CONFIRMED，B1 恰好两调用者被主会话 skipdata 复算否证。主会话 _r395/lead/lead_recompute.json 25/25 PASS、audit_recompute.json 确认 3 调用者。看板 257 行无需归档，追加后 262 行；五项 CR OK(1081/137/337/0/2952)。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。\n',
 'STATUS_BOARD.md': '\n## R395（2026-12-06）\n\n- 静态主攻：0xb782c8 setter 写入 0x7d06d2 a3c882b700 实证；BSS 零填充；直接 thunk 调用者 skipdata 口径 3 处（0x7c9461/0x7d1063/0x7d33df）。任务 2301/2302/2303 分别 34/1/13 harness 轮，2302 标记 OVERTIME（14.95min vs 8min），主会话 25/25 + 6 项审计复核收口。CR OK(1081/137/337/0/2952)；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。\n',
}
stamp=time.strftime('%Y%m%dT%H%M%S')
for name,(path,cr) in targets.items():
    old=path.read_bytes()
    old_sha=hashlib.sha256(old).hexdigest()
    assert old.count(b'\r')==cr, (name,'old cr',old.count(b'\r'),cr)
    if name=='STATUS_BOARD.md':
        assert len(old.splitlines()) < 260, (name,'board lines',len(old.splitlines()))
    bak=BASE/f'{path.name}.r395.{stamp}.wx.bak'
    with bak.open('xb') as f: f.write(old)
    assert bak.read_bytes()==old, name
    text=old.decode('utf-8')
    # Mixed CRLF/LF files are preserved byte-for-byte; the appended section is pure LF.
    new=old+adds[name].encode('utf-8')
    assert new.count(b'\r')==cr, (name,'new cr')
    with path.open('wb') as f: f.write(new)
    back=path.read_bytes()
    assert back==new, name
    print(name, 'oldsha',old_sha,'newsha',hashlib.sha256(back).hexdigest(),'cr',back.count(b'\r'),'lines',len(back.splitlines()),'bak',bak.name)
