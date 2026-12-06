#!/usr/bin/env python3
from pathlib import Path
import hashlib
R=Path('/home/t628/projects/ra2-campaign-forge')
B=R/'lead/next_re_20261117_r14/R17_LEAD_BASELINE'
files={
 'R14_COMMON.md':(R/'lead/next_re_20261117_r14/R14_COMMON.md',1081,21724),
 'GOAL_THREE_TARGETS_20261018.md':(R/'lead/GOAL_THREE_TARGETS_20261018.md',337,53461),
 'LEAD_LOCK':(R/'lead/LEAD_LOCK',137,13278),
 'STATUS_BOARD.md':(R/'lead/next_re_20261117_r14/STATUS_BOARD.md',0,247),
}
manifest={}
for line in (R/'_r378/lead/backup_manifest.txt').read_text().splitlines():
    name,rest=line.split(' ',1); d={k:v for k,v in (x.split('=',1) for x in rest.split() if '=' in x)}
    manifest[name]=(d['sha256'],int(d['cr']),int(d['lf']),d['bak'])
add={
 'R14_COMMON.md':'''\n## 2.665 (R378) gamemd.exe 静态实证：回调表入口边界与 IAT LeaveCriticalSection 链\n\nR378 静态主攻交付两项可复算事实。事实 A：回调遍历器 0x7cbed3 的 .data 表 0x815dc4/0x815dc8/0x815dcc/0x815dd8 分别存放 0x7cb3e5/0x7d5791/0x7de12f/0x7d9fbd；四个 VA 均为精确函数入口（前一字节为 0xc3 ret），首指令形态分三类（直接 call+标志检查、push/push 序言+call、mov-from-global+push/push），无直接 E8/E9 调用者，属数据指针经 call eax 间接分发，否定单一 cleanup-family 解释（H2）。事实 B：PE 导入表唯一解析 IAT 0x7e11ec 为 KERNEL32.dll!LeaveCriticalSection；0x7cda56 路径为 push ebp / mov ebp,esp / mov eax,[ebp+8] / push [eax*4+0x87c2a8] / call dword ptr [0x7e11ec] / pop ebp / ret；调用者 0x7cbeca push 0xd 后于 0x7cbecc call 0x7cda56；索引 0x0d 命中 0x87c2dc 的槽值 0xb78280；原始 E8 扫描 detail 复核 71 个直接调用者。主会话 _r378/lead/lead_recompute.py 63/63 PASS。任务 2240/2241，HY4-free 实耗 13/8 轮，无 OVERTIME。未运行期断言、未改门禁与 FACT_INDEX。\n''',
 'GOAL_THREE_TARGETS_20261018.md':'''\n## §1712 (R378) 回调表指针入口与 IAT 锁释放链\n\n任务 2240：0x815dc0/0x815dd4 两表内四个非零 .text 指针均为精确函数入口，首指令三类形态，无直接 E8/E9 调用者，判 H2 混合用途而非单一 cleanup 族。任务 2241：0x7e11ec = KERNEL32.dll!LeaveCriticalSection；0x7cda56 以 eax*4+0x87c2a8 索引槽并间接调用该 IAT；调用者 0x7cbecc 压入索引 0xd；71 个直接调用者经字节级 E8 扫描 + detail 复核独立确认。主会话复算 63/63 PASS，任务实耗 13/8 轮，均无 OVERTIME。未取得：0x815dc0/0x815dd4 两表的 owner 与四个回调的运行期语义、0x87c2a8 表的有效索引上界。\n''',
 'LEAD_LOCK':'''\n## ZS · R17 第 378 轮（2026-12-06）· 回调表入口边界实证与 IAT LeaveCriticalSection 解析\n\n任务 2240（S378-R378-A，HY4-free 80 申请/13 实耗）：0x815dc4/0x815dc8/0x815dcc/0x815dd8 四指针 0x7cb3e5/0x7d5791/0x7de12f/0x7d9fbd 均为精确入口，前一字节 0xc3；三类首指令形态；零直接 E8/E9 调用者；经 call eax 间接分发；H2。任务 2241（S378-R378-B，HY4-free 80 申请/8 实耗）：IAT 0x7e11ec = KERNEL32.dll!LeaveCriticalSection；0x7cda56 以 [eax*4+0x87c2a8] 索引并 call dword ptr [0x7e11ec]；0x7cbeca push 0xd，0x7cbecc call；索引 13 槽 0xb78280；71 个直接调用者；H1。主会话 _r378/lead/lead_recompute.py 63/63 PASS，supplement 复核 71 调用者与四入口前导 ret。CardA 一项 sweep 控制 FAIL（chunked disasm_lite 失步），其 xref 结论由主会话原始字节扫描独立复现；CardB 自修正 +0x10000 控制后 all PASS。四件套 wx 备份 + SHA/CR 断言写入，五项 CR OK(1081/137/337/0/2952)，看板 247→253 行。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。\n''',
 'STATUS_BOARD.md':'''\n## R378 · 2026-12-06 · 回调表入口与 IAT 锁释放链\n\n- 任务 2240/2241（HY4-free，80 申请 / 13 与 8 实耗，无 OVERTIME）交付：四个回调表指针均精确入口（前导 0xc3 ret、三类首指令形态、零直接 xref，判 H2）；IAT 0x7e11ec 解析为 KERNEL32.dll!LeaveCriticalSection，0x7cda56 用 [eax*4+0x87c2a8] 索引 lock 槽，0x7cbecc 压入索引 0xd 调用，71 个直接调用者经字节 E8 扫描确认，判 H1。\n- 主会话 _r378/lead/lead_recompute.py 63/63 PASS，FINAL_VERDICT.md 落盘。CardA sweep 控制失步 FAIL 已由主会话复算覆盖；CardB 自修正控制后全 PASS。\n- 四件套 wx 备份 + SHA/CR 断言写入，五项 CR OK(1081/137/337/0/2952)，看板 247→253 行。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。\n''',
}
SEGS=add
for name,(p,cr0,lf0) in files.items():
    live=p.read_bytes(); h0,crm,lfm,bak=manifest[name]
    old=Path(bak).read_bytes()
    assert hashlib.sha256(old).hexdigest()==h0, ('old sha mismatch',name)
    assert old.count(b'\r')==cr0==crm, ('cr mismatch',name)
    assert old.count(b'\n')==lf0==lfm, ('lf mismatch',name)
    seg=SEGS[name].encode('utf-8')
    expected=old+seg
    if live==expected:
        print('ALREADY_APPENDED',name); continue
    if live!=old:
        print('UNEXPECTED_LIVE',name); continue
    new=expected
    # one-shot write
    p.write_bytes(new)
    got=p.read_bytes()
    assert got==new, ('readback mismatch',name)
    assert got.count(b'\r')==cr0, ('cr changed',name,got.count(b'\r'))
    print('WRITE_OK',name,'old_sha',h0,'new_sha',hashlib.sha256(got).hexdigest(),'cr',got.count(b'\r'),'lf',got.count(b'\n'),'lines',got.count(b'\n')+1)
