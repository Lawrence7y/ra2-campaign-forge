#!/usr/bin/env python3
"""R511 four-piece append: wx backup -> assert old sha256+CR -> one-shot write -> read-back."""
import hashlib, os, datetime
from pathlib import Path
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
BD=ROOT/'lead/next_re_20261117_r14'
BASE=BD/'R17_LEAD_BASELINE'
FILES={'R14':BD/'R14_COMMON.md','LED':ROOT/'lead/GOAL_THREE_TARGETS_20261018.md','LOCK':ROOT/'lead/LEAD_LOCK','BOARD':BD/'STATUS_BOARD.md'}
CR={'R14':1081,'LED':337,'LOCK':137,'BOARD':0}

SEC={
'R14':"""
## 2.799（R511 · 2026-12-07 · 0x69e580 状态机订正、第三栈参分支与双暂存互换）
- 两张 HY4-free 执行卡：任务 2678（S511-R511-A，请 80/实 32轮6.9分，_r511/cardA/ 四件套）、任务 2679（S511-R511-B，请 80/实 19轮5.17分，_r511/cardB/ 五件套），均无 OVERTIME。
- A 卡：0x69e580 真函数体跨 0x69e580..0x69e735，5 ret（0x69e598/5a8/5bf/701/735）；三全局精确引用 0xb077b4=5、0xb077b8=3、0xb077bc=3。R510 的 0xb077bc=2 与终点 0x69e701 为截断口径，本轮订正（0x69e706 错误路径多一处写）。H1 纯转发门排除、H2 缓存状态机成立；字段业务名留 win-main。cardA 的 access 读/写极性错误未采信。
- B 卡：0x4f4480 三处 push 0/1/2 是 0x6d3d10 第三栈参，callee 从 [esp+0x110] 读 9 次、槽零写入，六组 test/cmp/jcc 按 0/1/3 分流；0x6d4057/405d/4063/4069 用 ecx/ebx 双暂存真实互换 0x88731c 与 0x8872fc。
- 主会话 _r511/main_recompute.json 30/30 PASS，含三处自身断言口径按实测修正与 R510 一项订正；四件套 wx 备份加 sha/CR/LF 断言；未改 EXE/FACT_INDEX/check_disc.py/判据，未启动 gamemd.exe，无整段 detail，无孤儿。
""".lstrip('\n'),
'LED':"""
## §1845（R511 · 2026-12-07 · 0x69e580 全文订正与模式分支证据加固）
- task 2678（HY4-free，请 80/实 32轮6.9分，_r511/cardA/）、task 2679（HY4-free，请 80/实 19轮5.17分，_r511/cardB/）交付，均无 OVERTIME。
- 0x69e580 真值 0x69e580..0x69e735、5 ret、三全局 5/3/3；订正 R510 中 0xb077bc=2 与终点 0x69e701 的截断口径。H2 缓存状态机成立，字段业务名与运行期初值留 win-main。
- 0x004f4480 的 push 0/1/2 为 0x6d3d10 第三栈参；[esp+0x110] 六组分簇驱动不同分支；0x88731c 与 0x8872fc 为 ecx/ebx 双暂存真实互换。主会话复算 30/30 PASS。
""".lstrip('\n'),
'LOCK':"""
## AEV · R17 第 511 轮（2026-12-07）· 0x69e580 状态机订正、第三栈参与全局互换
- 本轮主攻 gamemd.exe 静态：两张 HY4-free 执行卡 2678（请 80/实 32轮6.9分，_r511/cardA/）、2679（请 80/实 19轮5.17分，_r511/cardB/）完成独立取证，均无 OVERTIME。
- A 卡订正 R510：0x69e580 真函数体到 0x69e735、5 ret、三全局 5/3/3（0xb077bc 由 2 订正为 3，因 0x69e706 错误路径还有一写）；H1 排除、H2 成立，字段业务名留 win-main。
- B 卡：push 0/1/2 为 0x6d3d10 第三栈参，[esp+0x110] 读 9 次零写、六组 cmp/jcc 分流；0x6d4057/405d/4063/4069 双暂存互换 0x88731c 与 0x8872fc。
- 主会话 _r511/main_recompute.json 30/30 PASS；四件套 wx 备份加 sha/CR/LF 断言；未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail；无孤儿。
""".lstrip('\n'),
'BOARD':"""
## R511（2026-12-07）静态主攻：0x69e580 状态机订正、第三栈参与全局互换
- 2678 A（HY4-free，请80/实32轮6.9分，_r511/cardA/ 四件套）、2679 B（请80/实19轮5.17分，_r511/cardB/ 五件套），均无 OVERTIME。
- A 卡订正 R510：0x69e580 到 0x69e735、5 ret、三全局 5/3/3；0xb077bc 由 2 改 3（0x69e706 错误路径多一写）。H2 缓存状态机成立，字段业务名留 win-main。
- B 卡：push 0/1/2 为 0x6d3d10 第三栈参，[esp+0x110] 读 9 次零写、六组 cmp/jcc 分流；0x88731c 与 0x8872fc 为 ecx/ebx 双暂存真实互换。
- 主会话 main_recompute.json 30/30 PASS；四件套 wx 备份加 sha/CR/LF 断言；本轮看板 259 行无需归档；未改 EXE/FACT_INDEX/check_disc.py/判据，未启动 gamemd.exe，无整段 detail，无孤儿。
""".lstrip('\n'),
}

def sha(b): return hashlib.sha256(b).hexdigest()
def cr(b): return b.count(b'\r')
def backup(p,tag):
    os.makedirs(BASE,exist_ok=True)
    stamp=datetime.datetime.now().strftime('%Y%m%dT%H%M%S%f')
    dst=BASE/f'{stamp}_R511_FOURPIECE_{tag}.bak'
    raw=p.read_bytes()
    with dst.open('xb') as f: f.write(raw)
    return dst,sha(raw)

def main():
    old={}; raws={}
    for k,p in FILES.items():
        raw=p.read_bytes(); raws[k]=raw
        assert cr(raw)==CR[k],f'{k} CR expected {CR[k]} got {cr(raw)}'
        assert b'\r' not in SEC[k].encode('utf-8')
        assert 'PLACEHOLDER' not in SEC[k]
        old[k]=sha(raw)
    board_lines=raws['BOARD'].decode('utf-8').splitlines()
    assert len(board_lines)==259,f'board lines expected 259 got {len(board_lines)}'
    for k,p in FILES.items():
        dst,s=backup(p,k); assert s==old[k],f'{k} backup sha mismatch'
        new=raws[k]+SEC[k].encode('utf-8')
        with p.open('wb') as f: f.write(new)
        back=p.read_bytes()
        assert back==new and sha(back)==sha(new)
        assert cr(back)==CR[k],f'{k} post CR changed'
        print(k,'before_sha',old[k][:16],'after_sha',sha(back)[:16],'lf',back.count(b'\n'),'backup',dst.name)
    for k,p in FILES.items(): assert cr(p.read_bytes())==CR[k],f'{k} final CR'
    board=FILES['BOARD'].read_bytes().count(b'\n')
    assert board<=300,f'board too long {board}'
    print('ALL 4 CR OK; BOARD_LINES',board)

main()
