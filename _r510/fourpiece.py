#!/usr/bin/env python3
"""R510 four-piece append: wx backup -> assert old sha256+CR -> one-shot write -> read-back."""
import hashlib, os, datetime
from pathlib import Path
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
BD=ROOT/'lead/next_re_20261117_r14'
BASE=BD/'R17_LEAD_BASELINE'
FILES={'R14':BD/'R14_COMMON.md','LED':ROOT/'lead/GOAL_THREE_TARGETS_20261018.md','LOCK':ROOT/'lead/LEAD_LOCK','BOARD':BD/'STATUS_BOARD.md','ARCHIVE':BD/'BOARD_ARCHIVE.md'}
CR={'R14':1081,'LED':337,'LOCK':137,'BOARD':0,'ARCHIVE':2952}

# 归档最早的 R410/R411 两段（STATUS_BOARD 1..11 行），把看板从 264 降到 253 再加 R510。
BOARD_HEAD_END=11

SEC={
'R14':"""
## 2.798（R510 · 2026-12-07 · 缓存池字段边界、表基对象证伪与 0x6d3d10 模式分支）
- 三张 HY4-free 执行卡：任务 2674（S510-R510-A，请 80/实 72轮7.72分，_r510/cardA/ 五件套）、任务 2675（S510-R510-B，请 80/实 14轮2.25分，_r510/cardB/ 五件套）、任务 2676（S510-R510-C，请 80/实 39轮10.58分，_r510/cardC/ 五件套）。2676 的 wait 返回明确 OVERTIME 标注；2675 如实披露脚本运行 3 次为修自身错误。
- A 卡：0x7cfb13 读 0xb78b94 容量、0xb78b98 块基址、0xb78b8c 空闲游标，函数内唯一写回 0xb78b8c；无 0x87c2a8 引用、无同步 IAT。0x7cd9f5/0x7cda56 使用 0x87c2a8 四字节索引数组与 InitializeCriticalSection/EnterCriticalSection/LeaveCriticalSection；1016 只在调用方 0x7c946e 约束短分配快路径，内部 0x20 比较是 bitmap 字布局，不是 1016。六全局与 0x87c2a8 函数入口交集为空，巩固 H2 分池。
- B 卡首版称 0x69e580 只有 12 指令且三全局零引用，主会话独立复算推翻：0x69e580 函数跨 0x69e580..0x69e701，含 5 个 ret，精确引用 0xb077b4 五处、0xb077b8 三处、0xb077bc 两处，含懒加载/重建与缓存键比较。应保留的有效结论是 0x69e7e0 源表为返回对象+8+24*index、表头 +6 为 count、record+8 位0/位1 布尔与 record+0xc..e 组 word 的字段线索；三全局运行期值仍留 win-main。
- C 卡：0x004f4480 三处 push 0/1/2 是 0x6d3d10 第三栈入参，callee 从 [esp+0x110] 读 edi 并与 0/1/2/3 比较，H1 枚举分支成立。四个 0x887 全局在 .data 未初始化尾部，不是常量表；虚表 0x7e2104/0x7e2070 首项 0x4115a0/0x411650，三站点无直接静态调用链，仅弱关联。
- 主会话 _r510/main_recompute.json 36/36 PASS（PE/锚点/E8/定点 detail/未初始化全局/正反控）；未改 EXE/FACT_INDEX/check_disc.py/判据，未启动 gamemd.exe，无整段 detail，无孤儿。
""".lstrip('\n'),
'LED':"""
## §1844（R510 · 2026-12-07 · 缓存池 H2 加固与 0x69e580 状态机订正）
- task 2674（HY4-free，请 80/实 72轮7.72分，_r510/cardA/）、task 2675（HY4-free，请 80/实 14轮2.25分，_r510/cardB/）、task 2676（HY4-free，请 80/实 39轮10.58分，_r510/cardC/，wait 带 OVERTIME）交付。
- A 卡：0x7cfb13 用 b78b94/98/8c 做容量、块基址与空闲游标，唯一写回 b78b8c；临界区路径独立使用 0x87c2a8 和三个 Win32 同步 IAT，1016 为调用方快路径门限，字段级 H2 加固。
- B 卡：主会话复算推翻 12 指令与零全局引用结论；0x69e580 实为 0x69e580..0x69e701、5 ret、三全局 5/3/2 精确引用。保留 0x69e7e0 的 24 字节记录与字段线索，业务名与运行期初值留 win-main。
- C 卡：0x004f4480 的 push 0/1/2 为 0x6d3d10 第三栈参，callee 多重 cmp/jcc 支持 H1 枚举分支；四 0x887 全局未初始化且与虚表写入族无直接调用链。主会话复算 36/36 PASS。
""".lstrip('\n'),
'LOCK':"""
## AEU · R17 第 510 轮（2026-12-07）· 字段级分池加固、0x69e580 证伪与模式分支
- 本轮主攻 gamemd.exe 静态：三张 HY4-free 执行卡 2674（请 80/实 72轮7.72分，_r510/cardA/）、2675（请 80/实 14轮2.25分，_r510/cardB/）、2676（请 80/实 39轮10.58分，_r510/cardC/）完成独立取证；2676 wait 带 OVERTIME，2675 如实披露脚本 3 次为修自身错误。
- A 卡：0x7cfb13 用 b78b94/98/8c 做容量、块基址与空闲游标，唯一写回 b78b8c；0x7cd9f5/0x7cda56 独立用 0x87c2a8 与同步 IAT；1016 是调用方 0x7c946e 快路径门限，0x20 是 bitmap 字布局，字段级 H2 加固。
- B 卡：主会话定点复算推翻 0x69e580 仅 12 指令与三全局零引用：函数到 0x69e701、5 ret、0xb077b4/8/bc 精确引用 5/3/2；保留 24 字节记录与字段位线索引，业务语义与运行期初值留 win-main。
- C 卡：0x004f4480 三处 push 0/1/2 是 0x6d3d10 第三栈入参，callee 多重比较支持 H1 枚举分支；0x887 四全局为 .data 未初始化槽，虚表族无直接静态链。
- 主会话 _r510/main_recompute.json 36/36 PASS；四件套 wx 备份加 sha/CR/LF 断言；未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail；无孤儿。
""".lstrip('\n'),
'BOARD':"""
## R510（2026-12-07）静态主攻：字段级分池加固、0x69e580 订正与 0x6d3d10 模式分支
- 2674 A（HY4-free，请80/实72轮7.72分，_r510/cardA/ 五件套）、2675 B（请80/实14轮2.25分，_r510/cardB/ 五件套）、2676 C（请80/实39轮10.58分，_r510/cardC/ 五件套，wait 带 OVERTIME）。
- A 卡：0x7cfb13 字段 b78b94 容量、b78b98 块基址、b78b8c 空闲游标，唯一写回 b78b8c；临界区路径用 0x87c2a8 与同步 IAT，1016 为调用方门限，H2 加固。
- B 卡：主会话复算推翻 0x69e580 仅 12 指令与三全局零引用；真值 0x69e580..0x69e701、5 ret、三全局 5/3/2 引用，保留 24 字节字段线索。
- C 卡：0x004f4480 的 push 0/1/2 为 0x6d3d10 第三栈参，callee 多重比较支持 H1 枚举分支；虚表族无直接静态链。
- 主会话 main_recompute.json 36/36 PASS；四件套 wx 备份加 sha/CR/LF 断言；看板先归档 R410/R411 两段；未改 EXE/FACT_INDEX/check_disc.py/判据，未启动 gamemd.exe，无整段 detail，无孤儿。
""".lstrip('\n'),
'ARCHIVE':"""
## R510归档（2026-12-07）从 STATUS_BOARD 迁出的最早两段 R410/R411
""".lstrip('\n'),
}

def sha(b): return hashlib.sha256(b).hexdigest()
def cr(b): return b.count(b'\r')
def backup(p,tag):
    os.makedirs(BASE,exist_ok=True)
    stamp=datetime.datetime.now().strftime('%Y%m%dT%H%M%S%f')
    dst=BASE/f'{stamp}_R510_FOURPIECE_{tag}.bak'
    raw=p.read_bytes()
    with dst.open('xb') as f: f.write(raw)
    return dst,sha(raw)

def main():
    old={}; raws={}
    for k,p in FILES.items():
        raw=p.read_bytes(); raws[k]=raw
        assert cr(raw)==CR[k],f'{k} CR expected {CR[k]} got {cr(raw)}'
        old[k]=sha(raw)
    board_lines=raws['BOARD'].decode('utf-8').splitlines()
    assert len(board_lines)==264, f'board lines expected 264 got {len(board_lines)}'
    assert board_lines[0].startswith('## R410') and board_lines[6].startswith('## R411') and board_lines[11].startswith('## R412')
    archived=raws['BOARD'][:0]
    text='\n'.join(board_lines[:BOARD_HEAD_END])+'\n'
    archived=text.encode('utf-8')
    board_removed=('\n'.join(board_lines[BOARD_HEAD_END:])+'\n').encode('utf-8')
    assert b'\r' not in archived and b'\r' not in board_removed

    for k,p in FILES.items():
        assert 'PLACEHOLDER' not in SEC[k]
        add=SEC[k].encode('utf-8')
        assert b'\r' not in add
        dst,s=backup(p,k); assert s==old[k],f'{k} backup sha mismatch'
        if k=='ARCHIVE': new=raws[k]+archived+add
        elif k=='BOARD': new=board_removed+add
        else: new=raws[k]+add
        with p.open('wb') as f: f.write(new)
        back=p.read_bytes()
        assert back==new and sha(back)==sha(new)
        assert cr(back)==CR[k],f'{k} post CR changed'
        print(k,'before_sha',old[k][:16],'after_sha',sha(back)[:16],'lines',back.count(b'\n'),'backup',dst.name)
    for k,p in FILES.items():
        b=p.read_bytes()
        assert cr(b)==CR[k],f'{k} final CR'
    board=FILES['BOARD'].read_bytes().count(b'\n')
    assert board<=300, f'board too long {board}'
    print('ALL 5 CR OK; BOARD_LINES',board)

main()
