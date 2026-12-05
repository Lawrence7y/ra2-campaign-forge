#!/usr/bin/env python3
# R351 four-piece append with wx-mode unique backups, CR assertions, one-shot writes and readback.
from pathlib import Path
import hashlib, os, time
ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'R17_LEAD_BASELINE'
R14 = ROOT / 'lead/next_re_20261117_r14/R14_COMMON.md'
LEDGER = ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md'
LOCK = ROOT / 'lead/LEAD_LOCK'
BOARD = ROOT / 'lead/next_re_20261117_r14/STATUS_BOARD.md'
ARCHIVE = ROOT / 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
TS = time.strftime('%Y%m%dT%H%M%S')

r14_sec = '''

## 2.638
- R351 Card A H3 as written, lead correction to function-level H1: the exact first-ret body 0x7c93e8..0x7c9416 has 20 rows, four direct calls, zero IAT calls and zero store instructions. Direct calls are 0x7c93f3 key 9 to 0x7cd9f5, 0x7c93f9 esi to 0x7cf7bd, 0x7c9406 esi and eax to 0x7cf7e8 after test eax,eax, and 0x7c940d key 9 to LeaveCriticalSection wrapper 0x7cda56. Card H3 was caused by stopping at the first ret; the full static function continues 0x7c9417..0x7c942f with a second key-9 call to 0x7cda56, push esi, push 0, push [0xb78b9c] and the IAT call 0x7c9428 slot 0x7e127c KERNEL32.dll HeapFree hint 415. The value returned by 0x7cf7bd comes from a bounded lookup body 0x7cf7bd..0x7cf7e7: mov eax,[0xb78b94], lea ecx,[eax+eax*4], mov eax,[0xb78b98], lea ecx,[eax+ecx*4], compare, table walk by 0x14, xor eax,eax on miss. Static bytes support destructor-style release semantics at function level; no branch-taken or runtime-free claim is made.
- R351 Card B H1: global 0x87c2a8 has exactly four corpus literal references, 0x7cd991 mov esi,0x87c2a8, 0x7cd9fc cmp dword ptr [eax*4+0x87c2a8],0, 0x7cda04 lea esi,[eax*4+0x87c2a8] and 0x7cda5c push dword ptr [eax*4+0x87c2a8]. Capstone detail plus opcode filter reject the three store-family literal rows as register-immediate, flags write and read. The sole resolved store into the indexed family is 0x7cda38 893e mov dword ptr [esi],edi inside 0x7cd9f5..0x7cda55, where esi is set by the 0x7cda04 lea and not redefined before the store. Fake targets 0x87c2a7 and 0x87c2a9 have zero literal rows. Lead recompute _r351/lead/lead_recompute.txt: 48 of 48 assertions PASS, ALL_LEAD_ASSERTIONS_PASS=True. Evidence _r351/EVIDENCE_R351.md. Free HY4 tasks 2145 used 7 turns and 2146 used 42 turns, both requested 80, succeeded, no OVERTIME.
'''

ledger_sec = '''

## §1685
- R351 S351-R351-A verdict H3 as written, corrected by lead to function-level H1: exact 0x7c93e8..0x7c9416 has 20 rows, four E8 calls, zero IAT calls and zero stores. The full function extends to 0x7c942f with two rets, two calls to 0x7cda56 with key 9 and the IAT HeapFree call 0x7c9428 slot 0x7e127c hint 415. The lookup helper 0x7cf7bd..0x7cf7e7 reads global 0xb78b94 and 0xb78b98, walks fixed 0x14-byte records and returns zero on miss. No runtime claim.
- R351 S351-R351-B verdict H1: only 0x87c2a8 indexed-family write is 0x7cda38 893e mov dword ptr [esi],edi, resolved from 0x7cda04 lea esi,[eax*4+0x87c2a8]. Literal scan yields four rows, all read or address-only; fake targets 0x87c2a7 and 0x87c2a9 yield zero. Anchors: TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e 1392706 rows 0 parse failures; PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. Key bytes: 0x7c93f3 e8fd450000, 0x7c93f9 e8bf630000, 0x7c9406 e8dd630000, 0x7c940d e844460000, 0x7c9428 ff157c127e00, 0x7cda38 893e, 0x7cda04 8d3485a8c28700.
'''

lock_sec = '''

## YR · R17 第 351 轮（2026-12-05）· 0x7c93e8 释放链与 0x87c2a8 唯一写入者收口
- 问题：0x7cda3c 调用的 0x7c93e8 是析构式释放还是候选初始化；0x87c2a8 索引表族是否只有 0x7cd9f5 一处写入。区分观察：精确 ret 体边界、E8 与 IAT 调用、压栈与分支、store 行；全库字面量扫描加 capstone 访问标记与假地址负控。
- 裁定 A 卡面 H3 经主会话更正为函数级 H1：精确 0x7c93e8..0x7c9416 20 行内零 store零 IAT，四 E8 为 0x7c93f3 key 9 到 0x7cd9f5、0x7c93f9 esi 到 0x7cf7bd、0x7c9406 esi/eax 到 0x7cf7e8、0x7c940d key 9 到 0x7cda56；完整函数延至 0x7c942f，有第二 key 9 的 0x7cda56 调用与 0x7c9428 HeapFree 槽 0x7e127c hint 415。0x7cf7bd..0x7cf7e7 是固定 0x14 字节记录查找，miss 返回 xor eax,eax。静态语义支持释放链，不声称分支实际执行。
- 裁定 B H1：0x87c2a8 全库四处字面引用全是读或取址，唯一索引族写入是 0x7cda38 893e mov dword ptr [esi],edi，esi 来自 0x7cda04 lea esi,[eax*4+0x87c2a8] 且途中未重定义；假目标 0x87c2a7/0x87c2a9 零行。全库无 a3 moffs 直写。
- 锚点：语料 sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行失败 0；PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。关键字节：0x7c93f3 e8fd450000、0x7c9428 ff157c127e00、0x7cda04 8d3485a8c28700、0x7cda38 893e。
- 调度与复算：免费 HY4 任务 2145 申请 80 轮实际 7 轮、2146 申请 80 轮实际 42 轮，均成功无 OVERTIME；主会话 _r351/lead/lead_recompute.txt 48/48 PASS，规则 D 独立复算更正 A 卡的函数边界并维持两卡字节证据。
- 卫生：无 gamemd 启动、无整段 detail、无动态推断、无孤儿取证进程，门禁/FACT_INDEX 未改。证据 _r351/EVIDENCE_R351.md。
'''

board_sec = '''

## R351 · 2026-12-05 · 0x7c93e8 释放链与 0x87c2a8 唯一写入者
- A 卡面 H3，主会话更正为函数级 H1：精确 0x7c93e8..0x7c9416 20 行零 store零 IAT，完整函数至 0x7c942f 含第二 key 9 的 0x7cda56 与 0x7c9428 HeapFree 槽 0x7e127c；0x7cf7bd..0x7cf7e7 是 0x14 步长查找。
- B H1：0x87c2a8 全库四处引用仅读/取址，唯一写入 0x7cda38 893e，esi 源自 0x7cda04 lea；假目标零行。
- 复算：_r351/lead/lead_recompute.txt 48/48 PASS；免费 HY4 2145/2146 用 7/42 轮，无 OVERTIME；证据 _r351/EVIDENCE_R351.md。
- 卫生：无 gamemd 启动，无整段 detail，无孤儿进程，门禁/FACT_INDEX 未改，CR 全保持。
'''

targets = [
    (R14, r14_sec, 1081, False),
    (LEDGER, ledger_sec, 337, False),
    (LOCK, lock_sec, 137, False),
    (BOARD, board_sec, 0, True),
]

def sha(b): return hashlib.sha256(b).hexdigest()

for path, text, expected_cr, enforce_board in targets:
    old = path.read_bytes()
    cr = old.count(b'\r')
    assert cr == expected_cr, (path, 'pre CR', cr, expected_cr)
    if enforce_board:
        assert old.count(b'\n') <= 200, (path, 'pre lines', old.count(b'\n'))
    backup = BASE / f'{path.name}.r351.{TS}.wx.bak'
    with open(backup, 'xb') as f:
        f.write(old)
    assert backup.read_bytes() == old
    new = old + text.encode('utf-8')
    assert new.count(b'\r') == expected_cr, (path, 'post CR', new.count(b'\r'))
    assert new.startswith(old)
    path.write_bytes(new)
    read = path.read_bytes()
    assert read == new, (path, 'readback mismatch')
    assert read.count(b'\r') == expected_cr, (path, 'readback CR', read.count(b'\r'))
    if enforce_board:
        assert read.count(b'\n') <= 300, (path, 'post lines', read.count(b'\n'))
    print(f'APPEND_OK {path.name} old_sha={sha(old)} new_sha={sha(read)} old_cr={cr} new_cr={read.count(bytes([13]))} lines={read.count(bytes([10]))} backup={backup.name}')

# Verify all invariants after append
import json
print('FOUR_PIECE_DONE')
