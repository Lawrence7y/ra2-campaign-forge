#!/usr/bin/env python3
import os
import hashlib
import time

ROOT = '/home/t628/projects/ra2-campaign-forge'
STAMP = time.strftime('%Y%m%dT%H%M%S')
FILES = {
    'COMMON': (ROOT + '/lead/next_re_20261117_r14/R14_COMMON.md', 1081),
    'LEDGER': (ROOT + '/lead/GOAL_THREE_TARGETS_20261018.md', 337),
    'LOCK': (ROOT + '/lead/LEAD_LOCK', 137),
    'BOARD': (ROOT + '/lead/next_re_20261117_r14/STATUS_BOARD.md', 0),
}

def sha(b):
    return hashlib.sha256(b).hexdigest()

def read_assert(path, exp_cr):
    b = open(path, 'rb').read()
    cr = b.count(b'\r')
    assert cr == exp_cr, (path, cr, exp_cr)
    return b

def wx_backup(tag, path, b):
    p = ROOT + '/R17_LEAD_BASELINE/' + STAMP + '_R350_' + tag + '_wx.bak'
    assert not os.path.exists(p), p
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as fh:
        fh.write(b)
    return p, sha(b)

COMMON_APPEND = '''

## 2.637
- R350 Card A H2: the 0x7cd9f5 body is 0x7cd9f4..0x7cda55 inclusive, 38 rows. Its only store into the allocated 0x18-byte object is 0x7cda38 893e mov dword ptr [esi],edi at offset 0; there are no stores to esi+4/8/12/16/20 and no store into global 0x87c2a8 or 0x87c2a0. The allocation test is 0x7cda18 test edi,edi and 0x7cda1a jne 0x7cda24; the failure fallthrough at 0x7cda1c has no table store. The two IAT calls are 0x7cda32 InitializeCriticalSection slot 0x7e11f4 hint 426 and 0x7cda4d EnterCriticalSection slot 0x7e11e8 hint 102.
- R350 card transcription corrected: 0x7cda15 is 8bf8 mov edi,eax with pop ecx at 0x7cda17, not mov esi,eax; 0x7cda1a is 7508 jne, not je. Lead recompute confirms both with PE and TSV bytes plus a negative control.
- R350 Card B H2: global 0xb782c8 has four corpus references, one write at 0x7d06d2 a3c882b700 mov dword ptr [0xb782c8],eax in body 0x7d0681..0x7d06e1 with 44 rows. The stored eax comes from 0x7d06c6 8b44240c mov eax,[esp+0xc], not an import slot; no IAT call is in the writer body. The three E8 callers of 0x7d06e8 are 0x7c9461, 0x7d1063 and 0x7d33df; each has one push and test eax,eax after the call, but result bytes differ as 85c0;59;75de, 85c0;59;0f8504ffffff and 85c0;59;7414. Lead recompute _r350/lead/lead_recompute.txt: 73 of 73 assertions PASS, ALL_LEAD_ASSERTIONS_PASS=True. Evidence _r350/EVIDENCE_R350.md. Free HY4 tasks 2142 used 10 turns and 2143 used 26 turns, both requested 80, succeeded, no OVERTIME.
'''

LEDGER_APPEND = '''

## §1684
- R350 S350-R350-A verdict H2: the 0x7cd9f5 ret-bounded body 0x7cd9f4..0x7cda55 has 38 inclusive rows. The 0x18-byte allocation result edi is stored once at 0x7cda38 893e mov dword ptr [esi],edi with offset 0; no esi+4/8/12/16/20 stores and no global table store exist. Allocation test 0x7cda18 test edi,edi and 0x7cda1a jne 0x7cda24 send failure to 0x7cda1c with no table write. IAT calls are 0x7cda32 InitializeCriticalSection slot 0x7e11f4 hint 426 and 0x7cda4d EnterCriticalSection slot 0x7e11e8 hint 102. 0x87c2a8 refs 0x7cd9fc and 0x7cda04 are compare and lea only; 0x87c2a0 appears at IAT slot 0x7cd933 outside the body.
- R350 S350-R350-B verdict H2: global callback pointer 0xb782c8 has four corpus refs with one write at 0x7d06d2 a3c882b700 mov dword ptr [0xb782c8],eax in body 0x7d0681..0x7d06e1, 44 rows. Value source is 0x7d06c6 mov eax,[esp+0xc], not an import slot; no IAT call in writer body. Three E8 edges to 0x7d06e8 are 0x7c9461, 0x7d1063 and 0x7d33df; result handling differs as 85c0;59;75de, 85c0;59;0f8504ffffff and 85c0;59;7414 inclusive body rows 16/125/54, corrected from card reported 17/126/55.
- Anchors: TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows, 0 parse failures; PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. Key bytes: 0x7cda0e 6a18, 0x7cda10 e81bbaffff, 0x7cda15 8bf8, 0x7cda1a 7508, 0x7cda38 893e, 0x7cda32 ff15f4117e00, 0x7cda4d ff15e8117e00, 0x7d06c6 8b44240c, 0x7d06d2 a3c882b700, 0x7d06e8 a1c882b700.
'''

LOCK_APPEND = '''

## YQ · R17 第 350 轮（2026-12-05）· 0x18 对象字段布局与全局回调写入源收口
- 问题：0x7cd9f5 体内 0x18 字节对象的静态字段布局与失败分支表写入是什么；全局回调指针 0xb782c8 的静态写入源是什么，0x7d06e8 的三个调用者是否结构等价。区分观察：对象 store 行、分配测试分支、IAT 槽、0xb782c8 引用集与调用后 test/branch 字节。
- 裁定 A H2：ret 边界体 0x7cd9f4..0x7cda55 含 38 行。0x7cda15 实为 8bf8 mov edi,eax，0x7cda1a 实为 7508 jne 0x7cda24，卡面引用的 mov esi,eax 与 je 均被更正。体内对 0x18 对象仅有 0x7cda38 893e mov dword ptr [esi],edi 一处偏移 0 的 store，无 esi+4/8/12/16/20 store，且无对 0x87c2a8 或 0x87c2a0 的 store。分配失败分支 0x7cda1c 无表写入。两处 IAT：0x7cda32 InitializeCriticalSection 槽 0x7e11f4 hint 426，0x7cda4d EnterCriticalSection 槽 0x7e11e8 hint 102。0x87c2a8 的 0x7cd9fc 与 0x7cda04 仅为 cmp 与 lea，0x87c2a0 仅在体外 IAT 槽 0x7cd933。
- 裁定 B H2：0xb782c8 语料四处引用，唯一写入 0x7d06d2 a3c882b700 mov dword ptr [0xb782c8],eax，位于 0x7d0681..0x7d06e1 体，44 行。写入值来自 0x7d06c6 mov eax,[esp+0xc]，非导入槽地址，writer 体内无 IAT 调用。三个 E8 入口 0x7c9461、0x7d1063、0x7d33df 均一 push 后 test eax,eax，但结果处理分别为 85c0;59;75de、85c0;59;0f8504ffffff、85c0;59;7414，包含体行数经主会话更正为 16/125/54（卡报 17/126/55 为多计一个不存在连续地址）。
- 锚点：语料 sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行失败 0；PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。关键字节：0x7cda0e 6a18、0x7cda10 e81bbaffff、0x7cda15 8bf8、0x7cda1a 7508、0x7cda38 893e、0x7d06c6 8b44240c、0x7d06d2 a3c882b700、0x7d06e8 a1c882b700。
- 调度与复算：免费 HY4 任务 2142 申请 80 轮实际 10 轮、2143 申请 80 轮实际 26 轮，均成功无 OVERTIME；主会话 _r350/lead_recompute.txt 73/73 PASS，规则 D 独立复算更正卡面 0x7cda15/0x7cda1a 字节与三处 caller 体行数，两卡实质裁定均维持。
- 卫生：无 gamemd 启动、无整段 detail、无动态推断、无孤儿取证进程，门禁/FACT_INDEX 未改。证据 _r350/EVIDENCE_R350.md。
'''

BOARD_APPEND = '''

## R350 · 2026-12-05 · 0x18 对象布局与回调写入源
- A H2：0x7cd9f5 体 38 行，对 0x18 对象仅 0x7cda38 偏移 0 的 store，无表写入；0x7cda15 更正为 mov edi,eax，0x7cda1a 更正为 jne。
- B H2：0xb782c8 唯一写入 0x7d06d2 值来自 0x7d06c6 mov eax,[esp+0xc] 非导入槽；三调用者结果处理字节各异，体行数更正为 16/125/54。
- 复算：_r350/lead_recompute.txt 73/73 PASS；免费 HY4 2142/2143 用 10/26 轮，无 OVERTIME；证据 _r350/EVIDENCE_R350.md。
- 卫生：无 gamemd 启动，无整段 detail，无孤儿进程，门禁/FACT_INDEX 未改，CR 全保持。
'''

def append_once(tag, text):
    path, exp_cr = FILES[tag]
    b = read_assert(path, exp_cr)
    bak, oldsha = wx_backup(tag, path, b)
    nb = b + text.encode('utf-8')
    assert nb.count(b'\r') == exp_cr, (tag, 'CR changed', nb.count(b'\r'))
    fd = os.open(path, os.O_WRONLY | os.O_TRUNC)
    with os.fdopen(fd, 'wb') as fh:
        fh.write(nb)
    rb = read_assert(path, exp_cr)
    assert rb == nb, (tag, 'readback mismatch')
    print(tag, 'old', len(b), oldsha[:12], 'new', len(rb), sha(rb)[:12], 'cr', rb.count(b'\r'), 'backup', os.path.basename(bak))

append_once('COMMON', COMMON_APPEND)
append_once('LEDGER', LEDGER_APPEND)
append_once('LOCK', LOCK_APPEND)
append_once('BOARD', BOARD_APPEND)

bb = open(FILES['BOARD'][0], 'rb').read()
print('BOARD_LINES', bb.count(b'\n'))
assert bb.count(b'\n') <= 300
print('FOUR_PIECE_WRITE_OK')
