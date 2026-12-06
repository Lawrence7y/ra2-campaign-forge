from pathlib import Path
import hashlib, datetime, os

root = Path('/home/t628/projects/ra2-campaign-forge')
base = root / 'lead/next_re_20261117_r14/R17_LEAD_BASELINE'
stamp = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
tag = 'R297AI'

targets = {
    'common': (root / 'lead/next_re_20261117_r14/R14_COMMON.md', 1081),
    'ledger': (root / 'lead/GOAL_THREE_TARGETS_20261018.md', 337),
    'lock':   (root / 'lead/LEAD_LOCK', 137),
    'board':  (root / 'lead/next_re_20261117_r14/STATUS_BOARD.md', 0),
}

adds = {
    'common': (
        '\n## 2.523 R297AI boolean flag thunks and shared vtable class family\n'
        'The 0x723ea0 and 0x723eb0 bodies are three-instruction tail stubs: load [ecx] into eax, write 1 or 0 to byte [ecx+0x2d], then jump through dword ptr [eax+0x48], with one memory write and zero direct E8/E9 calls in each body. Exact decoded E8/E9 in-edges are 10 and 9, including 0x6d17a7 and 0x6d17e5 from the event-id dispatch body; fake targets are zero and 0x6d1770/0x6d0a20 have zero direct edges. Vtables 0x7e195c, 0x7edfac and 0x7f108c all carry slot 0 equal to 0x6d1770 and slot +0x48 equal to 0x6d0a20, with matching TSV and raw dword hit counts 4, 2 and 1. Free executors 1715 took 28 turns and 222 seconds, and 1716 took 15 turns and 657 seconds with an OVERTIME note; lead rule D 90/90 PASS. Evidence _r297ai/EVIDENCE_R297AI.md.\n'
    ),
    'ledger': (
        '\n## §1573 R297AI flag thunks and vtable family\n'
        'Recorded the thin 0x723ea0/0x723eb0 boolean flag wrappers and the shared 0x6d1770/0x6d0a20 slots in three vtables from raw PE and TSV evidence. The lead non-stack +0x2d census is 34 rows in five base groups and 30 ret-bounded bodies; the executor count of 43 includes nine esp stack writes. Lead rule D 90/90 PASS. No FACT_INDEX edit, no gate edit, no estimated value, no dynamic claim.\n'
    ),
    'lock': (
        '\nZ-297 · R297AI 静态本体收口. 0x723ea0 与 0x723eb0 均为三条指令的尾跳壳：mov eax,[ecx]、向 [ecx+0x2d] 分别写 1 与 0、jmp [eax+0x48]，体内各一次内存写且零 E8/E9 直接调用；精确入边分别 10 与 9，含事件分发体 0x6d17a7 与 0x6d17e5，假目标零边，0x6d1770 与 0x6d0a20 零直接边。三张表 0x7e195c/0x7edfac/0x7f108c 的槽 0 均为 0x6d1770、槽 +0x48 均为 0x6d0a20，TSV 立即数与 raw dword 命中数均为 4/2/1。主会话按非栈基址复算 +0x2d 写为 34 行、五组、30 个 ret 界体，执行卡 43 行含 9 个 esp 栈写，属口径差异。免费执行 #1715 28 轮 222 秒无 OVERTIME，#1716 15 轮 657 秒带 OVERTIME 注记；规则 D 90/90 PASS。无 gamemd 启动、无整段 detail、无孤儿，门禁与 FACT_INDEX 未改。证据 _r297ai/EVIDENCE_R297AI.md。\n'
    ),
    'board': (
        'R297AI static main attack close. 0x723ea0 and 0x723eb0 are three-instruction tail stubs writing 1 or 0 to [ecx+0x2d] then jumping through [eax+0x48], each with one memory write and zero direct calls; exact E8/E9 in-edges are 10 and 9 including 0x6d17a7 and 0x6d17e5, fake targets zero, 0x6d1770/0x6d0a20 zero direct edges. Three vtables 0x7e195c/0x7edfac/0x7f108c share slot 0=0x6d1770 and slot +0x48=0x6d0a20 with TSV and raw dword hits 4/2/1. Free executor 1715 28 turns 222 sec, 1716 15 turns 657 sec with OVERTIME note; lead non-stack +0x2d census 34 rows in 30 bodies, rule D 90/90 PASS. No dynamic, no whole-text detail, no orphan, gates and FACT_INDEX untouched. Evidence _r297ai/EVIDENCE_R297AI.md.\n'
    ),
}

expect_sha = {
    'common': 'ecfea721fa60926b817438dc702660d659757935fdad115dabd826fd247a3cf1',
    'ledger': '8c34a75a3ff38eed6bdb6f99e6a44a3688f343e024367ec3cf3823a0ca336406',
    'lock': '6dd9f7a384db56351fa37c37a15e2bfc70dcf12d7575222952ff436c4d5d7d23',
    'board': '6c94bac89601e600fef9ba02247675293de9b3bb342a00de67409f5e5b1a5066',
}

results = []
for key, (path, exp_cr) in targets.items():
    old = path.read_bytes()
    old_sha = hashlib.sha256(old).hexdigest()
    assert old_sha == expect_sha[key], (key, 'old sha mismatch', old_sha)
    assert old.count(b'\r') == exp_cr, (key, 'old CR mismatch', old.count(b'\r'))
    backup = base / f'{path.name}.{tag}.{stamp}.wx.bak'
    with backup.open('xb') as f:
        f.write(old)
        f.flush()
        os.fsync(f.fileno())
    assert backup.read_bytes() == old
    add = adds[key].encode('utf-8')
    assert b'\r' not in add and b'`' not in add
    new = old + add
    assert new.count(b'\r') == exp_cr, (key, 'new CR changed')
    path.write_bytes(new)
    back = path.read_bytes()
    assert back == new and hashlib.sha256(back).hexdigest() != old_sha
    assert back.count(b'\r') == exp_cr
    results.append((key, str(path), backup.name, len(old), len(back), back.count(b'\n'), back.count(b'\r'),
                    hashlib.sha256(back).hexdigest()))

for r in results:
    print(r)
