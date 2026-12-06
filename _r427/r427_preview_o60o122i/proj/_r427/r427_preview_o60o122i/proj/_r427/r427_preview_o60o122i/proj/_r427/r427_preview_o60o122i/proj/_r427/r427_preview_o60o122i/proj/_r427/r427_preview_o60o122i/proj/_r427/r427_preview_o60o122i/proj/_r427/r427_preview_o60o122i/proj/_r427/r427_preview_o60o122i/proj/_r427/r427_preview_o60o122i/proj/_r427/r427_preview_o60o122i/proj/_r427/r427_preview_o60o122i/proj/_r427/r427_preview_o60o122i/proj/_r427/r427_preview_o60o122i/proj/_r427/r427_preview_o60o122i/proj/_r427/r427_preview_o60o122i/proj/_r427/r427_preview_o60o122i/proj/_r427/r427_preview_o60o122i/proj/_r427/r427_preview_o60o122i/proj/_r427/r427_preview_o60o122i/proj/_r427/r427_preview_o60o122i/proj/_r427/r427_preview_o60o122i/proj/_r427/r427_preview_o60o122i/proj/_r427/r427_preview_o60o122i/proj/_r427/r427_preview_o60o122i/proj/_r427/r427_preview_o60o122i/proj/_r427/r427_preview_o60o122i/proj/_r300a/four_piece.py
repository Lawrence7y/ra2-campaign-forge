#!/usr/bin/env python3
"""R300a four-piece append: wx-exclusive backup, assert old sha256 + CR, one-shot write, readback."""
import hashlib, os, datetime
BASE = '/home/t628/projects/ra2-campaign-forge'
D = BASE + '/lead/next_re_20261117_r14'
B = D + '/R17_LEAD_BASELINE'
STAMP = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')

AUDIT_STATUS = '24 turns 436 seconds no OVERTIME with 50 requested and P1-P7 all PASS'

FILES = [
 (D + '/R14_COMMON.md', 'R14_COMMON', 1081,
  '\n## 2.484\n\n'
  'R300a static body evidence. Q1 two tiny functions 0x499cc0 and 0x499da0 write vtables 0x7e5b88 and 0x7e5ba0 into dword ptr [esi]. '
  'PE blocks differ (c09c490050914c0050914c0050914c00 versus a09d490050914c0050914c0000000000), first slots are the two function entries themselves, '
  'and writer bytes c706885b7e00 at 0x499cc9 and c706a05b7e00 at 0x499da9 both end in ret 4, so H1 distinct self-referential initializer variants holds. '
  'Operand references 58 and 52 rows are all mov, direct call/jmp to either entry is zero. '
  'Q2 writes c70604217e00 at 0x45eb78 and c70670207e00 at 0x45eb9a share one ret-delimited function (prev ret 0x45e961, next ret 0x45ebb0, no ret between). '
  'Card B H2 unrelated-classes reading was refuted by lead rule-D: vtable 0x7e2104 and 0x7e2070 share slots 1 through 7 exactly (0x7bbaf0, 0x7bbb90, 0x7bbcf0, 0x7bb050, 0x7bb020, 0x7bbab0, 0x7bb340), '
  'differ only in slot0 (0x4115a0 versus 0x411650), and both slot0 bodies write the common successor vtable 0x7e2198, so the correct reading is shared-tail family variants. '
  'Dispatch slot counts: call dword ptr [eax+0x78] 112 rows, jmp dword ptr [eax+0x10] 3 rows. '
  'Free executors 1565 20 turns 273 seconds and 1566 30 turns 398 seconds, both 80 requested and no OVERTIME; auditor 1567 ' + AUDIT_STATUS + '. '
  'Lead rule-D recompute 7/7 PASS with result sha256 931d500936cab58ca97549693f33dac8ae00195cdfdbfc025c821ee54753b6ab. '
  'Gate recheck still exactly C16 and C16b FAIL. No gamemd launch, no whole-text detail, no orphans; gates and FACT_INDEX untouched. Evidence _r300a/EVIDENCE_R300A.md.\n'),
 (BASE + '/lead/GOAL_THREE_TARGETS_20261018.md', 'LEDGER', 337,
  '\n## §1534\n\n'
  'R300a ledger entry. Static main attack added two vt==[esi] installation families with byte-level evidence. '
  'Self-referential initializer pair: 0x499cc0 writes 0x7e5b88 into [esi] and 0x7e5ba0 is written by 0x499da0; each vtable PE first slot points back to its own writer function entry, '
  'so the two are distinct installer variants rather than one duplicated dump. '
  'Shared-tail family: 0x45eb78 writes 0x7e2104 and 0x45eb9a writes 0x7e2070 in the same ret-delimited function; both vtables have identical slots 1 through 7 and different slot0 entries, '
  'and both slot0 bodies write common successor 0x7e2198, correcting the original unrelated-classes hypothesis to shared-tail family variants. '
  'Lead rule-D recompute P1 through P7 all PASS; auditor 1567 ' + AUDIT_STATUS + '. '
  'Gate recheck unchanged at two FAIL C16 and C16b. No gate or FACT_INDEX edits. Evidence _r300a/EVIDENCE_R300A.md.\n'),
 (BASE + '/lead/LEAD_LOCK', 'LEAD_LOCK', 137,
  '\nZZZZN · R300a 静态本体收口. 0x499cc0/0x499da0 写 0x7e5b88/0x7e5ba0，PE 虚表首槽分别指回各自写入函数，自引用初始化器对，H1。'
  '0x45eb78/0x45eb9a 同函数写 0x7e2104/0x7e2070，slot1-7 完全相同、slot0 为 0x4115a0/0x411650 且两者都写 0x7e2198，卡 B 无关类 H2 被规则 D 否证，订正为共享尾同族变体。'
  'call [eax+0x78] 112 行、jmp [eax+0x10] 3 行。free #1565 20 轮273秒、#1566 30 轮398秒（均申请80无 OVERTIME），audit #1567 ' + AUDIT_STATUS + '。'
  '主会话规则 D 7/7 PASS，门禁复测仍 C16/C16b 两 FAIL。无动态取证、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r300a/EVIDENCE_R300A.md。\n'),
 (D + '/STATUS_BOARD.md', 'STATUS_BOARD', 0,
  '\n## R300a · 静态本体：虚表安装器自引用对与共享尾家族\n'
  '- 开局两问：0x499cc0/0x499da0 是克隆安装器还是不同初始化器？0x45eb78/0x45eb9a 是同生命周期阶段还是无关类？判词前者为自引用初始化器对，后者为共享尾同族变体。\n'
  '- 0x499cc9 c706885b7e00 与 0x499da9 c706a05b7e00；PE 0x7e5b88 首槽 0x499cc0、0x7e5ba0 首槽 0x499da0，指回各自写函数，58/52 行引用全为 mov、直接调用 0。\n'
  '- 0x45eb78 c70604217e00 与 0x45eb9a c70670207e00 同函数（前 ret 0x45e961、后 ret 0x45ebb0、中间无 ret）；0x7e2104 与 0x7e2070 slot1-7 全同、slot0 异且都写 0x7e2198。\n'
  '- call [eax+0x78] 112 行、jmp [eax+0x10] 3 行；free #1565 20 轮273秒、#1566 30 轮398秒（均申请80无 OVERTIME），audit #1567 ' + AUDIT_STATUS + '；lead 规则 D 7/7 PASS，门禁仍 C16/C16b 两 FAIL。无动态取证、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r300a/EVIDENCE_R300A.md。\n'),
]

for path, label, exp_cr, addition in FILES:
    data = open(path, 'rb').read()
    old_cr = data.count(b'\r')
    old_sha = hashlib.sha256(data).hexdigest()
    assert old_cr == exp_cr, (label, 'CR', old_cr, exp_cr)
    bak = os.path.join(B, STAMP + '_R300A_' + label + '.bak')
    fd = os.open(bak, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
    assert hashlib.sha256(open(bak, 'rb').read()).hexdigest() == old_sha
    addb = addition.encode()
    assert b'\r' not in addb and b'`' not in addb, (label, 'LF/backtick')
    new = data + addb
    with open(path, 'wb') as f:
        f.write(new)
    rb = open(path, 'rb').read()
    assert rb == new and rb.startswith(data)
    assert rb.count(b'\r') == exp_cr, (label, 'post CR', rb.count(b'\r'))
    print(label, 'BACKUP', os.path.basename(bak), 'old_sha', old_sha[:16],
          'new_sha', hashlib.sha256(rb).hexdigest()[:16], 'CR', rb.count(b'\r'),
          'LF', rb.count(b'\n'), 'OK')
