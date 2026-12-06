import hashlib, os, re, sys, time
ROOT = '/home/t628/projects/ra2-campaign-forge'
D = ROOT + '/lead/next_re_20261117_r14'
BASE = ROOT + '/R17_LEAD_BASELINE'
COMMON = D + '/R14_COMMON.md'
LEDGER = ROOT + '/lead/GOAL_THREE_TARGETS_20261018.md'
LOCK = ROOT + '/lead/LEAD_LOCK'
BOARD = D + '/STATUS_BOARD.md'
ARCHIVE = D + '/BOARD_ARCHIVE.md'
expected = {COMMON: (1081, 3335571), LEDGER: (337, 6260822), LOCK: (137, 2446954), BOARD: (0, 35639), ARCHIVE: (2952, 2563761)}
def sha_bytes(d):
    return hashlib.sha256(d).hexdigest()
def sha(p):
    return sha_bytes(open(p, 'rb').read())
def cr_count(d):
    return d.count(b'\r')
def backup(path):
    data = open(path, 'rb').read()
    oldsha = sha_bytes(data)
    oldcr = cr_count(data)
    assert oldcr == expected[path][0], (path, oldcr)
    assert len(data) == expected[path][1], (path, len(data))
    tag = os.path.basename(path) + '.' + str(int(time.time() * 1000)) + '.r294.bak'
    out = os.path.join(BASE, tag)
    with open(out, 'xb') as f:
        f.write(data)
    assert sha(out) == oldsha
    return out, oldsha
def write_checked(path, newdata, oldcr):
    assert cr_count(newdata) == oldcr, (path, cr_count(newdata), oldcr)
    with open(path, 'wb') as f:
        f.write(newdata)
    after = open(path, 'rb').read()
    assert after == newdata
    assert cr_count(after) == oldcr
    print('OK', os.path.basename(path), 'sha', sha_bytes(after)[:16], 'cr', cr_count(after), 'lines', after.count(b'\n'))

# Initial baseline assertions
for p, (ecr, elen) in expected.items():
    d = open(p, 'rb').read()
    assert cr_count(d) == ecr and len(d) == elen, (p, cr_count(d), len(d))

# Board was already archived twice in earlier dry runs; current 234 lines is below threshold. No further archiving.

common_add = '''

## 2.432 · R294 基类初始化器参数与全局容器构造顺序

- Q1 H1：0x5d89f0 六个静态调用点 0x5d5f62/0x5d6048/0x5d609b/0x5d617c/0x5d61cf/0x5d79f0 均连续 push 同一零寄存器两次，capacity=0、initial count=0 全已知。定义点 0x5d5f35 xor ebx,ebx、0x5d6025 xor edi,edi、0x5d613d xor edi,edi、0x5d75b3 xor ebx,ebx。关键字节 0x5d89f9 3bc2、0x5d8a0e 7424、0x5d8a21 c1e002、0x5d8a24 50、0x5d8a25 e8ed031f00；六个静态调用者均在 0x5d8a0e 跳过分配，非零分支只在 capacity!=0 且 count==0 时存在，不作运行期断言。
- Q2 H2：0x5d7d08 所在函数 0x5d7ce0..0x5d7e49 只对 0xabfda0 装 ecx、对 0xabfdb0 读比较，对 0xabfda0/0xabfda4/0xabfdb0/0xabfdb4 写数 0，是 rebinding-only。分配与 vptr 安装均在 0x5d86d0：base 0x7eed40 于 0x5d86eb、call 0x7c8e17 于 0x5d8704、derived 0x7eed20 于 0x5d8713，顺序实测 base_before_alloc=True、derived_after_alloc=True；基类对照站点 0x5d5b28 先写 base vptr 后 0x5d5b3f call 0x7c8b3d。
- 子代理：free 1357 卡 A 21 轮/5.55 分 H1，free 1358 卡 B 29 轮/6.83 分 H2，均无 OVERTIME；主会话 lead_recalc 30/30 PASS。门禁现态 exit 1、2 FAIL（C16 2.348/2.350、C16b 16 节 unpinned），C11 12 个 claims-none 永不 FAIL id 实测；F23/F35 不裁定、不回填。CR 1081/337/137/0/2952 全绿，未启动游戏，无孤儿。证据 _r294/EVIDENCE_R294.md。
'''

ledger_add = '''

## §1485 · R294 初始化器参数与容器构造顺序

0x5d89f0 六个静态调用点 capacity 与 initial count 全为已知零，零容量路径在 0x5d8a0e 跳过 0x5d8a25 分配；非零分支静态存在但无具体调用者供给，不作运行期断言。0x5d7d08 对全局容器四字段零写，只有 ecx 装地址与 0xabfdb0 读比较，裁 rebinding-only；0x5d86d0 先写 base 0x7eed40、再 call 0x7c8e17、后写 derived 0x7eed20。free 1357 21 轮/5.55 分、1358 29 轮/6.83 分，无 OVERTIME；主会话 30/30 PASS。门禁 2 FAIL 现态与 F23/F35 不可重数维持。证据 _r294/EVIDENCE_R294.md。
'''

lock_add = '''

**DA · R294 静态本体收口.** 基类初始化器 0x5d89f0 六个静态调用点 capacity/count 全零，0x5d8a25 分配分支无具体静态供给；派生站点 0x5d7d08 仅装载 ecx 与读 0xabfdb0，四字段零写，裁 rebinding-only。等价关键顺序：0x5d86eb base 0x7eed40 → 0x5d8704 call 0x7c8e17 → 0x5d8713 derived 0x7eed20。free 1357 21 轮、1358 29 轮无 OVERTIME，主会话 30/30 PASS。运行期分配地址/容器内容留 win-main；F23/F35 禁止预估。证据 _r294/EVIDENCE_R294.md。
'''

board_add = '''## R294 · 初始化器参数与全局容器构造顺序
- Q1 H1：0x5d89f0 六调用点 capacity/count 全零，0x5d8a25 分配分支无具体静态供给；Q2 H2：0x5d7d08 对 0xabfda0/4/b0/b4 零写，仅装 ecx 与读 0xabfdb0，为 rebinding-only。
- 关键顺序 0x5d86eb base 0x7eed40 → 0x5d8704 call 0x7c8e17 → 0x5d8713 derived 0x7eed20；基类对照 0x5d5b28 先 vptr 后 0x5d5b3d free。
- free 1357 21 轮/5.55 分、1358 29 轮/6.83 分无 OVERTIME；主会话 lead_recalc 30/30 PASS。门禁 exit 1、2 FAIL；C11 12 claims-none 永不 FAIL；F23/F35 不裁定不回填。
- 证据 _r294/EVIDENCE_R294.md。未启动游戏，无孤儿，CR 1081/337/137/0/2952 全绿。
'''

for p, add, ecr in [(COMMON, common_add, 1081), (LEDGER, ledger_add, 337), (LOCK, lock_add, 137)]:
    old, oldsha = backup(p)
    new = open(p, 'rb').read() + add.encode('utf-8')
    write_checked(p, new, ecr)
old, oldsha = backup(BOARD)
new = open(BOARD, 'rb').read() + board_add.encode('utf-8')
write_checked(BOARD, new, 0)
assert new.count(b'\n') <= 300, new.count(b'\n')

# Final CR invariants
for p, (ecr, elen) in expected.items():
    d = open(p, 'rb').read()
    assert cr_count(d) == ecr, (p, cr_count(d))
print('ALL_FOURPIECE_OK')
