from pathlib import Path
import hashlib, datetime, os
root=Path('/home/t628/projects/ra2-campaign-forge')
d=root/'lead/next_re_20261117_r14'
ledger=root/'lead/GOAL_THREE_TARGETS_20261018.md'
bk=d/'R17_LEAD_BASELINE'
bk.mkdir(exist_ok=True)
timestamp=datetime.datetime.now().strftime('%Y%m%d_%H%M%S')

def backup(p, tag):
    b=p.read_bytes(); sha=hashlib.sha256(b).hexdigest(); cr=b.count(b'\r')
    bp=bk/f'{p.name}.r517{tag}_{timestamp}.bak'
    with bp.open('xb') as fh: fh.write(b)
    assert bp.read_bytes()==b and hashlib.sha256(bp.read_bytes()).hexdigest()==sha
    return sha, cr, b

def write_assert(p, old_sha, old_cr, new_bytes, target_cr, lf_only=False):
    b=p.read_bytes()
    assert hashlib.sha256(b).hexdigest()==old_sha, f'sha drift {p}'
    assert b.count(b'\r')==old_cr, f'CR drift {p}'
    p.write_bytes(new_bytes)
    r=p.read_bytes()
    assert r==new_bytes and hashlib.sha256(r).hexdigest()==hashlib.sha256(new_bytes).hexdigest()
    assert r.count(b'\r')==target_cr, f'CR target {p}: {r.count(bytes([13]))}'
    if lf_only: assert b'\r' not in r, f'LF only {p}'
    return hashlib.sha256(r).hexdigest(), r.count(b'\r'), r.count(b'\n'), len(r)

sec_common='''
## 2.804（R517 · 2026-12-07）0x887314 写源语义订正与 0xb077b0 双函数调用链分离
R517 以两张 HY4-free 执行卡任务 2756（请80/实12轮159秒，无 OVERTIME）与 2757（请80/实30轮442秒，无 OVERTIME）完成静态取证，主会话独立复算 46/46 PASS 并对 R516 前置结论复算 23/23 PASS。
A 卡订正 R516 的 call_return 宽松归因：0x887314 的 8 处写点中 5 处前驱调用为 FF52xx/FFD2xx 间接虚调用，静态目标不可判；2 处经 E8 到 0x4068e0（1672 处调用站点，叶子无 this 字段写）；1 处到 0x6a70e0（252 指令、4 处全局字节写、无 this 字段写、写回 eax 来自栈参数）。严格语义下无一处目标函数体出现 this 字段写入，H1 对象注入无静态证据，结论为 H2 状态计算与 H4 间接不可判混合，不能收敛到具体 vtable。
B 卡：0x69e180 唯一直接调用站点 0x6be285（rel32 验算到 0x69e180），0x69e430 唯一直接调用站点 0x5b421f（rel32 验算到 0x69e430）；所在函数 0x6be1c0 与 0x5b40b0 的二级调用者集合交集为空，0x69e430 调用点 ecx 未收敛到对象容器，0xb077b0 多角色复用槽 H2 成立。
未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail OOM；无孤儿进程。
'''
sec_ledger='''
## §1850（R517 · 2026-12-07）静态主攻 call_return 归因订正与调用链分离
R517 两张 HY4-free 卡 2756/2757 完成 0x887314 写源与 0xb077b0 调用链取证。A 卡把 R516 的 8 处 call_return 严格订正为 5 处间接虚调用、2 处叶子状态、1 处全局写回，H1 构造证据为 0；B 卡实测两函数唯一直接调用站点与二级调用者零交集，确认 0xb077b0 异源角色。主会话复算 46/46 PASS，数字均先实测后填。
'''
sec_lock='''
## AFA · R17 第 517 轮（2026-12-07）· 0x887314 间接写源订正与 0xb077b0 调用链分离
本轮两张 HY4-free 执行卡 2756（请80/实12轮159秒，无OVERTIME）与 2757（请80/实30轮442秒，无OVERTIME）完成取证，主会话 _r517/main_recompute.txt 46/46 PASS、_r517/r516_prerecheck.txt 23/23 PASS。A 卡订正 R516：0x887314 的 8 处 call_return 中 5 处实为 FF52xx 间接虚调用，2 处到叶子 0x4068e0，1 处到无 this 写的 0x6a70e0；严格 H1 构造证据为 0，结论 H2+H4 混合。B 卡：0x69e180/0x69e430 唯一直接调用站点 0x6be285/0x5b421f，二级调用者交集 0，0xb077b0 异源角色 H2 成立。四件套 wx 备份加 sha/CR/LF 断言写入；看板先归档最早两段再追加 R517；门禁写入前 1 FAIL（C16 既存缺 25 节），写入后复测记录；未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail OOM；无孤儿进程。
'''
sec_board='''## R517（2026-12-07）0x887314 写源订正与 0xb077b0 调用链分离
- 任务2756(A HY4-free 请80/实12轮159秒无OVERTIME)：0x887314 8 处写源 5 间接虚调用、2 叶子 0x4068e0、1 全局写回 0x6a70e0；严格构造证据 0，H1 否证，H2+H4 混合。
- 任务2757(B HY4-free 请80/实30轮442秒无OVERTIME)：0x69e180/0x69e430 唯一直接调用 0x6be285/0x5b421f，二级调用者交集 0；0xb077b0 异源角色 H2。
- 主会话 46/46 和 R516 前置 23/23 PASS；四件套 wx 备份+sha/CR/LF 断言；看板先归档 R418/R419 两段；门禁写入前 C16 既存 1 FAIL；未改 EXE/FACT_INDEX/check_disc.py/判据，未启动 gamemd.exe，无整段 detail OOM，无孤儿。

'''

# 1. Common R14_COMMON.md
p=d/'R14_COMMON.md'; sha,cr,b=backup(p,'common')
assert cr==1081
nb=b.rstrip(b'\n')+b'\n'+sec_common.encode('utf-8')
print('COMMON',write_assert(p,sha,cr,nb,1081))

# 2. Ledger
p=ledger; sha,cr,b=backup(p,'ledger')
assert cr==337
nb=b.rstrip(b'\n')+b'\n'+sec_ledger.encode('utf-8')
print('LEDGER',write_assert(p,sha,cr,nb,337))

# 3. LEAD_LOCK
p=d/'LEAD_LOCK'; sha,cr,b=backup(p,'lock')
assert cr==137
nb=b.rstrip(b'\n')+b'\n'+sec_lock.encode('utf-8')
print('LOCK',write_assert(p,sha,cr,nb,137))

# 4. Board: archive first two sections, then append R517 record
pb=d/'STATUS_BOARD.md'; sha_b,cr_b,bb=backup(pb,'boardpre')
assert cr_b==0
text=bb.decode('utf-8')
lines=text.splitlines(keepends=True)
# first two sections are lines 1..10 (R418 lines1-4 + blank, R419 lines6-9 + blank)
assert lines[0].startswith('## R418') and lines[5].startswith('## R419') and lines[10].startswith('## R420')
archived=''.join(lines[:10])
remaining=''.join(lines[10:])
pa=d/'BOARD_ARCHIVE.md'; sha_a,cr_a,ba=backup(pa,'archpre')
assert cr_a==2952
# archive preserves CR=2952: append LF-only lines
assert '\r' not in archived
nb_a=ba+archived.encode('utf-8')
print('ARCHIVE',write_assert(pa,sha_a,cr_a,nb_a,2952,lf_only=False))
nb_b=(remaining+sec_board).encode('utf-8')
print('BOARD',write_assert(pb,sha_b,cr_b,nb_b,0,lf_only=True))
print('BOARD_LINES',len((remaining+sec_board).splitlines()))
