from pathlib import Path
import hashlib, datetime
root=Path('/home/t628/projects/ra2-campaign-forge')
d=root/'lead/next_re_20261117_r14'
bk=d/'R17_LEAD_BASELINE'
timestamp=datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
def backup(p,tag):
    b=p.read_bytes(); sha=hashlib.sha256(b).hexdigest(); cr=b.count(b'\r')
    bp=bk/f'{p.name}.r517{tag}_{timestamp}.bak'
    with bp.open('xb') as fh: fh.write(b)
    assert bp.read_bytes()==b
    return sha,cr,b
def write_assert(p,old_sha,old_cr,new_bytes,target_cr,lf_only=False):
    b=p.read_bytes(); assert hashlib.sha256(b).hexdigest()==old_sha; assert b.count(b'\r')==old_cr
    p.write_bytes(new_bytes); r=p.read_bytes(); assert r==new_bytes
    assert r.count(b'\r')==target_cr
    if lf_only: assert b'\r' not in r
    return hashlib.sha256(r).hexdigest(),r.count(b'\r'),r.count(b'\n'),len(r)
sec_lock='''
## AFA · R17 第 517 轮（2026-12-07）· 0x887314 间接写源订正与 0xb077b0 调用链分离
本轮两张 HY4-free 执行卡 2756（请80/实12轮159秒，无OVERTIME）与 2757（请80/实30轮442秒，无OVERTIME）完成取证，主会话 _r517/main_recompute.txt 46/46 PASS、_r517/r516_prerecheck.txt 23/23 PASS。A 卡订正 R516：0x887314 的 8 处 call_return 中 5 处实为 FF52xx 间接虚调用，2 处到叶子 0x4068e0，1 处到无 this 写的 0x6a70e0；严格 H1 构造证据为 0，结论 H2+H4 混合。B 卡：0x69e180/0x69e430 唯一直接调用站点 0x6be285/0x5b421f，二级调用者交集 0，0xb077b0 异源角色 H2 成立。四件套 wx 备份加 sha/CR/LF 断言写入；看板先归档最早两段再追加 R517；门禁写入前 1 FAIL（C16 既存缺 25 节），写入后复测记录；未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail OOM；无孤儿进程。
'''
sec_board='''## R517（2026-12-07）0x887314 写源订正与 0xb077b0 调用链分离
- 任务2756(A HY4-free 请80/实12轮159秒无OVERTIME)：0x887314 8 处写源 5 间接虚调用、2 叶子 0x4068e0、1 全局写回 0x6a70e0；严格构造证据 0，H1 否证，H2+H4 混合。
- 任务2757(B HY4-free 请80/实30轮442秒无OVERTIME)：0x69e180/0x69e430 唯一直接调用 0x6be285/0x5b421f，二级调用者交集 0；0xb077b0 异源角色 H2。
- 主会话 46/46 和 R516 前置 23/23 PASS；四件套 wx 备份+sha/CR/LF 断言；看板先归档 R418/R419 两段；门禁写入前 C16 既存 1 FAIL；未改 EXE/FACT_INDEX/check_disc.py/判据，未启动 gamemd.exe，无整段 detail OOM，无孤儿。

'''
p=root/'lead/LEAD_LOCK'; sha,cr,b=backup(p,'lock'); assert cr==137
nb=b.rstrip(b'\n')+b'\n'+sec_lock.encode('utf-8')
print('LOCK',write_assert(p,sha,cr,nb,137))
pb=d/'STATUS_BOARD.md'; sha_b,cr_b,bb=backup(pb,'boardpre2'); assert cr_b==0
text=bb.decode('utf-8'); lines=text.splitlines(keepends=True)
assert lines[0].startswith('## R418') and lines[5].startswith('## R419') and lines[10].startswith('## R420')
archived=''.join(lines[:10]); remaining=''.join(lines[10:])
pa=d/'BOARD_ARCHIVE.md'; sha_a,cr_a,ba=backup(pa,'archpre2'); assert cr_a==2952
assert '\r' not in archived
nb_a=ba+archived.encode('utf-8')
print('ARCHIVE',write_assert(pa,sha_a,cr_a,nb_a,2952))
nb_b=(remaining+sec_board).encode('utf-8')
print('BOARD',write_assert(pb,sha_b,cr_b,nb_b,0,lf_only=True))
print('BOARD_LINES',len((remaining+sec_board).splitlines()))
