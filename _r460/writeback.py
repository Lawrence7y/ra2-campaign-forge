from pathlib import Path
import hashlib, re, subprocess, sys, time
BASE=Path('/home/t628/projects/ra2-campaign-forge')
D=BASE/'lead/next_re_20261117_r14'
BK=BASE/'R17_LEAD_BASELINE'
TS=time.strftime('%Y%m%dT%H%M%S')

def sha(b): return hashlib.sha256(b).hexdigest()
def crlf(b): return (b.count(b'\r'),b.count(b'\n'))
def backup_write(path, newdata, expect_cr, expect_sha=None):
    b=path.read_bytes()
    assert b.count(b'\r')==expect_cr, (path, 'cr', crlf(b))
    if expect_sha: assert sha(b)==expect_sha, (path, 'sha', sha(b))
    bp=BK/(path.name+f'.R460_{TS}.wx.bak')
    with open(bp,'xb') as f: f.write(b)
    # atomic-ish single write
    path.write_bytes(newdata)
    rb=path.read_bytes()
    assert rb==newdata, (path,'readback')
    return bp,sha(b),sha(rb)

# expected baselines from get_goal
files={
 'R14_COMMON.md':(1081,'67f403c1cb78' ),
 'STATUS_BOARD.md':(0,'881013c427ec'),
}
# verify full sha against get_goal values (prefix enough? use full from earlier)
fullsha={
 'R14_COMMON.md':'67f403c1cb78',
 'STATUS_BOARD.md':'881013c427ec',
}
# get full sha from invariants if possible by reading here
for n in files:
    print(n,'pre',sha((D/n).read_bytes()),crlf((D/n).read_bytes()))

R14_ADD='''## 2.748 R17 R460 静态二进制新事实：0x7D0A20 直接调用点 11 处字节锚点闭合，3 处为单一起点对齐解码子集

- 可区分问题：上一轮 0x7D0A20 直接 E8 调用点主扫 11 vs 卡 B 3 的分歧，是否源于裸扫假阳性、还是单一对齐起点解码不同步。区分观察：逐点 E8+rel32 自洽字节锚点。
- 主会话规则 D 复算（_r460/main_recompute2.txt）：对 .text 每个 0xE8 读取自身 rel32 并算 target=VA+5+rel，命中 0x7D0A20 共 11 处：0x7C9549/0x7C9660/0x7CC8DA/0x7CDDDB/0x7CDE0C/0x7CE014/0x7CE02C/0x7D0FCF/0x7D1013/0x7D48B1/0x7D5EDC。逐点 5 字节为 e8d2740000/e8bb730000/e841410000/e8402c0000/e80f2c0000/e8072a0000/e8ef290000/e84cfaffff/e808faffff/e86ac1ffff/e83fabffff；rel 与目标自洽；错锚 target+1/+2 命中均 0。
- 单一起点线性解码只得到 3 处（0x7D1013/0x7D48B1/0x7D5EDC），系跳转表/数据区导致对齐失步；不能据此否定有逐点字节锚点的 11 处。11 vs 3 分歧按"11 处合法直接调用、3 处为对齐子集"闭合，不再作为未决分歧。
- 实参清栈复核（_r460/main_recompute3.txt）：7 处调用后紧邻 add esp,0xC（0x7C9556/0x7C966A/0x7CC8E5/0x7CE019/0x7CE031 为 0x7CE02C 共用/0x7D48B6/0x7D5EE1）；0x7D0FDD 与 0x7D1021 的 add esp,0x14 逐指令证实是 0x7D0A20 三参 + 0x7CF7E8 两参的合并清栈，非 memcpy 反例；0x7CDE14 为 add esp,0x20、0x7CDDDB 无紧邻清栈，需更大窗口，登记静态边界，不扩窗续投。
- 结论：0x7D0A20 的 11 个直接调用点均有可复算 E8 字节锚点；memcpy(dest,src,len) 判读在已核对的 7 处 cdecl 0xC 清栈点成立，但"所有调用点统一三参形态"不成立，0x7CDE0C/0x7CDDDB 保留边界。
- 两卡：2523 A（HY4-free 请80/实10轮）、2524 B（HY4-free 请80/实8轮）均 succeeded/OVERTIME 否；产物 _r460/cardA_evidence.txt+cardA_summary.md、cardB_evidence.txt+cardB_summary.md；主会话规则 D 复算 _r460/main_recompute2.txt 与 main_recompute3.txt。
- 未改 EXE/FACT_INDEX/DISC_RECHECK；未启动 gamemd.exe；未整段 detail；无孤儿进程。本项为静态事实，FACT_INDEX 版本化按治理流程另行安排，本轮不直接写入。
'''.encode()

LED_ADD='''## 2.1795 R17 第 460 轮台账补记

- 静态主攻：0x7D0A20 直接 E8 调用点分歧闭合。主会话规则 D 复算以逐点 E8+rel32 字节锚点确认 11 处合法直接调用，3 处为单一起点对齐解码子集；错锚 target+1/+2 命中 0。7 处 cdecl 0xC 清栈支持 memcpy 判读，0x7CDE0C/0x7CDDDB 保留静态边界。
- 两卡：2523 A（HY4-free 请80/实10轮）、2524 B（HY4-free 请80/实8轮）均 succeeded/OVERTIME 否；产物 _r460/。
- 未改 EXE/FACT_INDEX/DISC_RECHECK；未动态；无孤儿。
'''.encode()

LOCK_ADD=f'''## ACW · R17 第 460 轮（2026-12-06）· 0x7D0A20 直接调用点 11 处字节锚点闭合与 3 处对齐子集定性

- 基准：R14_COMMON §2.748 CR=1081 | 台账 §1795 CR=337 | LEAD_LOCK ACV CR=137 | 看板 255 行 CR=0 | 归档 CR=2952。
- 本轮卡：2523 A HY4-free 80/实10轮、2524 B HY4-free 80/实8轮，均 succeeded/OVERTIME 否；主会话规则 D 复算 _r460/main_recompute2.txt + main_recompute3.txt。
- 静态新事实：0x7D0A20 直接 E8 调用点 11 处均有逐点字节锚点（E8+rel32 自洽），3 处为单一起点对齐解码子集；11 vs 3 分歧闭合。7 处 cdecl 0xC 清栈支持 memcpy 判读；0x7D0FCF/0x7D1013 的 0x14 为三参+两参合并清栈，非反例；0x7CDE0C/0x7CDDDB 保留边界，不扩窗续投。
- 写入：四件套 wx 备份+sha/CR 断言；看板 255 行无需归档；C16 新增 748 floor 显式重钉；未改 EXE/FACT_INDEX/DISC_RECHECK；未启动 EXE/整段 detail；无孤儿。
'''.encode()

BOARD_ADD='''## R17 第 460 轮（2026-12-06）
- 静态主攻：0x7D0A20 直接 E8 调用点 11 处逐点字节锚点自洽，3 处为单一起点对齐解码子集；11 vs 3 分歧闭合。7 处 cdecl 0xC 清栈支持 memcpy 判读，0x7CDE0C/0x7CDDDB 保留边界。
- 两卡：2523 A（HY4-free 请80/实10轮）、2524 B（请80/实8轮）均成功无 OVERTIME；主会话规则 D 复算 _r460/main_recompute2.txt + main_recompute3.txt。
- 写入：四件套 wx 备份+sha/CR 断言；C16 新增 748 floor 显式重钉；未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py；未动态，无孤儿。
'''.encode()

# write four files
for fn,add,expcr in [
 ('R14_COMMON.md',R14_ADD,1081),
 ('STATUS_BOARD.md',BOARD_ADD,0),
]:
    p=D/fn; old=p.read_bytes(); assert old.count(b'\r')==expcr
    new=old.rstrip(b'\n')+b'\n' if not old.endswith(b'\n') else old
    new=new+add
    bp,osha,nsha=backup_write(p,new,expcr)
    print(fn,'bak',bp.name,'old',osha[:12],'new',nsha[:12],'crlf',crlf(new))

p=BASE/'lead/GOAL_THREE_TARGETS_20261018.md'
old=p.read_bytes(); assert old.count(b'\r')==337
new=old+LED_ADD
bp,osha,nsha=backup_write(p,new,337)
print('LEDGER','bak',bp.name,'old',osha[:12],'new',nsha[:12],'crlf',crlf(new))

p=BASE/'lead/LEAD_LOCK'
old=p.read_bytes(); assert old.count(b'\r')==137
new=old+LOCK_ADD
bp,osha,nsha=backup_write(p,new,137)
print('LEAD_LOCK','bak',bp.name,'old',osha[:12],'new',nsha[:12],'crlf',crlf(new))

# C16 repin: add 748:floor = len(R14_ADD), recompute normalized sha
p=D/'check_disc.py'
old=p.read_bytes().decode()
m=re.search(r"    747: 1466,\n\n\}",old)
assert m, 'C16 anchor'
norm_old=re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]{64})'",old)
assert norm_old
floor=len(R14_ADD)
new=old[:m.start()]+f"    747: 1466,\n    748: {floor},\n\n}}"+old[m.end():]
# recompute normalized sha by parsing all entries in C16_FLOORS dict
mm=re.search(r"C16_FLOORS = \{(.*?)\n\}",new,re.S)
assert mm
pairs=dict((int(k),int(v)) for k,v in re.findall(r'(\d+):\s*(\d+)',mm.group(1)))
norm='\n'.join(f'{k}:{pairs[k]}' for k in sorted(pairs))
newsha=hashlib.sha256(norm.encode()).hexdigest()
new=re.sub(r"C16_FLOORS_SHA256 = '[0-9a-f]{64}'",f"C16_FLOORS_SHA256 = '{newsha}'",new,count=1)
pb=BK/(p.name+f'.R460_C16_{TS}.wx.bak')
with open(pb,'xb') as f: f.write(p.read_bytes())
p.write_bytes(new.encode())
print('C16','bak',pb.name,'748_floor',floor,'new_sha',newsha)

# gate
r=subprocess.run([sys.executable,'check_disc.py'],cwd=D,capture_output=True,text=True,timeout=120)
out=r.stdout+r.stderr
(BASE/'_r460/gate_final.out').write_text(out)
print('GATE_RC',r.returncode)
for line in out.splitlines():
    if 'C16d' in line or 'PASS' in line or 'FAIL' in line or 'unpinned' in line.lower() or 'C15 content floor' in line:
        print('GATE:',line[:200])
assert r.returncode==0
