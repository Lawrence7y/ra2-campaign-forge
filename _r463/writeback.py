#!/usr/bin/env python3
"""R463 four-piece writeback with wx backups, SHA/CR assertions, C16 repin, gate."""
from pathlib import Path
import hashlib, re, subprocess, sys, time, os
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
D=ROOT/'lead/next_re_20261117_r14'
BK=ROOT/'R17_LEAD_BASELINE'
TS=time.strftime('%Y%m%dT%H%M%S')

def sha(b):return hashlib.sha256(b).hexdigest()
def crlf(b):return (b.count(b'\r'),b.count(b'\n'))
EXPECT={
 'R14_COMMON.md':'c534d46c461e22f229fc4d4bc1b63a148b1f87963b494de658a1715e43fd4d52',
 'STATUS_BOARD.md':'d20945cc359661159c8d74a4ec1b25badcbd4812130761f8a92906dc4dead899',
 'BOARD_ARCHIVE.md':'29359693b6278794aaa6ccc026cce5a7376b2394cc98a1b13cab2a5051f73629',
 'check_disc.py':'12e042ef9c2f8accbcea7e291ebbc5c7c2598f61fca8a88deab34d240afc8974',
 'GOAL_THREE_TARGETS_20261018.md':'e0efb23c6fa4313673c8fe1d4d1344fce99dabcac73c0fb208a2916667740089',
 'LEAD_LOCK':'7e45db2680607b2effc230c02cb3bc71b7a40880b1320c740e3f76bc62ba6281',
}
EXPECT_CR={'R14_COMMON.md':1081,'STATUS_BOARD.md':0,'BOARD_ARCHIVE.md':2952,
           'check_disc.py':0,'GOAL_THREE_TARGETS_20261018.md':337,'LEAD_LOCK':137}
def wx_backup(path,tag):
    old=path.read_bytes()
    assert sha(old)==EXPECT[path.name],(path.name,'pre-sha',sha(old))
    assert old.count(b'\r')==EXPECT_CR[path.name],(path.name,'pre-cr',crlf(old))
    bp=BK/(path.name+f'.R463_{tag}_{TS}.wx.bak')
    with open(bp,'xb') as f:f.write(old)
    assert bp.read_bytes()==old
    return bp,old
def atomic_write(path,newdata):
    tmp=path.with_suffix(path.suffix+'.r463tmp')
    with open(tmp,'wb') as f:f.write(newdata);f.flush();os.fsync(f.fileno())
    os.replace(tmp,path)
    rb=path.read_bytes();assert rb==newdata,(path.name,'readback')
    return sha(rb)

R14_ADD='''## 2.751 R17 R463 静态二进制新事实：0x7D0FCF/0x7D1013 双调用合并清栈 H2；0x7CE02C 与 0x7CE014 同型兄弟；0x7CDE0C 后随 esi+0x87C488 虚表调用

- 可区分问题：0x7D0A20 的 11 处直接调用者中未定性的双调用点 0x7D0FCF/0x7D1013 是否呈现 R461 式单一缓冲区游标推进，以及兄弟调用 0x7CE02C 是否与 0x7CE014 同型、0x7CDDDB/0x7CDE0C 是否出现 R461 写回。区分观察：三 push 源、第二个 call 目标、call 后 0x40 内 [esi]/[esi+4]/[ebp+8] 写集合、add esp 立即数。
- 两卡（2532 A HY4-free 请80/re-tool 权威8轮；2533 B HY4-free 请80/权威13轮；均 succeeded、无 OVERTIME）交付 _r463/cardA_evidence.txt+cardA_summary.md、cardB_evidence.txt+cardB_summary.md。卡面自报 4/6 轮与 re-tool num_turns 8/13 差异如实记录，以权威值为准。
- 主会话规则 D 复算 _r463/main_recompute.txt：EXE sha 73201cc0...67476/len 4825360 一致；11 处直接 E8->0x7D0A20 集合与 R460/R461/R462 一致；错锚 0x7D0A21、随机锚 0x7D0A22、deadbeef 命中均 0；函数入口字节命中 2；五个目标点 E8 自身 rel32 全部自洽落 0x7D0A20；裸字节 e84cfaffff/e808faffff/e8ef290000/e8402c0000/e80f2c0000 各命中 1。
- 0x7D0FCF / 0x7D1013：字节模板 mov eax,esi / push eax / push ebx / push edi / call 0x7D0A20，两处仅首 E8 rel32 不同（e84cfaffff vs e808faffff），前缀 8 字节 c672028bc6505357 相同；call 后紧接 push ebx / push [ebp+0xC] / call 0x7CF7E8 / add esp,0x14（3+2 合并清栈），第二个 call 不是 0x7D0A20 也不是对象游标推进。两处 R461 写回签名 sub [esi+4],edi 与 add [esi],edi 均 NOT FOUND，判 H2、两处同一形态。esi/ebx/edi 运行期对象身份与 [ebp+0xC] 实参值静态不可判定（H3 边界）。
- 0x7CE02C 与 0x7CE014：push 形态均为 IMM_SMALL+IMM_GLOBAL+MEM([ebp+0x10] 或 [ebp+0x14])，长度常量 0x6/0x4、全局地址 0xB782B8/0xB782C0，call 后仅 add esp,0xC，R461 写回全缺，判同型兄弟（H2）。0x7CE02C call 后 0x40 内的 ebx/edi/esi 为 pop/lea 等寄存器名，不构成 [esi]/[esi+4] 游标写回；主会话已复算订正卡 B after_w 口径。
- 0x7CDDDB / 0x7CDE0C：push 形态 REG(eax)/MEM 另型，add esp,0x20（两调用合并清栈），R461 写回全缺。0x7CDDDB call 后 mov [esi+0x87C484],eax 与 mov [ebx],eax；0x7CDE0C call 后 mov eax,[ebp-0x18] 按 edi 条件写全局 [0xB782B0]/[0xB782B4]，随后 ff9688c48700 = call dword ptr [esi+0x87C488] —— vt==[esi] 对象模型独立实例，该字节序列全镜像唯一命中 1（0x7CDE2B）。静态只能断言 esi 对象槽 +0x87C488 被调用，不能确定其运行期目标函数（H3）。
- 结论：11 处调用者中已定性 9 处（R461 两处、R462 两处、本轮双调用两处、兄弟两处、本轮另型两处，其中 0x7CE014 跨轮重复计数）；0x7D48B1/0x7D5EDC 仍未逐点定性，下轮可转此二处或封存 0x7D0A20 全链转 vt==[esi] 对象模型其他虚表。未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py；未启动 gamemd.exe、未整段 .text detail、无孤儿进程。

'''.encode()
LED_ADD='''## §1797 R17 第 463 轮台账补记

- 静态主攻：0x7D0FCF/0x7D1013 双调用合并清栈判 H2 同一形态（三 push eax,ebx,edi，第二 call 0x7CF7E8，add esp,0x14，R461 写回全缺）；0x7CE02C 与 0x7CE014 判同型兄弟；0x7CDDDB/0x7CDE0C 另型。主会话规则 D 复算 _r463/main_recompute.txt 校验 EXE sha、11 处集合、五目标点 rel32、反控与写回 NOT FOUND 均通过。
- 新静态事实：0x7CDE2B ff9688c48700 = call dword ptr [esi+0x87C488]，vt==[esi] 对象模型独立实例，字节序列全镜像唯一命中 1；不升格为运行期函数身份。
- 两卡：2532 A（HY4-free 请80/权威8轮）、2533 B（请80/权威13轮）无 OVERTIME；产物 _r463/；卡面自报 4/6 轮与权威值差异已记录。
- 未改 EXE/FACT_INDEX/DISC_RECHECK；未动态；无孤儿。
'''.encode()
LOCK_ADD='''## ACZ · R17 第 463 轮（2026-12-06）· 0x7D0A20 双调用点与兄弟调用 H2 定性，新发现 esi+0x87C488 虚表调用

- 基准：R14_COMMON §2.751 CR=1081 | 台账 §1797 CR=337 | LEAD_LOCK ACZ CR=137 | 看板追加 R463 后 259 行 CR=0 | 归档 CR=2952。
- 本轮卡：2532 A HY4-free 请80/权威8轮（卡面自报4）、2533 B HY4-free 请80/权威13轮（卡面自报6），均 succeeded/OVERTIME 否；主会话规则 D 复算 _r463/main_recompute.txt。
- 静态新事实：0x7D0FCF/0x7D1013 双调用合并清栈判 H2 同一形态，字节模板 mov eax,esi/push eax/push ebx/push edi/call 0x7D0A20，第二 call 0x7CF7E8，add esp,0x14，R461 写回签名两处全缺；0x7CE02C 与 0x7CE014 同型兄弟（IMM+IMM_GLOBAL+MEM 栈参，add esp,0xC，无写回）；0x7CDDDB/0x7CDE0C 另型（REG(eax)，add esp,0x20，无 R461 写回）。
- 新 vt==[esi] 实例：0x7CDE2B ff9688c48700 call [esi+0x87C488]，全镜像唯一命中 1；只断言静态槽被调用，运行期目标不可判定（H3）。
- 主会话复算订正：卡 B after_w=ebx/edi/esi 是 call 后 0x40 内寄存器名（pop/lea），非 R461 游标写回；裁定以主会话逐指令解码为准，H2 不变。11 处集合与 R460/R461/R462 一致。
- 写入：四件套 wx 备份+sha/CR 断言；C16 新增 751 floor 显式重钉；未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py；未启动 EXE/整段 detail；无孤儿。
'''.encode()
BOARD_ADD='''## R17 第 463 轮（2026-12-06）
- 静态主攻：0x7D0FCF/0x7D1013 双调用合并清栈判 H2 同一形态（三 push eax,ebx,edi，第二 call 0x7CF7E8，add esp,0x14，R461 写回全缺）；0x7CE02C 与 0x7CE014 同型兄弟；0x7CDDDB/0x7CDE0C 另型。主会话规则 D 复算 _r463/main_recompute.txt。
- 新静态事实：0x7CDE2B call [esi+0x87C488] 为 vt==[esi] 独立实例，字节 ff9688c48700 全镜像唯一命中 1。
- 两卡：2532 A（HY4-free 请80/权威8轮）、2533 B（请80/权威13轮）无 OVERTIME；卡面自报 4/6 轮与权威值差异已记录。
- 写入四件套 wx 备份+sha/CR 断言；C16 新增 751 floor 显式重钉；未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py；未动态，无孤儿。
'''.encode()

# R14
p=D/'R14_COMMON.md'; _,old=wx_backup(p,'R14')
assert old.endswith(b'\n')
new=old+R14_ADD; assert new.count(b'\r')==1081
h=atomic_write(p,new); print('R14_OK old_sha',sha(old)[:12],'new_sha',h[:12],'cr',crlf(new))

# Board
p=D/'STATUS_BOARD.md'; old=p.read_bytes(); assert sha(old)==EXPECT['STATUS_BOARD.md'] and old.count(b'\r')==0
bp,_=wx_backup(p,'BOARD')
new=old+BOARD_ADD
assert new.count(b'\r')==0 and new.count(b'\n')<=300,('board lines',new.count(b'\n'))
h=atomic_write(p,new); print('BOARD_OK new_lf',new.count(b'\n'),'new_sha',h[:12])

# Ledger
p=ROOT/'lead/GOAL_THREE_TARGETS_20261018.md'; _,old=wx_backup(p,'LEDGER')
new=old+LED_ADD; assert new.count(b'\r')==337
h=atomic_write(p,new); print('LEDGER_OK new_sha',h[:12],'cr',crlf(new))

# LEAD_LOCK
p=ROOT/'lead/LEAD_LOCK'; _,old=wx_backup(p,'LOCK')
new=old+LOCK_ADD; assert new.count(b'\r')==137 and b'## ACZ' in LOCK_ADD
h=atomic_write(p,new); print('LOCK_OK new_sha',h[:12],'cr',crlf(new))

# C16 repin
p=D/'check_disc.py'; _,old=wx_backup(p,'C16')
s=old.decode('utf8')
m=re.search(r"    750: \d+,\n\n\}",s)
assert m,('C16 anchor',s[s.find('C16_FLOORS'):s.find('C16_FLOORS')+80])
floor=len(R14_ADD)
s2=s[:m.start()]+f"    750: {m.group(0).split(':')[1].strip().rstrip(',')},\n    751: {floor},\n\n}}"+s[m.end():]
mm=re.search(r"C16_FLOORS = \{(.*?)\n\}",s2,re.S); assert mm
pairs=dict((int(k),int(v)) for k,v in re.findall(r'(\d+):\s*(\d+)',mm.group(1)))
norm='\n'.join(f'{k}:{pairs[k]}' for k in sorted(pairs))
newsha=hashlib.sha256(norm.encode()).hexdigest()
s2=re.sub(r"C16_FLOORS_SHA256 = '[0-9a-f]{64}'",f"C16_FLOORS_SHA256 = '{newsha}'",s2,count=1)
assert s2.count('\r')==0
h=atomic_write(p,s2.encode('utf8'))
print('C16_OK floor_751=%d new_sha=%s count=%d'%(floor,newsha,len(pairs)))

# Gate regression
r=subprocess.run([sys.executable,'check_disc.py'],cwd=D,capture_output=True,text=True,timeout=180)
out=r.stdout+r.stderr
(ROOT/'_r463/gate_final.out').write_text(out)
print('GATE_RC',r.returncode)
for line in out.splitlines():
    if 'C16d' in line or 'PASS ' in line or 'FAIL' in line or 'C15 content floor' in line or 'C19' in line or 'C20' in line:
        print('GATE:',line[:200])
assert r.returncode==0,('gate failed',out[-2000:])
print('WRITEBACK_ALL_OK')
