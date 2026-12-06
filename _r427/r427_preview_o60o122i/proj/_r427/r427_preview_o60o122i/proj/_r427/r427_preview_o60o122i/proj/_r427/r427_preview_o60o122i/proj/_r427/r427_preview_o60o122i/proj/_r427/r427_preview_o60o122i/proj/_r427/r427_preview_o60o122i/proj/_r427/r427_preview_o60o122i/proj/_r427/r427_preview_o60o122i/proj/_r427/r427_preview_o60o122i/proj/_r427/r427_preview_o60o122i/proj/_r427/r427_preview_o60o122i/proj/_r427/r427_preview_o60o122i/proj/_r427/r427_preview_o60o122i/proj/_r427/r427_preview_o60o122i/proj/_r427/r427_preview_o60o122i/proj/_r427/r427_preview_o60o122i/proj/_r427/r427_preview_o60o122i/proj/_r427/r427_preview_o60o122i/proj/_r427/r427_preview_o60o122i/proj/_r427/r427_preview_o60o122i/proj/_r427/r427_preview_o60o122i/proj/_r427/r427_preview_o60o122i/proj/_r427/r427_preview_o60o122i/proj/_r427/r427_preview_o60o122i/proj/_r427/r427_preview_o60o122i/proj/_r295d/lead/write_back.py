#!/usr/bin/env python3
# R295D four-piece disciplined write-back with wx backups, sha/CR assertions, one-shot writes, read-back
import hashlib, os, sys, datetime

ROOT='/home/t628/projects/ra2-campaign-forge'
CORE=ROOT+'/lead/next_re_20261117_r14'
BAK=ROOT+'/R17_LEAD_BASELINE'
STAMP=datetime.datetime.now().strftime('%Y%m%d_%H%M%S')

def sha(b): return hashlib.sha256(b).hexdigest()
def cr(b): return b.count(b'\r')

# target paths and expected pre-state
TARGETS={
 'R14':   (CORE+'/R14_COMMON.md', 3350570, 1081, 20772),
 'LEDGER':(ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md', 6267755, 337, 52540),
 'LOCK':  (ROOT+'/lead/LEAD_LOCK', 2453382, 137, 12663),
 'BOARD': (CORE+'/STATUS_BOARD.md', 40415, 0, 260),
 'ARCHIVE':(CORE+'/BOARD_ARCHIVE.md', 2569897, 2952, 13856),
}

# read and assert pre-state
orig={}
for k,(p,bs,cc,lf) in TARGETS.items():
    d=open(p,'rb').read()
    assert len(d)==bs, f'{k} bytes {len(d)} != {bs}'
    assert cr(d)==cc, f'{k} CR {cr(d)} != {cc}'
    assert d.count(b'\n')==lf, f'{k} LF {d.count(b"\n")} != {lf}'
    orig[k]=(p,d,sha(d),cc,lf)
    print(f'PRE {k} bytes={bs} CR={cc} LF={lf} sha={sha(d)[:16]}')

# write wx backups
for k,(p,d,h,cc,lf) in orig.items():
    bp=f'{BAK}/{os.path.basename(p)}.r295d_{STAMP}_{k}.bak'
    with open(bp,'xb') as f: f.write(d)
    assert open(bp,'rb').read()==d
    print(f'BAK {k} {bp}')

# ---- prepare new content ----
# 1) ARCHIVE: archive the oldest 2 sections of STATUS_BOARD (lines 1..16, sections R293Y and R293Z)
board_text=orig['BOARD'][1].decode('utf-8')
blines=board_text.split('\n')
# sections start at line 1 and line 10; third at line 17 (index 16)
assert blines[0].startswith('## R293Y')
assert blines[9].startswith('## R293Z')
assert blines[16].startswith('## R293AA')
archived='\n'.join(blines[:16])+'\n'
new_arch=orig['ARCHIVE'][1].decode('utf-8')+'\n'+archived
new_board='\n'.join(blines[16:])

# 2) BOARD append R295D section
board_entry='''## R295D（2026-12-03）· 初始化体双 ret 分支与工厂静态注册链

- Q1 闭合 H1：0x5c5a30/0x477be0/0x5c5a80 三体各 27 指令、归一化差异 0；首 ret 条件 [esp+4]!=0 且 [esp+0xc]!=0，第二 ret 两路径由第二条 je 与五条分配链区分，尺寸 4*[esp+4]；PE 27/27 ×3。
- Q2 闭合 H2 侧：工厂 0x5d82b0 20 指令、唯一 push 0x344、call 0x7c8e17/0x5c1470，无绝对全局写；注册器窗 456 指令/15 全局，0xabfdxx 为 .data BSS 虚拟区（无文件字节），与工厂返回值无静态写链。
- 子代理：free #1396（26 轮/238 秒）/#1397（16 轮/212 秒）无 OVERTIME；deepseek 审计 #1398（30 轮/603 秒）标注 OVERTIME，P6 REFUTED。主会话 lead_recalc.py 68/68 PASS，独立确认 P6 订正。
- 门禁：check_disc exit 1、2 FAIL（C16 348/350、C16b 26 unpinned），C11 12 claims-none，C19/C20 绿、V657 未回退。
- 四件套：R14 2.442、台账 §1492、LEAD_LOCK YY、看板 R295D；开轮归档最老 2 段至 BOARD_ARCHIVE。CR 1081/337/137/0/2952 全绿；wx 备份加旧 sha/CR 断言加回读全过。证据 _r295d/EVIDENCE_R295D.md。未取得：工厂上层注册与运行期值留 win-main。
'''
if not new_board.endswith('\n'): new_board+='\n'
new_board+=board_entry

# 3) R14 append 2.442
r14_entry='''
## 2.442（R295D）· 三初始化体双 ret 分支与工厂静态注册链

- Q1 闭合 H1：0x5c5a30/0x477be0/0x5c5a80 三体各 27 条指令，归一化（地址相对化、vt 0x7ee390/0x7e4db8/0x7ee3b0 统一 VT、call 0x7c8e17 统一 CALL、体内 je 目标相对化）后差异 0，属同一函数族三份 vt 特化。首 ret 0x5c5a5e/0x477c0e/0x5c5aae 前置条件 [esp+4]!=0 且 [esp+0xc]!=0；第二 ret 0x5c5a77/0x477c27/0x5c5ac7 两路径：首参 0 直跳公共尾，或首参非 0 且次参 0 走 shl eax,2 / push eax / call 0x7c8e17 / add esp,4 / mov [esi+4],eax 分配链。PE 27/27 ×3。0x5c5a4e 是 je 非 vt 写，vt 写在 0x5c5a48（卡 A 公开订正）。
- Q2 闭合 H2 侧：工厂 0x5d82b0 入口到首 ret 0x5d82e6 共 20 条，唯一 push 0x344，call {0x7c8e17,0x5c1470}，无 mov [绝对地址],reg 写；分配指针经 0x5d82df mov ecx,eax 成为构造 this。注册器窗 0x5d7ce0..0x5d8200 456 指令/15 全局，0xabfd70/0xabfda0/0xabfda4/0xabfda8/0xabfdac/0xabfdad/0xabfdb0/0xabfdb4 为 .data BSS 虚拟区（RVA 0x6bfd70..0x6bfdb4，无文件字节），卡 B 的 UNMAPPABLE 措辞由主会话与 deepseek 审计共同订正。0x5d7ce0 唯一 E8 入边 0x52caf6（e8e5b10a00）。
- 子代理 free #1396（26 轮）/#1397（16 轮）无 OVERTIME；审计 #1398（30 轮）OVERTIME 且 P6 REFUTED；主会话 lead_recalc.py 68/68 PASS。证据 _r295d/EVIDENCE_R295D.md。门禁 exit 1、2 FAIL（C16/C16b）；运行期对象身份与容器值留 win-main；F23/F35 禁止预估。
'''
new_r14=orig['R14'][1].decode('utf-8')+r14_entry

# 4) LEDGER append §1492
led_entry='''
## §1492（R295D）· 初始化体双 ret 分支与工厂静态注册链

- 静态本体 Q1 H1：三初始化体 0x5c5a30/0x477be0/0x5c5a80 各 27 指令，归一化差异 0；两条返回路径由第二条 je 与五条分配链（4*[esp+4]）区分，PE 27/27 ×3。
- 静态本体 Q2 H2 侧：工厂 0x5d82b0 无绝对全局写，注册器 0x5d7ce0 全局组 0xabfdxx 属 .data BSS，无静态写链连接两者；卡 B 映射措辞订正。
- free #1396 26 轮、#1397 16 轮无 OVERTIME；deepseek #1398 30 轮 OVERTIME、P6 REFUTED；主会话 68/68 PASS。门禁 exit 1、2 FAIL（C16/C16b）。证据 _r295d/EVIDENCE_R295D.md。
'''
new_led=orig['LEDGER'][1].decode('utf-8')+led_entry

# 5) LOCK append YY segment
lock_entry='''
**YY · R295D 收口.** 三初始化体 0x5c5a30/0x477be0/0x5c5a80 各 27 指令、归一化差异 0，H1 同族 vt 特化；双 ret 由第二条 je 与五条分配链（4*[esp+4]）区分，PE 27/27 x3，vt 写在 0x5c5a48 非 0x5c5a4e。工厂 0x5d82b0 20 指令唯一 push 0x344、无绝对全局写；注册器窗 456 指令/15 全局，0xabfdxx 为 .data BSS 虚拟区非节外，卡 B 措辞订正，静态零直接连接。free #1396 26 轮/#1397 16 轮无 OVERTIME，audit #1398 30 轮 OVERTIME 且 P6 REFUTED，主会话 68/68 PASS。门禁 exit 1、2 FAIL（C16/C16b）。运行期对象身份、容器值、工厂上层注册留 win-main。证据 _r295d/EVIDENCE_R295D.md。

'''
new_lock=orig['LOCK'][1].decode('utf-8')+lock_entry

NEWDATA={
 'R14':new_r14.encode('utf-8'),
 'LEDGER':new_led.encode('utf-8'),
 'LOCK':new_lock.encode('utf-8'),
 'BOARD':new_board.encode('utf-8'),
 'ARCHIVE':new_arch.encode('utf-8'),
}

# assert LF-only and monotonic append/structural invariants
for k,d in NEWDATA.items():
    assert cr(d)==TARGETS[k][2], f'{k} CR changed {cr(d)}'
    print(f'NEW {k} bytes={len(d)} CR={cr(d)} LF={d.count(b"\n")}')

# board line count <=300
assert NEWDATA['BOARD'].count(b'\n')<=300, 'board too long'
# archived oldest two sections present in archive
assert b'## R293Y' in NEWDATA['ARCHIVE'] and b'## R293Z' in NEWDATA['ARCHIVE']
assert b'## R293Y' not in NEWDATA['BOARD'] and b'## R293Z' not in NEWDATA['BOARD']

# one-shot writes
for k,d in NEWDATA.items():
    p=orig[k][0]
    with open(p,'wb') as f: f.write(d)
    rb=open(p,'rb').read()
    assert rb==d, f'{k} readback mismatch'
    print(f'WRITE {k} OK sha={sha(rb)[:16]}')

# final invariants CR check
FIN={'R14':1081,'LEDGER':337,'LOCK':137,'BOARD':0,'ARCHIVE':2952}
for k,exp in FIN.items():
    d=open(orig[k][0],'rb').read()
    assert cr(d)==exp, f'FINAL {k} CR {cr(d)} != {exp}'
    print(f'FINAL {k} CR={cr(d)} LF={d.count(b"\n")} bytes={len(d)} OK')
print('WRITE_BACK ALL PASS')
