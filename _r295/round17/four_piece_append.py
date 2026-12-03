#!/usr/bin/env python3
"""R295 round17 guarded board archive + four-piece append. wx backups, sha/CR checks."""
import os, hashlib, time

ROOT = '/home/t628/projects/ra2-campaign-forge'
BASE = ROOT + '/lead/next_re_20261117_r14'
COMMON = BASE + '/R14_COMMON.md'
LEDGER = ROOT + '/lead/GOAL_THREE_TARGETS_20261018.md'
LOCK = ROOT + '/lead/LEAD_LOCK'
BOARD = BASE + '/STATUS_BOARD.md'
ARCH = BASE + '/BOARD_ARCHIVE.md'
BK = ROOT + '/R17_LEAD_BASELINE'
STAMP = time.strftime('%Y%m%dT%H%M%S')

def rd(p): return open(p, 'rb').read()
def sha(b): return hashlib.sha256(b).hexdigest()
def bak(p, label):
    b = rd(p)
    dest = '%s/%s_R295R17_%s_%s.bak' % (BK, STAMP, label, sha(b)[:10])
    with open(dest, 'xb') as f: f.write(b)
    assert sha(rd(dest)) == sha(b), dest
    print('BAK', dest)
    return b
def wr(p, new, old, exp_cr, exp_lines=None):
    cur = rd(p)
    assert sha(cur) == sha(old), 'changed before write: ' + p
    assert old.count(b'\r') == exp_cr, 'old CR: ' + p
    assert new.count(b'\r') == exp_cr, 'new CR: ' + p
    if exp_lines is not None:
        assert len(new.decode('utf-8').splitlines()) == exp_lines, 'lines: ' + p
    tmp = p + '.tmp_r295r17'
    with open(tmp, 'wb') as f: f.write(new)
    os.replace(tmp, p)
    got = rd(p)
    assert sha(got) == sha(new), 'readback: ' + p
    print('WR', p, 'CR', got.count(b'\r'),
          'lines', len(got.decode('utf-8').splitlines()), 'sha', sha(got)[:12])

common = (
"## 2.463 R295 round17 static: dispatch reachability of callerless first-slot entries and shared-constructor status of cross-type bodies\n\n"
"Question A: the 22 round16 callerless out-of-line vt pointer-store bodies have semantic entries at offset 0 of strict 23 COL vt tables; are any reachable through a static register-indirect call whose base register carries a stack-slot store of that exact table base. DISPATCH_VERDICT=H2: among 4307 register-indirect calls with displacement 0..24, only displacement 0 can target the first-slot entries, and zero complete chains exist consisting of immediate table-base write to a stack slot, same-slot load into the call base register, and register-indirect call. Question B: are the 17 cross-type caller bodies genuine shared constructors. SHARED_CTOR_VERDICT=H1: 10 bodies have two distinct RTTI-typed vt stores at the same this-relative offset in one store function body, 7 have types only at different member offsets or separate store bodies, 0 indeterminate; largest distinct-name body is 0x5add10 with 7 names but different-this. Examples: store body 0x5cc760 writes 0x7ee8e8 MSAnim and 0x7ee988 MSBinkAnim both from 0x5cc768 8bf1 mov esi,ecx; store body 0x5ce632 writes 0x7ee8e8 and 0x7eea2c from 0x5ce649 8bf1. Free exec #1480 hy4flash-free 31 turns 405 seconds no OVERTIME delivered A; #1481 hy4flash-free 40 turns 690 seconds OVERTIME 11.5 min versus 8 min budget delivered B. DeepSeek audit #1482 and same-card retry #1483 both failed at 51 turns with error_max_turns and OVERTIME 17.58 min and 9.57 min respectively, no AUDIT.md, no audit conclusion adopted. Lead rule-D base recompute 31 PASS 0 FAIL and new verdict recompute 24 PASS 0 FAIL independently confirmed both verdicts and all controls; three lead-script implementation mismatches were corrected before final pass. Card A checks 18/0 with 17997/17997 cited-byte PE self-check; card B checks 17/0 with 58/58 cited-byte consistency. Positive controls 0x5cbd8d and synthetic chain or same-this case pass; negative controls fake 0x7eeb00 fail as expected. Evidence _r295/round17/EVIDENCE_R295_ROUND17.md. Gate and FACT_INDEX untouched.\n\n")

ledger = (
"## §1513 R295 round17：callerless 首槽入口的静态派发可达性与跨类型共享构造器\n\n"
"问题 A：round16 的 22 个 callerless 首槽入口是否经静态寄存器间接调用的栈槽 provenance 链可达。DISPATCH_VERDICT=H2：4307 个 disp 0..24 的寄存器间接调用中，只有 disp 0 能命中首槽入口；按同函数 ret/int3 窗口搜索表基址立即数写栈槽、同槽载入 call 基寄存器、寄存器间接调用三段链，合格链为 0。问题 B：17 个跨 RTTI 类型 caller body 是否真为共享构造器。SHARED_CTOR_VERDICT=H1：10 个 body 在同一 store 函数体同一 this 相对偏移写两个不同 RTTI 名字，7 个仅分布在不同成员或不同 store body，0 个不定；0x5add10 有 7 名但判 different-this。例：0x5cc760 的 [esi] 写 0x7ee8e8/0x7ee988 同源于 0x5cc768 8bf1；0x5ce632 的 [esi] 写 0x7ee8e8/0x7eea2c 同源于 0x5ce649 8bf1。free #1480 31轮405秒无 OVERTIME，#1481 40轮690秒带 OVERTIME；audit #1482 与同卡重试 #1483 均 51 轮 error_max_turns 失败并带 OVERTIME，无 AUDIT.md，不采信审计结论。主会话基础复算 31/0、新判据复算 24/0。正控 0x5cbd8d 与合成控通过，负控 0x7eeb00 失败。证据 _r295/round17/EVIDENCE_R295_ROUND17.md。门禁/FACT_INDEX 不动。\n\n")

lock = (
"ZZA · R295 第十七轮静态收口. 22 个 callerless 首槽入口的指令级派发链：4307 个 disp 0..24 间接调用中只有 disp 0 可命中首槽入口，搜索表基址立即数写栈槽、同槽载入 call 基寄存器、寄存器间接调用三段链，合格链 0，DISPATCH_VERDICT=H2。17 个跨类型 caller body 的同 this 判据：10 个 body 在同一 store 函数体同一 this 偏移写两个不同 RTTI 名字，7 个 different-this，0 个 indeterminate，SHARED_CTOR_VERDICT=H1；例 0x5cc760 [esi] 写 MSAnim/MSBinkAnim 同源于 0x5cc768 8bf1。free #1480 31轮405秒无 OVERTIME、#1481 40轮690秒带 OVERTIME 11.5 分；audit #1482 与同卡重试 #1483 均 51 轮 error_max_turns 且带 OVERTIME，无产物，不采信。主会话基础复算 31/0、新判据 24/0，正控 0x5cbd8d 与合成控通过，负控 0x7eeb00 失败。证据 _r295/round17/EVIDENCE_R295_ROUND17.md。门禁与 FACT_INDEX 不动，运行期身份留 win-main。\n\n")

board = (
"## R295-round17（2026-12-03）· 静态本体：callerless 首槽派发链与跨类型共享构造器\n"
"- 待答问题：22 个 callerless 首槽入口是否有同函数静态栈槽 provenance 派发链；17 个跨类型 caller body 是否为同 this 共享构造器。判据分别是三段指令链与同 store body 同 this 偏移双 RTTI 写。\n"
"- A 卡 #1480 hy4flash-free 31/80 轮 405 秒无 OVERTIME：DISPATCH_VERDICT=H2；4307 个 disp0..24 间接调用仅 disp0 命中首槽入口，完整三段链 0；正控 0x5cbd8d 与合成链通过，负控 0x7eeb00 失败；18/0，字节自检 17997/17997。\n"
"- B 卡 #1481 hy4flash-free 40/80 轮 690 秒带 OVERTIME 11.5 分：SHARED_CTOR_VERDICT=H1；17 个跨类型 body 中 same-this 10、different-this 7、indeterminate 0；0x5cc760 与 0x5ce632 给出同源于 mov esi,ecx 的双 [esi] 写；17/0，字节一致 58/58。\n"
"- 审计 #1482 与同卡重试 #1483 deepseek/audit 均 51 轮 error_max_turns，分别 17.58 分和 9.57 分带 OVERTIME，无 AUDIT.md，不采信其结论。主会话规则 D 基础复算 31/0，新判据复算 24/0，修正三处 lead 脚本实现问题后全通过。\n"
"- 证据 _r295/round17/EVIDENCE_R295_ROUND17.md；四件套 2.463/§1513/ZZA/本条；开局看板 264 行先归档最早两段。门禁/FACT_INDEX 不动，无游戏启动，无整段 detail 反汇编，无孤儿。\n"
"- 下轮待办：静态继续沿首槽入口外推到完整 161 槽值的同函数栈槽 provenance 派发链并对 10 个 same-this body 逐项产出 store 地址、字节与 this 源；次优先门禁 C16/C16b 自然真实行、C10 GATE_VER 现态、C11 十二永不 FAIL id；台账 F24/F29 正文精度审计与 F23/F35 grade 裁定，coverage.tsv/function_atlas.tsv 不可读禁止预估回填；运行期对象身份留 win-main。\n\n")

for txt, name in [(common,'common'),(ledger,'ledger'),(lock,'lock'),(board,'board')]:
    assert b'\x60' not in txt.encode('utf-8'), 'backtick in ' + name

bc = bak(COMMON,'COMMON')
bl = bak(LEDGER,'LEDGER')
bk = bak(LOCK,'LOCK')
bb = bak(BOARD,'BOARD')
ba = bak(ARCH,'ARCHIVE')

btxt = bb.decode('utf-8')
lines = btxt.splitlines(True)
idxs = [i for i, l in enumerate(lines) if l.startswith('## ')]
assert len(lines) == 264 and len(idxs) >= 3, (len(lines), len(idxs))
cut = idxs[2]
moved = ''.join(lines[:cut]); remain = ''.join(lines[cut:])
assert moved.startswith('## ')

wr(ARCH, ba + moved.encode('utf-8'), ba, 2952)
wr(BOARD, remain.encode('utf-8') + board.encode('utf-8'), bb, 0,
   len(remain.splitlines()) + len(board.splitlines()))
wr(COMMON, bc + common.encode('utf-8'), bc, 1081)
wr(LEDGER, bl + ledger.encode('utf-8'), bl, 337)
wr(LOCK, bk + lock.encode('utf-8'), bk, 137)
print('FOUR_PIECES_OK')
