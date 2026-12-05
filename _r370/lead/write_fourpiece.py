from pathlib import Path
import hashlib, datetime, os
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
BASES=ROOT/'lead/next_re_20261117_r14'
BAK=ROOT/'R17_LEAD_BASELINE'
files={
 'R14':(BASES/'R14_COMMON.md',1081),
 'LED':(ROOT/'lead/GOAL_THREE_TARGETS_20261018.md',337),
 'LOCK':(ROOT/'lead/LEAD_LOCK',137),
 'BOARD':(BASES/'STATUS_BOARD.md',0),
}
stamp=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
summary=[]; done=[]
def sha(b): return hashlib.sha256(b).hexdigest()[:12]
for tag,(p,cr) in files.items():
    old=p.read_bytes(); assert old.count(b'\r')==cr,(tag,old.count(b'\r'),cr)
    bak=BAK/f'{stamp}_R370_{tag}_{sha(old)}.bak'
    with open(bak,'xb') as f: f.write(old)
    assert bak.read_bytes()==old
    summary.append(f'{tag}: {p} sha {sha(old)} CR {cr} bak {bak.name}')
    done.append((tag,p,cr,old,sha(old)))
# Build appended sections (LF only, no backticks)
r14='''## 2.657

R370 static: resource-entry identity and 0x40afd0 call-site scanner artifact. Three push immediates 0x77b8c0/0x77c9c0/0x77ced0 are RVAs into exactly one .rsrc leaf each: (16,1,1033,RVA 0x77b5f0,size 0x408), (3,4,1033,RVA 0x77c370,size 0x8a8), (14,161,1033,RVA 0x77cec0,size 0x14). Helper at VA 0x7c978a (RVA 0x3c978a) begins push dword ptr [esp+4] and forwards the argument to character-conversion code; reads at [ebp+8] and 0x61..0x7a / 0x100 checks support string semantics, not an opaque ID. No vtable/object-model upgrade. Raw E8 rel32 scan finds 11 calls to 0x40afd0; chunked disasm_lite finds only 7 because it silently stops early in 25 of 64 chunks; byte-resynchronized decode recovers all 11, and the four missed sites 0x4e0bdc/0x5bea00/0x69cca2/0x6ac810 each decode as genuine direct call 0x40afd0. 7 is a lower bound, not ground truth. Card A task 2212 (24 turns), Card B task 2213 (34 turns), audit task 2214 (8 turns); lead recompute 42/42 PASS. Evidence _r370/lead/lead_recompute.txt, _r370/cardA, _r370/cardB.
'''
led='''## §1704

R370: closed the R369 pending resource-identity question without an object-model claim. Push RVAs 0x77b8c0/0x77c9c0/0x77ced0 map to three distinct .rsrc leaves (types 16, 3, 14; all lang 1033) and helper 0x7c978a reads its first stack argument as character/string data. Corrected the stale 7-vs-11 desync interpretation: chunked disasm_lite silently stops early; all 11 E8 sites to 0x40afd0 are byte-real direct calls, including the four previously labelled desynced. Next: identify the concrete Win32/resource API that consumes each resource leaf and the exact character-conversion routine reached through 0x7c970c, still without a vtable claim. Keep gate/FACT_INDEX unchanged.
'''
lock='''## ZK · R17 第 370 轮（2026-12-06）· 资源叶归属与 E8 扫描器伪失步裁定

本轮续 R369 待办：三枚 push 立即数 0x77b8c0/0x77c9c0/0x77ced0 按 RVA 解释分别命中唯一 .rsrc 资源叶，类型依次 16/3/14，名称 1/4/161，语言均 1033，入口 RVA 与尺寸 0x77b5f0+0x408、0x77c370+0x8a8、0x77cec0+0x14；按 VA 解释才落入 .text 指令字节，R369 的资源判断成立。helper VA 0x7c978a 首指令 push [esp+4] 并调用 0x7c970c，下游有 0x61 至 0x7a 范围检查与 0x100 阈值及 MBCS/Unicode 表读取，判为字符/字符串语义；无虚表槽证据，维持不升级对象模型。第二项裁定：raw E8 扫描得到 11 处调用 0x40afd0，分块 disasm_lite 仅得 7 处，原因不是指令流失步而是 capstone-lite 在 25 个分块内提前静默停止；逐字节重同步解码恢复全部 11 处，四个所谓失步点 0x4e0bdc/0x5bea00/0x69cca2/0x6ac810 均逐字节解为真实 call。派发两张 HY4-free 执行卡（任务 2212 24 轮、2213 34 轮）与一张 deepseek 跨家族审计卡（任务 2214 8 轮），主会话复算 42/42 PASS，审计关于扫描器伪失步的结论已由主会话脚本独立复算确认。落盘 _r370/cardA、_r370/cardB、_r370/lead/lead_recompute.txt。未启动 gamemd.exe，未做整段 detail 反汇编，未做动态推断，未改门禁与 FACT_INDEX，无孤儿进程。
'''
board='''## R370 · 2026-12-06 · 资源叶归属与 E8 扫描器伪失步裁定

- 任务号：2212（HY4-free 执行，申请 80 轮 / 实际 24 轮）交付资源叶与 helper ABI；2213（HY4-free 执行，申请 80 轮 / 实际 34 轮）交付 E8 站点逐字节分析；2214（deepseek 跨家族审计，8 轮）交付 5 项复核及扫描器伪失步修正。
- 结论：三枚 push 值按 RVA 命中唯一 .rsrc 叶（type 16/3/14，lang 1033），helper 0x7c978a 按字符/字符串语义处理首个栈参数，不升级虚表或对象模型。raw E8 11 处调用 0x40afd0 均为真实调用；分块 disasm_lite 的 7 处是提前静默停止造成的漏计，非字节层失步。
- 复算：主会话 _r370/lead/lead_recompute.txt 共 42 项，42/42 PASS；审计结论已按规则 D 由主会话独立复算确认。未启动 gamemd.exe，未用整段 detail，无动态推断，未改门禁/FACT_INDEX，无孤儿进程。
'''
for tag,p,cr,old,h in done:
    add={'R14':r14,'LED':led,'LOCK':lock,'BOARD':board}[tag]
    assert '\r' not in add and '\x60' not in add,(tag,'bad char')
    new=old+add.encode('utf-8')
    assert new.count(b'\r')==cr,(tag,new.count(b'\r'),cr)
    if tag=='LOCK': assert add.startswith('## ZK · R17 第 370 轮（2026-12-06） · ') or add.startswith('## ZK · R17 第 370 轮（2026-12-06）· '),(tag,'bad header')
    if tag=='BOARD': assert new.count(b'\n')<=300,(tag,new.count(b'\n'))
    p.write_bytes(new)
    back=p.read_bytes(); assert back==new and sha(back)==sha(new) and back.count(b'\r')==cr
    print(f'APPENDED {tag} old_sha={h} new_sha={sha(back)} CR={back.count(chr(13).encode())} LF={back.count(bytes([10]))}')
print('ALL FOURPIECE WRITES VERIFIED')
