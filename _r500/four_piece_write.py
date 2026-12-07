#!/usr/bin/env python3
"""R500: archive 2 earliest board segments, then four-piece append with wx backups, sha/CR assertions, single write, readback."""
import hashlib, json, time
from pathlib import Path
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
SET=ROOT/'lead/next_re_20261117_r14'
BASE=ROOT/'R17_LEAD_BASELINE'
stamp=time.strftime('%Y%m%d_%H%M%S')
log=[]
def wxbak(target, tag):
    b=target.read_bytes()
    bak=BASE/f'{tag}_{stamp}.wx.bak'
    with open(bak,'xb') as f: f.write(b)
    assert hashlib.sha256(bak.read_bytes()).hexdigest()==hashlib.sha256(b).hexdigest()
    return b, bak

# ---- Step 1: archive earliest 2 complete segments (R445 lines 1-4, R446 lines 5-9) ----
board=SET/'STATUS_BOARD.md'
arch=SET/'BOARD_ARCHIVE.md'
bb,bakb=wxbak(board,'R500_PREARCH_BOARD')
ab,baka=wxbak(arch,'R500_PREARCH_ARCHIVE')
assert bb.count(b'\r')==0 and ab.count(b'\r')==2952
lines=bb.split(b'\n')
# find end of R446 segment = line just before the '## R447' heading (1-indexed 10 => index 9)
idx447=next(i for i,l in enumerate(lines) if l.startswith(b'## R447'))
assert idx447==9, idx447   # lines 0..8 are R445+R446 (9 lines), line 9 = R447 head
seg=b'\n'.join(lines[:idx447])+b'\n'
rest=b'\n'.join(lines[idx447:])
assert seg.count(b'## R445')==1 and seg.count(b'## R446')==1 and b'## R447' not in seg
newarch=ab+seg
newboard=rest
assert newarch.count(b'\r')==2952 and newboard.count(b'\r')==0
assert len(newboard.split(b'\n'))-1 == 262-9 == 253
with open(arch,'wb') as f: f.write(newarch)
with open(board,'wb') as f: f.write(newboard)
assert arch.read_bytes()==newarch and board.read_bytes()==newboard
log.append(dict(step='archive',file='STATUS_BOARD.md',bak=str(bakb.relative_to(ROOT)),lf_before=262,lf_after=253))
log.append(dict(step='archive',file='BOARD_ARCHIVE.md',bak=str(baka.relative_to(ROOT)),cr_before=2952,cr_after=2952,moved_lines=9))

# ---- Step 2: four-piece append ----
additions={
 'R14_COMMON.md':('''## 2.788 R17 第 500 轮静态主攻（2026-12-07）
- 两张 HY4-free 执行卡：2644（请80/实38轮7.72分 succeeded，无 OVERTIME）A、2645（请80/实18轮3.48分 succeeded，无 OVERTIME）B；产物在 _r500/cardA/ 与 _r500/cardB/ 四件套。
- A 卡：0x822cf2 相邻标志字节 .data 初值 0x01，41 处字面全部正确边界引用；读写分类 8 读 33 写，写常量仅 0/1（C605 立即写 26、A2 写 al 2、bl 写 5、其他读）。调度卡给出的 0x4ae854/0x4ae861 是伪边界，真实是 0x4ae852 的 88 1d f2 2c 82 00 与 0x4ae85f 的 c6 05 f2 2c 82 00 01；宿主入口 0x4ae750、尾 0x4ae86a、97 条、E8 直接入站 1 处（0x4abfa9）。0x822cf1 四处 A0 宿主入口 0x4d1b76/0x705e0c/0x71c1da/0x71c454，与 T2 写宿主无直接 E8/Jcc/Jmp 边，判 H2 独立标志而非同族状态机。
- B 卡：0x4af27b 字节 ff 10 即 call dword ptr [eax]；前 30 条最后 eax 写入者是 0x4af277 的 8b 01 mov eax,[ecx]，距调用仅 1 条，构成经典虚调用模式；0x4af292 实为 c2 38 00（ret imm16 0x38）非 c3，已纠偏。0x43ae50 后续 14 条到 ret，eax 读 5 处含 push eax 与 call 0x7c8b3d 指针传播，判 H1 堆对象指针获本机静态支持。166 E8 站点中读 eax/al 143 处（联合口径），指针型 0、标量型 10、其他 133，抽样占比不支持类型结论；[eax] 是否真虚表仍需 win-main 动态确认。
- 主会话复算：_r500/main_recompute.json 119/119 PASS；_r500/ruleD_recompute.json 14/14 PASS。口径差异已注明：73 重叠分块 vs 62 固定分块、T2 写常量文本 0/1、403 含 ret 后 nop vs 368 止于 ret、读站点窄法 49 vs 联合法 143，均不影响 H1/H2 判定。
'''),
 'GOAL_THREE_TARGETS_20261018.md':('''## §1834 R17 第 500 轮（2026-12-07）
- task 2644（HY4-free，请80/实38轮7.72分 succeeded）交付 _r500/cardA/ 四件套；task 2645（HY4-free，请80/实18轮3.48分 succeeded）交付 _r500/cardB/ 四件套。
- 主会话独立复算：main_recompute 119/119 PASS；ruleD_recompute 14/14 PASS（多项统计口径差异已注明，核心 H1/H2 结论一致）。
- 静态数字：0x822cf2 字面 41/41 正确边界、8 读 33 写、写常量 0/1、T1 与 T2 宿主直接 E8/Jcc 边 0；0x4af27b ff 10 call [eax]、0x4af277 8b 01 mov eax,[ecx]、0x4af292 c2 38 00 ret imm16、0x43ae50 后续 14 条 eax 读 5 处含 push eax 与 call 0x7c8b3d；0x4aed70 E8 原始入站 166、lite 交集 104、联合读站点 143。
'''),
 'LEAD_LOCK':('''## AEK · R17 第 500 轮（2026-12-07）· 0x822cf2 独立标志 H2 与 call [eax] 虚调用 H1
- 基准：R14 §2.787 / 台账 §1833 / AEJ 轮号基准 / 看板 262 行（本轮先归档 R445/R446 两段）；CR 1081/337/137/0/2952。
- 交付：HY4-free 2644 A（请80/实38轮7.72分 succeeded）与 2645 B（请80/实18轮3.48分 succeeded），产物 _r500/cardA/ 与 _r500/cardB/ 四件套。
- A 卡：0x822cf2 为独立字节标志，41 处字面正确边界、8 读 33 写、写常量仅 0/1；0x4ae854/0x4ae861 伪边界纠偏至 0x4ae852/0x4ae85f，宿主 0x4ae750 到 0x4ae86a；与 0x822cf1 四处 A0 宿主无直接 E8/Jcc 边，判 H2 非同族状态机。
- B 卡：0x4af27b ff 10 call [eax] 前一条 0x4af277 8b 01 mov eax,[ecx]，经典虚调用；0x4af292 ret imm16 0x38（非 c3）纠偏；0x43ae50 后 eax push 并作 call 参数，判 H1 堆对象指针获静态支持，虚表真实性与运行期身份留 win-main。
- 主会话复算：_r500/main_recompute.json 119/119 PASS；_r500/ruleD_recompute.json 14/14 PASS。未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail，无孤儿。
'''),
 'STATUS_BOARD.md':('''## R500（2026-12-07）相邻标志 H2 与虚调用 eax 来源 H1
- 2644 A（HY4-free，请80/实38轮7.72分 succeeded）：_r500/cardA/ 四件套；2645 B（HY4-free，请80/实18轮3.48分 succeeded）：_r500/cardB/ 四件套。
- 主会话 _r500/main_recompute.json 119/119 PASS；ruleD_recompute.json 14/14 PASS；多项统计口径差异已注明，不影响 H1/H2。
- A：0x822cf2 是独立字节标志，41 处正确边界、8 读 33 写、写常量 0/1，与 0x822cf1 无直接控制流边（H2）。B：0x4af277 8b 01 mov eax,[ecx] + 0x4af27b ff 10 call [eax] 经典虚调用，0x4af292 ret imm16 纠偏，0x43ae50 后 push eax 作 call 参数（H1）。
- 看板先归档 R445/R446 两段后追加本轮，现 254 行 <=300；未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail，无孤儿。
'''),
}
plain={'R14_COMMON.md':('lead/next_re_20261117_r14',1081),'GOAL_THREE_TARGETS_20261018.md':('lead',337),'LEAD_LOCK':('lead',137),'STATUS_BOARD.md':('lead/next_re_20261117_r14',0)}
assert len(plain)==4
for name,(rel,expcr) in plain.items():
    p=ROOT/rel/name
    b,bak=wxbak(p,f'R500_{name.replace(".md","")}')
    cr=b.count(b'\r'); assert cr==expcr,(name,'old CR',cr)
    base=hashlib.sha256(b).hexdigest()
    add=additions[name]
    if chr(96) in add: raise SystemExit('backtick in addition: '+name)
    if name=='STATUS_BOARD.md':
        assert b.count(b'\n')<=260,'board still too long'
        assert len((b+add.encode()).split(b'\n'))-1 <=300,'board would exceed 300'
    new=b+add.encode('utf-8')
    with open(p,'wb') as f: f.write(new)
    rb=p.read_bytes(); ncr=rb.count(b'\r')
    assert ncr==expcr,(name,'CR drift',ncr)
    assert rb.startswith(b) and rb.endswith(add.encode('utf-8')),(name,'readback mismatch')
    assert hashlib.sha256(bak.read_bytes()).hexdigest()==base
    log.append(dict(step='append',file=str(p.relative_to(ROOT)),old_sha=base,bak=str(bak.relative_to(ROOT)),cr_before=cr,cr_after=ncr,lf_before=b.count(b'\n'),lf_after=rb.count(b'\n'),added_bytes=len(rb)-len(b)))
    print('PASS',name,'cr',cr,'->',ncr,'lf',b.count(b'\n'),'->',rb.count(b'\n'),'bak',bak.name)
(ROOT/'_r500/four_piece_write.json').write_text(json.dumps(log,ensure_ascii=False,indent=2))
print('ALL PASS, entries=',len(log))
