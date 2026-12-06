#!/usr/bin/env python3
"""R298FN2 four-piece append with wx backups, sha/CR assertions, single write, readback."""
import hashlib, os, sys, time
B='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
L='/home/t628/projects/ra2-campaign-forge/lead'
TARGETS={
 'r14':(B+'/R14_COMMON.md',L+'/R17_LEAD_BASELINE',1081),
 'ledger':(L+'/GOAL_THREE_TARGETS_20261018.md',L+'/R17_LEAD_BASELINE',337),
 'lock':(L+'/LEAD_LOCK',L+'/R17_LEAD_BASELINE',137),
 'board':(B+'/STATUS_BOARD.md',B+'/R17_LEAD_BASELINE',0),
}
SECTIONS={
 'r14':'\n## 2.535 R298FN2 static: generic memcpy helper and reverse cursor consumer\n'
       '- Q1 0x7ca090 strict body 0x7ca090..0x7ca1ee is 113 rows and 351 bytes with four rep movsd sites at 0x7ca0c3, 0x7ca120, 0x7ca146 and 0x7ca160, byte-tail copies, zero allocator import calls, zero vtable literal stores and zero 0x5518 writes. Exact E8 in-edges 188 with 0x7cfad6 present and fake 0x7ca091 zero. Verdict H1 generic memcpy-like range mover.\n'
       '- Q2 0x7cbe1c strict body 0x7cbe1c..0x7cbeae is 48 rows and 147 bytes, reads cursor globals at 0x7cbe56, 0x7cbe5f and 0x7cbe78 with zero cursor writes, calls 0x7cbec1, 0x7cbed3 twice and 0x7cbeca, has 4 exact E8 in-edges from 0x7cbde4, 0x7cbdf5, 0x7cbe04 and 0x7cbe13, and no forwarding to 0x7c970c. Verdict H2 read-only cursor consumer.\n'
       '- Free cards 1762 21 turns and 1763 6 turns delivered; auditor 1764 dispatched; lead recompute 23/23 PASS plus independent byte-regex cross-check. Evidence _r298/EVIDENCE_R298FN2.md.\n',
 'ledger':'\n## §1585 R298FN2 静态本体：通用 memcpy 辅助与反向游标消费者\n'
       '- 0x7ca090 严格体 113 行 351 字节，四处 rep movsd 加字节尾拷贝，零 allocator 导入调用、零虚表字面量、零 0x5518，精确 E8 入边 188 条含 0x7cfad6，判为通用 memcpy 式范围搬移辅助 H1。\n'
       '- 0x7cbe1c 严格体 48 行 147 字节，三处读取 0xb78bc0/0xb78bbc 且零写入，直接调用 0x7cbec1/0x7cbed3/0x7cbeca，四条精确 E8 入边，判为复用游标对的只读消费者 H2。\n'
       '- 免费卡 #1762 21 轮、#1763 6 轮已交付，审计 #1764 已派发并跟踪；主会话 23/23 PASS 且字节正则独立复算一致。证据 _r298/EVIDENCE_R298FN2.md。\n',
 'lock':'\nAM-297 · R298FN2 静态本体收口. 0x7ca090 严格体 0x7ca090..0x7ca1ee 共 113 行 351 字节，四处 f3a5 rep movsd 位于 0x7ca0c3/0x7ca120/0x7ca146/0x7ca160，配合字节尾拷贝与展开 dword 拷贝；零 allocator 导入调用、零虚表字面量、零 0x5518、零 sub esp。精确 E8 入边 188 条且 0x7cfad6 的 e8b5a5ffff 在列，假地址 0x7ca091 零入边，故判 H1 通用 memcpy 式范围搬移辅助，分配侧写体调用它不改变被调者语义。0x7cbe1c 严格体 0x7cbe1c..0x7cbeae 共 48 行 147 字节，0x7cbe56/0x7cbe5f/0x7cbe78 三次读取 0xb78bc0 与 0xb78bbc 且零写入，0x7cbe6d 取 [esi]、0x7cbe73 间接调用 eax，按 0x7cbe7e 的 73ed 反向遍历函数指针区间；直接 E8 至 0x7cbec1/0x7cbed3/0x7cbed3/0x7cbeca，四条入边来自 0x7cbde4/0x7cbdf5/0x7cbe04/0x7cbe13，假目标 0x7cbe1d 零入边，无转发至 0x7c970c，故判 H2 只读游标消费者。两全局共 10 与 6 处引用，假全局 0xb78bc1/0xb78bbd 零命中。免费执行 #1762 21 轮、#1763 6 轮，审计 #1764 已派发，主会话 23/23 PASS 且第二套字节正则复算一致。E8 解码曾因大端误读导致假阴性，已改为小端有符号 rel32 并通过正控。无 gamemd 启动、无整段 detail、无残留孤儿，门禁与 FACT_INDEX 未改。证据 _r298/EVIDENCE_R298FN2.md。\n',
 'board':'\n## R298FN2 · 静态本体：通用 memcpy 辅助与反向游标消费者\n'
       '- 两问：0x7ca090 是否 memcpy 式搬移辅助；0x7cbe1c 是否 0xb78bc0/0xb78bbc 游标对的写者或转发者。判据为 rep movsd、allocator 导入、vtable/0x5518、精确 E8 入边与全局读写分类。\n'
       '- 结论：0x7ca090 严格体 113 行 351 字节，四处 rep movsd 且零 allocator 与零虚表，188 条入边含 0x7cfad6，判 H1 通用 memcpy。0x7cbe1c 严格体 48 行 147 字节，三次读游标零写入，四条入边且无转发，判 H2 只读消费者。\n'
       '- 免费 #1762 21 轮、#1763 6 轮，审计 #1764 已派发，主会话 23/23 PASS 与第二套字节正则复算一致；无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r298/EVIDENCE_R298FN2.md。\n',
}
def sha(b): return hashlib.sha256(b).hexdigest()
def cr(b): return b.count(b'\r')
for key,(path,bdir,expect_cr) in TARGETS.items():
    stamp=time.strftime('%Y%m%d_%H%M%S')
    old=open(path,'rb').read(); oldsha=sha(old); oldcr=cr(old)
    assert oldcr==expect_cr,(key,'old CR',oldcr,expect_cr)
    bak=os.path.join(bdir,os.path.basename(path)+'.before_r298fn2_'+stamp+'.bak')
    with open(bak,'xb') as f: f.write(old)
    assert sha(open(bak,'rb').read())==oldsha,(key,'backup sha')
    add=SECTIONS[key].encode('utf-8')
    if key in ('r14','ledger','board'):
        assert b'\r' not in add,(key,'CR in LF-only section')
    new=old+add
    with open(path,'wb') as f: f.write(new)
    rb=open(path,'rb').read()
    assert rb==new,(key,'readback mismatch')
    assert sha(rb)==sha(new),(key,'sha readback')
    assert cr(rb)==expect_cr,(key,'CR changed',cr(rb))
    print('OK',key,'oldsha',oldsha[:12],'newsha',sha(rb)[:12],'CR',cr(rb),'lines',rb.count(b'\n'),'backup',os.path.basename(bak))
print('ALL_FOUR_PIECE_OK')
