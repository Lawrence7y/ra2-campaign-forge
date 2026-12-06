#!/usr/bin/env python3
"""R300 four-piece append with wx backups, sha/CR assertions, single write, readback verify."""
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
 'r14':'\n## 2.471 R300 static: heap table lifecycle cursors and shared 0x14 descriptor walk\n'
       '- Q1 globals 0xb78b8c/0xb78b90 are table-lifecycle cursor state: 0xb78b8c written at 0x7cf7ac (init) and 0x7cfaf8/0x7cfc08 (free path), read at 0x7cfb63; 0xb78b90 written at 0x7cf79c/0x7cfb03 and read at 0x7cfae7/0x7cfdf5, all inside 0x7cf77f or 0x7cf7e8 (ret at 0x7cfb12). 0x87c584 is an independent 0x3f8-bounded index with getter 0x7cf762 and setter 0x7cf768, not the 0x10 descriptor capacity.\n'
       '- Q2 cleanup 0x7cf6ed and free path 0x7cf7e8 share the [base+idx*0x14] walk: 0x7cf70c lea esi,[eax+0xc], 0x7cf719 push [esi] (+0xc handle), 0x7cf728 push [esi+4] (+0x10 span), 0x7cf735 add esi,0x14, 0x7cf739 cmp ebx,[0xb78b94]; free tail 0x7cfa97 push [eax+0xc], 0x7cfaac HeapFree, 0x7cfabd/0x7cfac0 count*0x14, 0x7cfae1 dec count, 0x7cfaf8/0x7cfb03 cursor writeback. IAT: 0x7e127c HeapFree, 0x7e1190 HeapDestroy.\n'
       '- Free cards #1513 29 turns/806s with OVERTIME and #1514 24 turns/246s no OVERTIME; lead recompute 35/35 plus audit recompute 63/63 PASS, zero PE mismatches. Evidence _r300/EVIDENCE_R300_STATIC.md.\n',
 'ledger':'\n## §1521 R300 静态本体：表生命周期游标与 0x14 描述符 walk\n'
       '- 0xb78b8c/0xb78b90 定为游戏堆描述符表生命周期游标，读写同在 0x7cf77f 初始化体与 0x7cf7e8 释放体（ret 0x7cfb12），0x87c584 为独立 0x3f8 上界索引而非 16 容量。\n'
       '- 0x7cf6ed 全表清理与 0x7cf7e8 单描述符释放共享 0x14 步长、+0xc/+0x10 字段与 HeapFree；仅 0x7cf6ed 到 HeapDestroy。\n'
       '- 免费卡 #1513/#1514、审计 #1515，主会话 35/35 与 63/63 PASS。证据 _r300/EVIDENCE_R300_STATIC.md。\n',
 'lock':'\nXXXB · R300 静态本体收口. 0xb78b8c/0xb78b90 定为 16 描述符表生命周期游标（init 写、free 体读写，ret 0x7cfb12 边界已核）；0x87c584 是 0x3f8 上界索引，非描述符容量。0x7cf6ed 与 0x7cf7e8 共享 [base+idx*0x14]、+0xc/+0x10 与 HeapFree，判词 SHARED_DESCRIPTOR_WALK；0x7cf6ed 另有 VirtualFree/HeapDestroy。free #1513 29轮806秒带 OVERTIME、#1514 24轮246秒无 OVERTIME；audit #1515 51轮802秒 OVERTIME error_max_turns 但产物完整，主会话 63/63 PASS 复算。门禁/FACT_INDEX 不动，运行期身份留 win-main。证据 _r300/EVIDENCE_R300_STATIC.md。\n',
 'board':'\n## R300 · 静态本体：表生命周期游标与共享描述符 walk\n'
       '- 开局两问：0xb78b8c/0xb78b90/0x87c584 是否属同一表生命周期；0x7cf6ed 与 0x7cf7e8 是否共享 0x14 walk。判据为读写同函数边界、0x87c584 界值数据流、两体 0x14 步长与 +0xc/+0x10 字段。\n'
       '- 结论：b78b8c/90 属表生命周期游标（0x7cf77f init、0x7cf7e8 free，ret 0x7cfb12），87c584 为独立 0x3f8 界值索引；0x7cf6ed 全表清理与 0x7cf7e8 单释放共享 0x14 walk 与 HeapFree，SHARED_DESCRIPTOR_WALK。\n'
       '- free #1513 29轮806秒 OVERTIME、#1514 24轮246秒无 OVERTIME；audit #1515 51轮 OVERTIME error_max_turns，主会话 63/63 PASS。lead 35/35 PASS，cited PE 零失配。无 gamemd 启动、无整段 detail、无孤儿；门禁/FACT_INDEX 未改。证据 _r300/EVIDENCE_R300_STATIC.md。\n',
}

def sha(b): return hashlib.sha256(b).hexdigest()
def cr(b): return b.count(b'\r')

for key,(path,bdir,expect_cr) in TARGETS.items():
    stamp=time.strftime('%Y%m%d_%H%M%S')
    old=open(path,'rb').read()
    oldsha=sha(old); oldcr=cr(old)
    assert oldcr==expect_cr,(key,'old CR',oldcr,expect_cr)
    bak=os.path.join(bdir,os.path.basename(path)+'.before_r300_'+stamp+'.bak')
    with open(bak,'xb') as f: f.write(old)
    assert sha(open(bak,'rb').read())==oldsha,(key,'backup sha')
    add=SECTIONS[key].encode('utf-8')
    if key in ('r14','ledger','board'):
        # LF-only files: ensure no CR in add, and normalize newlines in old to LF already verified CR=0
        assert b'\r' not in add,(key,'CR in LF-only section')
    new=old+add
    with open(path,'wb') as f: f.write(new)
    rb=open(path,'rb').read()
    assert rb==new,(key,'readback mismatch')
    assert sha(rb)==sha(new),(key,'sha readback')
    assert cr(rb)==expect_cr,(key,'CR changed',cr(rb))
    print('OK',key,'oldsha',oldsha[:12],'newsha',sha(rb)[:12],'CR',cr(rb),'lines',rb.count(b'\n'),'backup',os.path.basename(bak))
print('ALL_FOUR_PIECE_OK')
