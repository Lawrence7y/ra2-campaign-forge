#!/usr/bin/env python3
# R337 four-piece append with wx backup and readback verification.
import pathlib, hashlib, datetime, sys
BASE = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
BAK = BASE / 'R17_LEAD_BASELINE'
TS = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')

FILES = {
 'R14': BASE/'lead/next_re_20261117_r14/R14_COMMON.md',
 'LED': BASE/'lead/GOAL_THREE_TARGETS_20261018.md',
 'LOCK': BASE/'lead/LEAD_LOCK',
 'BOARD': BASE/'lead/next_re_20261117_r14/STATUS_BOARD.md',
}
EXPECT_CR = {'R14':1081,'LED':337,'LOCK':137,'BOARD':0}
EXPECT_SHA = {
 'R14':'5027d993ae877f66',
 'LED':'f633b61a0fb2c67c',
 'LOCK':'923186fc45ba25d3',
 'BOARD':'8339309b9787da29',
}

APPEND = {
'R14': "\n## 2.624\n\nR337 static evidence appended: _r337/EVIDENCE_R337.md records that 0xb78b94 has four read-modify-write writers in the whole decoded corpus, not a single mov writer, and that the 0x14-stride record fields +0xc and +0x10 map to VirtualFree and HeapFree argument positions respectively, not to one consecutive call pair; the three GetVersion-derived globals at 0xb781d0/0xb781cc/0xb781c8 have zero decoded readers corpus-wide. No gate or FACT_INDEX edit.\n",
'LED': "\n## §1671\n\nR337 static evidence appended: _r337/EVIDENCE_R337.md records the four-writer verdict for 0xb78b94 with the decoded 0x7cf6f0..0x7cf760 field-to-call mapping and the zero-reader verdict for the three GetVersion globals with PE import and byte anchors. No gate or FACT_INDEX edit.\n",
'LOCK': "\n## YD · R17 第 337 轮（2026-12-05）· 计数全局写者集合与版本全局零读者收口\n- 问题：0xb78b94 的唯一写者是谁，0x14 步长记录 +0xc 与 +0x10 的实际用途是什么；0xb781d0/0xb781cc/0xb781c8 是否有更宽静态读者。区分观察：全语料写者集合与 ret 有界体、字段到调用参数的解码映射、全语料读者计数。\n- 裁定 H2/H1：0xb78b94 全语料 16 处引用，写者 4 个，分别是 0x7cf7a3 and、0x7cfae1 dec、0x7cfebc inc、0x7d0381 dec；a3948bb700 解码与原始字节均 0。字段 +0xc 在 0x7cf719/0x7cf724 推给 0x7cf71b/0x7cf726 的 VirtualFree 调用，+0x10 在 0x7cf728 推给 0x7cf733 的 HeapFree 作 lpMem，0x7cf751 末次调用只推全局。更深处 0x7cf7d5 sub [eax+0xc] 与 0x7cf7fb sub [ecx+0xc]、0x7cf805 shr 0xf 说明 +0xc/+0x10 是 0x1000 页粒度的地址区间起止。三版本全局全语料各 1 引用且均写，读者 0。\n- 锚点：IAT 0x7e127c HeapFree、0x7e1290 VirtualFree、0x7e1190 HeapDestroy、0x7e1288 GetVersion；8d700c=1、83c614=11、a3948bb700=0、a3988bb700=2、a39c8bb700=1、890dd081b700/890dcc81b700/a3c881b700 各 1。语料 sha256 3677ef4c…3555bd6e，PE sha256 73201cc0…f67476，行 1392706，失败 0。\n- 调度与复算：免费 HY4 任务 2099 用 22 轮、2100 用 20 轮，均申请 80 轮且无 OVERTIME；MAX_SUBAGENTS=3 并发两卡。主会话规则 D 独立复算 0xb78b94 16 引用/4 写者、0x7cf6f0..0x7cf760 29 行字段映射、0x7cf7bd..0x7cf88f 页粒度区间、三全局读者 0 与双哈希均 PASS。\n- 卫生：看板 246 行无需归档；无 gamemd 启动、无整段 detail、无动态推断、无孤儿取证进程，门禁/FACT_INDEX 未改。证据 _r337/EVIDENCE_R337.md。\n",
'BOARD': "## R337（2026-12-05）静态收口\n- Q1 H2：0xb78b94 全语料 16 引用、4 个读-改-写者（0x7cf7a3/0x7cfae1/0x7cfebc/0x7d0381），a3948bb700 为 0，否定单一 writer；0x14 步长字段 +0xc 推给 VirtualFree、+0x10 推给 HeapFree 作 lpMem，页粒度区间扫描在 0x7cf7d5/0x7cf7fb/0x7cf805 得到独立佐证。\n- Q2 H1：0xb781d0/0xb781cc/0xb781c8 全语料各 1 引用均为写者，读者 0；IAT 0x7e1288 解析为 GetVersion，三条写者原始编码各 1 次，读者编码 0 次。\n- 调度：免费 HY4 任务 2099 22 轮、2100 20 轮，均申请 80 轮无 OVERTIME；MAX_SUBAGENTS=3 并发两卡，无审计卡；主会话规则 D 双哈希、16 引用、4 写者、29 行字段映射、读者 0 全部 PASS。\n- 产物：_r337/EVIDENCE_R337.md；看板 246 行无需归档，CR 全保持，无 gamemd 启动、无整段 detail、无动态推断、无门禁或 FACT_INDEX 改动。\n",
}

def cr_count(b):
    return b.count(b'\r')

written = []
for key, path in FILES.items():
    old = path.read_bytes()
    old_sha = hashlib.sha256(old).hexdigest()
    old_cr = cr_count(old)
    assert old_cr == EXPECT_CR[key], (key, 'old CR', old_cr, EXPECT_CR[key])
    assert old_sha[:16] == EXPECT_SHA[key], (key, 'old sha', old_sha[:16], EXPECT_SHA[key])
    bakname = '%s_R337_%s_%s.bak' % (TS, key, old_sha[:12])
    bak = BAK / bakname
    with open(bak, 'xb') as bf:
        bf.write(old)
    print('BACKUP', key, bakname, len(old))
    text = APPEND[key]
    assert cr_count(text.encode('utf-8')) == 0, (key, 'append CR')
    with open(path, 'ab') as f:
        f.write(text.encode('utf-8'))
    new = path.read_bytes()
    assert new[:len(old)] == old, (key, 'prefix changed')
    assert new.startswith(old) and new.endswith(text.encode('utf-8')), (key, 'append readback')
    assert cr_count(new) == old_cr, (key, 'new CR', cr_count(new), old_cr)
    if key == 'BOARD':
        lines = new.count(b'\n')
        assert lines <= 300, (key, 'board lines', lines)
        print('BOARD_LINES', lines)
    print('APPENDED', key, 'old', len(old), 'new', len(new), 'CR', cr_count(new))
    written.append((key, old_cr, cr_count(new), hashlib.sha256(new).hexdigest()[:16]))

print('SUMMARY')
for row in written:
    print(*row)
