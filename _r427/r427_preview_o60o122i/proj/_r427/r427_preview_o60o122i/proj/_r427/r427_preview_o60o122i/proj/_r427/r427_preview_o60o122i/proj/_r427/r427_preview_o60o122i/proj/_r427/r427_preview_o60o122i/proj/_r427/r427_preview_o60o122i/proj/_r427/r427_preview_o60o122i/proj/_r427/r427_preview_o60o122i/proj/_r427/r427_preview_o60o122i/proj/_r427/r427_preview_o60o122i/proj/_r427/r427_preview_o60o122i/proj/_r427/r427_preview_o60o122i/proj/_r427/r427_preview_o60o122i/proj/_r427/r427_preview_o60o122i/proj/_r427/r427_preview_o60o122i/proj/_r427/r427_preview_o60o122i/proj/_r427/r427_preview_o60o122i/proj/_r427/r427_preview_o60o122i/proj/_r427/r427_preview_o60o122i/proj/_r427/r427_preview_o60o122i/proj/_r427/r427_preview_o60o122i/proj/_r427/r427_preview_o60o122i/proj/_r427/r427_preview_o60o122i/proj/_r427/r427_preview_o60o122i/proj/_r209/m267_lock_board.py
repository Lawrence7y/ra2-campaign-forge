# -*- coding: utf-8 -*-
"""R209S18 m267：LEAD_LOCK QZX + STATUS_BOARD 第十八段（>=260 行先归档最早两段）"""
import os,hashlib,re
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead','next_re_20261117_r14')
BAS=os.path.join(ROOT,'lead','R17_LEAD_BASELINE')
def bak(path,tag):
    b=os.path.join(BAS,'%s.before_r209_s18_%s_20261129.bak'%(os.path.basename(path),tag))
    data=open(path,'rb').read()
    with open(b,'xb') as f: f.write(data)
    return len(data)
# ---------- LEAD_LOCK QZX ----------
LP=os.path.join(ROOT,'lead','LEAD_LOCK')
n0=bak(LP,'LOCK')
raw=open(LP,'rb').read()
assert raw.count(b'\r')==137 and len(raw)==1694239
LOCK="""
### QZX · R209S18（2026-11-29）0x6bb9a0 唯一调用者 = WinMain + 体界订正 + 0x7f7c70 = IID_IPersist

**QZX1. 主线结论（第一优先项）.** ① **0x6bb9a0 的唯一调用者是 WinMain**：全 .text E8/E9 rel32 目标恰为该地址的站点**恰 1 个** = **0x7cd8ea**（`E8 B1 E0 EE FF`，rel32=-1122127），位于 PE 入口 **0x7cd80f**（Characteristics=0x032f 未置 0x2000、Subsystem=2）体内；入口体 CFG 81 条 / 253 B / 唯一 `ret` 0x7cd90b，四实参 = `WinMain(GetModuleHandleA(NULL), 0, [ebp-0x64], nCmdShow)`。**R209S17 的「E8 站点 0」是假阴性**。② **根因**：`disasm_lite` 遇不可解码字节即整块静默放弃（块 0x7c1000 只解 7002 条即停在 0x7c5d91，下一字节 0x7c5d92=0xFE；同块 strict+skipdata 解 23361 条）⇒ 站点计数必须同时声明 skipdata **与**块大小（块 0x4000 命中 / 0x10000 起漏）。③ **体界订正** 0x6bb9a0..**0x6be1b5**（10261 B / 2937 条 / 7 个 ret / 围栏 8×0x90），据此撤回「尾部线性失步」与「0x6bec44 是函数尾」两说。④ **0x7f7c70 = {0000010C-…} = IID_IPersist**（三线证据：data1/连续 OLE IID 表/4 个分发器宿主 0x410260·0x4f6830·0x5125a0·0x55a9b0）。⑤ **QI 分发器族 82 体**：77 同构体（步长 0x180 / 39 条 / 101 B / 序列 IUnknown→IClassFactory）+ 5 异类（0x410260、0x5125a0、0x49ff80、0x4a2990、**0x41eaf1 为 ret 8 假阳**）。⑥ **0xa8e8c8 在 .data BSS 尾**（无文件背书，全镜像 2 站点 0x4e7ce2 / 0x6bc436）⇒ 类型静态不可定。

**QZX2. 负结论.** .rsrc **113 叶 / RT_STRING(6)=0 / 全镜像 GUID 文本 0 / CLSID 字面量 8** ⇒ 「用资源串表给 78 个 CLSID 命名」这条路关死。

**QZX3. 自错.** ① 「首终止指令即停」第三次咬人（0x410260 报 7 条真值 60、0x6bd8a1 误判失步、0x6bec44 误当尾），改 CFG 口径后自洽；② 执行员 #671 的「0x7f7c90 = 零 GUID」是错的（data4=C000-000000000046，实为 IID_IUnknown），其 4/64 两站点数复现成立；③ m221 体界把围栏后函数并入；m227 的 lite/objdump 口径不可比未采纳；④ m234 首版把 BSS 地址当可读地址。

**QZX4. 判据与执行面.** `_r209/s18_FINAL.py` **20 断言 20 PASS / 0 FAIL**（正控 sha256/PE 头/正目标 + 反控 0x6bb9a1→0、0xa8e8c8 不在 77 族地址域）。执行员 **#670**（hy4）**failed/error_max_turns（61 回合 / 8.57 分超预算）**，产物可用，主会话独立复算其 .rsrc 表与 78 rclsid 逐位一致（仅 type16 308→**1032** 订正）；**#671**（hy4）**succeeded（24 回合 / 8.0 分，有 OVERTIME）**。跨家族审计 **#672**（deepseek）**本轮内未返回**（两次 wait 超时），按 §2.12 规则 D 不采信其任何未复算主张，全部结论主会话独立复算，审计卡 `_cards/r209s18_audit.md` 落盘待下轮回收。

**QZX5. 落盘.** FACT_INDEX **V619**（F59 [已证]；sha256 `cc0d40f952bd264e52d1d72e9224d46ad77f64703f93d449d8c0e32c82c5efa6`、383135 B、59 数据行）；指针 V618→V619；三处重钉 facts_floors（MASTER `7fdaeb26…`→`ba656aa2…`）/ gate_runner（V619）/ check_disc（C16 新增 **255: 5404**、表项 247、`C16_FLOORS_SHA256`→`79edaa40…`）。**三门禁 exit 0**：check_disc（C19 `cc0d40f9/383135/V619`、C20 三路一致、C16 247 节 pinned 247 / unpinned 0）、facts_floors（D0-D10 全 PASS）、gate_runner（G1=G2=G3=ok）。**先红后绿如实记录**：check_disc 首跑 **FAIL C16 254 节 9684<9685**（末节变非末节的换行边界效应），显式重钉 9685→9684 并重算 sha 后转绿；facts_floors 首跑 **D10 三条 FAIL**（指针仍指 V618，属「先写目录后改指针」正常中间态），改指针后转绿。

**QZX6. 未取得.** ① 0xa8e8c8 类型 + 78 段注册返回值消费链（0x7cbddc→0x7cbe1c）需动态；② IPersist 的「0x010C→名字」依赖 OLE 规范，只认镜像内证据应记 strong（已写入 F59 limitations）；③ 0x4f6830 / 0x55a9b0 入口是序言字节族反推，无 E8 指向，待调用图实证；④ 0x7b86b0 语义未定名；⑤ 审计 #672 待回收。
"""
b=raw.decode('utf-8')
assert b.endswith('\n')
nb=b+LOCK.lstrip('\n')
assert nb.count('\r')==137
with open(LP,'wb') as f: f.write(nb.encode())
chk=open(LP,'rb').read()
assert chk.count(b'\r')==137
print('LEAD_LOCK QZX：%d -> %d B，CR=%d'%(n0,len(chk),chk.count(b'\r')))
