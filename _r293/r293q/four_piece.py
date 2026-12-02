#!/usr/bin/env python3
# R293Q four-piece append: wx exclusive backup -> assert old sha/CR -> single write -> readback.
import hashlib, datetime
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'R17_LEAD_BASELINE'
STAMP = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')

FILES = {
 'r14': (ROOT/'lead/next_re_20261117_r14/R14_COMMON.md', 1081),
 'ledger': (ROOT/'lead/GOAL_THREE_TARGETS_20261018.md', 337),
 'lock': (ROOT/'lead/LEAD_LOCK', 137),
 'board': (ROOT/'lead/next_re_20261117_r14/STATUS_BOARD.md', 0),
}

ADD = {
'r14': """

## 2.388（R293Q：CCINIClass +0x38 字段身份与 0x7eed20 的 DynamicVectorClass 归属）

构造 0x5d5b60 与惰性初始化 0x5d67b0 内 +0x38 恰四处 dword store：0x5d5bde/0x5d681d 存 ebx=0，0x5d5c32/0x5d6839 存寄存器指针；slot-0 vptr install 三处为 0x5d5be1=0x7eed60、0x5d5c23/0x5d6826=0x7e1af4，无 vtable 立即数写入 +0x38。lazy guard 0x5d67b7 33db / 0x5d67bd 395f38 / 0x5d67c0 0f85bf000000 目标 0x5d6885。析构 0x5d5d59 读 [esi+0x38]、0x5d5d60 mov edx,[ecx]、0x5d5d64 ff12 call [edx]，证实 pointee 首 dword 被当 vptr 做带 1 参数虚调用。0x7eed20 的 RTTI：0x7eed18=0x83079c 名串 MultiplayerDialogSettings，0x7eed1c=0x806f28=COL，TD=0x8307f0，name=?$DynamicVectorClass@PAVMultiplayerGameMode@@@@；symbols.json 中 vtable_va=0x7eed20 恰 1 类，七槽逐项一致；第 8 dword 0x7eed3c=0x806f58 是相邻 0x7eed40 基类 vtable 的 COL。0x5d8713 唯一写 0x7eed20 到新对象偏移 0；调度卡假设的 0x5d6839 实为 897738，已证伪。task 1182/1183 hy4flash-free 实跑 28/50 轮（申请 80，1183 标 OVERTIME），1184 deepseek 28 轮标 OVERTIME 交付 14 CONFIRMED/2 PARTIAL/0 REFUTED，两条 PARTIAL 均属审计提问措辞错误；主会话 56 PASS/0 FAIL。证据 _r293/r293q/EVIDENCE_R293Q.md。
""",
'ledger': """

## §1441（R293Q：+0x38 成员指针字段与 0x7eed20 的 DynamicVectorClass 归属）

静态可判：+0x38 四处 dword store 全为寄存器源（零或分配器指针），无 vtable 立即数；构造与惰性初始化的 slot-0 安装为 0x7eed60 与 0x7e1af4。析构 0x5d5d59/0x5d5d60/0x5d5d64 经 +0x38 pointee 首 dword 间接虚调用，排除第二 vptr install 解释并支持独立多态成员对象。0x7eed20 为 ?$DynamicVectorClass@PAVMultiplayerGameMode@@ 的 vtable（七槽逐项一致，COL 0x806f28，TD 0x8307f0，name 后缀 MultiplayerGameMode）；0x7eed3c=0x806f58 是 0x7eed40 基类 vtable 的 COL，0x7eed24 不是 vtable。0x5d8713 写 0x7eed20 到新对象偏移 0，非 CCINIClass+0x38。静态不可判：运行期分配地址与动态类型、0x4741f0 实参语义、全局 125 处 +0x38 间接调用归属、0x58 字节数含义与源码字段名。审计 1184 两条 PARTIAL 均属提问侧措辞错误，复算后卡片结论成立。证据 _r293/r293q/EVIDENCE_R293Q.md。
""",
'lock': """

=== R293Q (R293 轮，SQU) ===
**A 两问两判据.** 问一 CCINIClass+0x38 是第二 vptr 还是成员指针；判据为两函数体内存操作数普查、store 源、lazy guard 与析构虚调用。问二 0x7eed20 是何 RTTI 类及与 +0x38 关系；判据为原始字节、COL/TD/name 与 symbols.json 精确匹配。结论：+0x38 为成员指针字段，pointee 首 dword 在析构被当 vptr；0x7eed20 属于 MultiplayerGameMode 动态向量类且写入另一个新对象偏移 0。
**B 实证.** +0x38 四处 store 0x5d5bde/0x5d681d（ebx=0）、0x5d5c32/0x5d6839（寄存器指针）；slot0 三处 0x5d5be1=7eed60、0x5d5c23/0x5d6826=7e1af4。guard 33db/395f38/0f85bf000000→5d6885。析构 5d5d59 8b4e38、5d5d60 8b11、5d5d64 ff12。0x7eed18=83079c 名串 MultiplayerDialogSettings，7eed1c=806f28 COL，TD=8307f0，name=?$DynamicVectorClass@PAVMultiplayerGameMode@@@@；第 8 dword 806f58 属 7eed40 基类 vtable，7eed24 非 vtable。5d8713 c70620ed7e00 唯一装 7eed20 到 [esi]，5d6839 实为 897738。
**C 审计与订正.** task 1182/1183 hy4flash-free 申请 80 实跑 28/50 轮（1183 OVERTIME），交付 40/46 PASS 0 FAIL；task 1184 deepseek 28 轮 OVERTIME，14 CONFIRMED/2 PARTIAL/0 REFUTED；两 PARTIAL 为审计提问侧错前提，主会话逐项复算并纳入 F5 析构证据，最终 56 PASS/0 FAIL。
**D 未取得.** 运行期分配地址/动态类型/0x4741f0 实参/125 处全局 +0x38 间接调用归属/0x58 字节数含义须 win-main；门禁 C16b 12 节未钉（check_disc exit 1），台账 F24/F29/F23/F35。证据 _r293/r293q/EVIDENCE_R293Q.md。
""",
'board': """## R293Q（2026-12-02）· CCINIClass +0x38 字段身份与 0x7eed20 RTTI 链
- 两问：+0x38 是否第二 vptr、0x7eed20 属何 RTTI 类；判据为逐指令 field census、store 源、析构虚调用、COL/TD/name 与 symbols 精确匹配。
- +0x38 四处 store 全为寄存器源（0x5d5bde/0x5d681d 存 0，0x5d5c32/0x5d6839 存指针），slot0 安装 0x7eed60 与 0x7e1af4；析构 0x5d5d59/0x5d5d60/0x5d5d64 经 pointee 首 dword 虚调用，排除第二 vptr install。
- 0x7eed20 七槽逐项匹配 ?$DynamicVectorClass@PAVMultiplayerGameMode@@；COL 0x806f28、TD 0x8307f0；第 8 dword 0x806f58 属相邻 0x7eed40 基类 vtable；0x5d8713 是唯一 0x7eed20→[esi] 安装，0x5d6839=897738 否定调度卡原假设。
- 子代理 1182/1183 hy4flash-free 28/50 轮（1183 OVERTIME）40/46 PASS；1184 deepseek 28 轮 OVERTIME，14 CONFIRMED/2 PARTIAL/0 REFUTED，两 PARTIAL 为提问侧错前提；主会话 56 PASS/0 FAIL。
- 未取得：运行期值/动态类型/全局 +0x38 调用归属须 win-main；门禁 C16b 未钉 12 节仍 exit 1；台账 F24/F29/F23/F35。证据 _r293/r293q/EVIDENCE_R293Q.md。

""",
}

old = {}
for key,(path,ecr) in FILES.items():
    b = path.read_bytes()
    assert b.count(b'\r') == ecr, (key, b.count(b'\r'), ecr)
    old[key] = hashlib.sha256(b).hexdigest()
    bak = BASE / f'{path.name}.r293q_{key}.{STAMP}.bak'
    with bak.open('xb') as f:
        f.write(b)
    print('BACKUP',key,bak.name,old[key][:12])

for key,(path,ecr) in FILES.items():
    b = path.read_bytes()
    assert hashlib.sha256(b).hexdigest() == old[key], key
    nb = b + ADD[key].encode()
    assert '\x00' not in ADD[key]
    path.write_bytes(nb)
    rb = path.read_bytes()
    assert rb == nb and rb.count(b'\r') == ecr
    print('WRITE',key,len(b),'->',len(rb),'CR',rb.count(b'\r'),'LF',rb.count(b'\n'))

print('FOUR_PIECE_OK')
