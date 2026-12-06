import os,hashlib
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
SEC1410 = """
## §1410 · R289 TechnoClass+0x21c 是 HouseClass* 直证（推翻 §1409 的「标量」裁决）＋ vtable 槽 9 的「判空 + 本位玩家单例比较 + +0x41a 派生」＋ 355 处直接解引用 ＋ 0x7514d0 按名查表返回索引（同偏移跨类复用的真因）

1. **§1409 的裁决撤回.** §1409 记「+0x21c 是标量而非对象指针（零处出现容器元素地址或 new 返回指针）」。R289 直接解引用普查得 355 处，判据为 mov REG, dword ptr [BASE+0x21c] 后 8 条指令内以 REG 为内存基址且此前未重定义 REG；样例 0x413f98 8b 86 1c 02 00 00 → 0x413fa3 8b 40 34、0x4140d6 → 0x4140dc c6 00 01 形态、0x415a60 → 0x415a66 8b 40 1e、0x43bf0b → 0x43bf11、0x44004f → 相关 0x5778 byte 写。§1409 的「零处」源于只统计「写站点的右值形态」，未统计「读后解引用」形态。

2. **TechnoClass 身份与 +0x21c 清零点.** vtable 0x7f4960 的 RTTI = .?AVTechnoClass@@（vt−4 取 COL，COL+0xc 取 TypeDescriptor，TD+8 取名）；构造器 0x6f4500 在 0x6f450d c7 06 60 49 7f 00 写 [esi]=0x7f4960，0x6f4515 / 0x6f451c / 0x6f4523 写 +4/+8/+0xc = 0x7f4944 / 0x7f493c / 0x7f4934（四条同 RTTI 视图），0x6f4610 89 9e 1c 02 00 00 清 +0x21c、0x6f4616 88 9e 1a 04 00 00 清 +0x41a，末尾 0x6f4623 b9 78 ec a8 00 + 0x6f462c ff 52 10 把 this 登记进 0xa8ec78。

3. **唯一消费者 = vtable 槽 9 = 0x6f3f40.** 0x6f3f43 8b 86 1c 02 00 00 读 +0x21c；0x6f3f49 85 c0 + 74 18 判空；0x6f3f4d 39 05 4c 3d a8 00 与 [0xa83d4c] 比较；0x6f3f55 c6 86 1a 04 00 00 01 相等写 +0x41a=1；0x6f3f5e c6 86 1a 04 00 00 00 不等写 0；0x6f3f65 起 call [eax+0x84]。⇒ +0x41a 是「该 House 是否本位玩家」的缓存布尔。

4. **[0xa83d4c] = 玩家本位 HouseClass*.** 0x688109 89 2d 4c 3d a8 00 存入 ebp，被 0x6880ff 85 c0 + 0x688107 75 0d 门控（[esp+0x10]==0）；ebp 由 0x687fc3 call 0x4f54a0 返回（0x687fc8 8b e8），分配点 0x687f9b 68 b8 60 01 00 push 0x160b8 + 0x687fa8 call 0x7c8e17；0x4f54a0 于 0x4f5dcc c7 45 00 a0 a8 7e 00 写 [ebp]=0x7ea8a0 = .?AVHouseClass@@；同站点 0x68810f c6 85 ed 01 00 00 01 置该 House 的 +0x1ed=1。

5. **0x50b6f0 实参即 HouseClass*.** 0x50b6f9 / 0x50b703 读 [ecx+0x1ec] / [ecx+0x1ed]，对应 HouseClass 构造器 0x4f56e5 88 9d ec 01 00 00 / 0x4f56eb 88 9d ed 01 00 00 的清零点；模式非 0 分支 0x50b716 8b 15 4c 3d a8 00 + 0x50b71e 3b ca 0f 94 c0 = (ecx == 本位 House)。217 直接调用点中 174 个 ecx 由 mov ecx,[X+0x21c] 装入（8 指令窗口 146 个）。

6. **字段包含律.** 解引用目标 83 个互异偏移，75 个落在 HouseClass 构造器 [ebp+off] 写集合内；对象尺寸 0x160b8，构造器最大字段 0x160b4。8 个未命中偏移 0x108 / 0x258 / 0xe54 / 0x5704 / 0x5708 / 0x5714 / 0x5720 / 0x5750 中，0x5704 后紧跟 call [edx+0x14]（子对象虚调用），0xe54 有 6 个独立写者且邻近无 HouseClass vptr ⇒ 同对象其它视图或跨类复用，不推翻主结论（TechnoClass 侧最大字段 0x514，量级不符）。

7. **同偏移跨类复用的真因.** 0x669a54 所属函数体内两次 call 0x7514d0（0x6699fe / 0x669a3f）；0x7514d0 为按名查表返回索引：0x75151b 8b c6 返回循环下标 esi、0x751516 83 c8 ff 无命中返回 −1、表基址 [0xb1d37c]、计数 [0xb1d388]、初始化 byte [0xb1d384]（0x750311 唯一写 1）、比较器 0x7c8d20 为 ASCII 折叠 strcmp（0x7c8d4a 2c 41 / 3c 1a / 1a c9 / 80 e1 20 / 02 c1 / 04 41）；该处 +0x21c 存索引，非指针。

8. **对齐反控.** +0x218 引用 416、+0x220 引用 70、+0x21a 与 +0x21b 引用 0、+0x21d 与 +0x21e 各 1 ⇒ 0x21c 的 1302 条引用是真实对齐 dword 字段。

9. **复算.** _r289/m35_final_verify.py 27 PASS / 0 FAIL、m42_ext.py 8 PASS / 0 FAIL、m43_recheckA.py 7 PASS / 0 FAIL；m39_deref.py / m40_offsets.py / m45_gaps.py / m46_gapctx.py 为明细。全部复用 _r281_lead/insn.tsv。

10. **未取得.** ① 0x68ace9 的索引来源 [0xa8022c]+idx*4；② HouseClass +0x1ec 业务名（置 1 条件已见 [esp+0x10]==0）；③ 8 个未命中偏移的子对象归属；④ 0x6f3f40 后续 [eax+0x84] 链语义。
"""
p='lead/GOAL_THREE_TARGETS_20261018.md'
d=open(p,'rb').read(); assert d.count(b'\r')==337, d.count(b'\r')
add=SEC1410.replace('\r\n','\n')
if not d.endswith(b'\n'): add='\n'+add
with open(p,'r+b') as f: f.seek(0,2); f.write(add.encode('utf8'))
d2=open(p,'rb').read(); print("LEDGER CR=%d LF=%d bytes=%d"%(d2.count(b'\r'),d2.count(b'\n'),len(d2))); assert d2.count(b'\r')==337

LOCK = """
## SM · R17 第 289 轮（2026-12-02）· TechnoClass+0x21c = HouseClass* 定案（推翻 R288「标量」）＋ vtable 槽 9 = 0x6f3f40 的「判空 + 本位 House 单例比较 + +0x41a 派生」＋ 355 处直接解引用 ＋ [0xa83d4c] = 玩家本位 HouseClass*（尺寸 0x160b8）＋ 0x7514d0 = 按名查表返回索引

**A · 开局问题与判据.** R288 结转「+0x21c 业务名（队伍索引 / 所属方索引 / 引用计数三者未分）」。判据三条：① 指针语义必出现「读进寄存器后直接作内存基址」；② 指针消费者必是「判空 + 与单例比较 + 派生缓存布尔」而非纯整数比较；③ R288 的「零处指针形态」只要有一条直接解引用即被推翻。三条全命中。

**B · 写站点 10 处 + 栈局部 2 处.** 对象成员：0x595aa5 89 9e 1c 02 00 00（ebx=0）、0x665958 89 ae 1c 02 00 00（ebp 整块清零）、0x669a54 89 86 1c 02 00 00（eax=0x7514d0 返回值，属另一类）、0x69712e c6 85 1c 02 00 00 01（唯一 byte 写）、0x6f2d1b 89 96 1c 02 00 00（edx=[esp+0x14]）、0x6f4610 89 9e 1c 02 00 00（ebx=0）、0x701735 89 ae 1c 02 00 00（ebp）、0x7018c4 89 81 1c 02 00 00（eax=参数）、0x707a8e 89 9e 1c 02 00 00（ebx=0）、0x75f1d3 89 96 1c 02 00 00（edx）。栈局部：[esp+0x21c] 于 0x4b8f1f / 0x632838。

**C · TechnoClass 身份与清零点.** 0x7f4960 RTTI = .?AVTechnoClass@@；构造器 0x6f4500 于 0x6f450d c7 06 60 49 7f 00 写 [esi]，0x6f4515 / 0x6f451c / 0x6f4523 写 +4/+8/+0xc = 0x7f4944 / 0x7f493c / 0x7f4934；0x6f4610 清 +0x21c、0x6f4616 清 +0x41a；0x6f4623 b9 78 ec a8 00 + 0x6f462c ff 52 10 登记进 0xa8ec78。

**D · 槽 9 = 0x6f3f40.** 0x6f3f43 8b 86 1c 02 00 00 读 +0x21c；0x6f3f49 85 c0 + 74 18 判空；0x6f3f4d 39 05 4c 3d a8 00 比对 [0xa83d4c]；0x6f3f53 75 09；0x6f3f55 c6 86 1a 04 00 00 01 相等写 +0x41a=1；0x6f3f5e c6 86 1a 04 00 00 00 不等写 0；0x6f3f65 call [eax+0x84]。+0x41a 九写者中 6 处是本位玩家重算（0x6f3f55 / 0x6f3f5e / 0x7018dd / 0x7018e8 / 0x701751 / 0x707a94）。

**E · [0xa83d4c] = 玩家本位 HouseClass*.** 0x688109 89 2d 4c 3d a8 00 存 ebp，由 0x6880ff 85 c0 + 0x688107 75 0d 门控（[esp+0x10]==0）；ebp 来自 0x687fc3 call 0x4f54a0（0x687fc8 8b e8），分配 0x687f9b 68 b8 60 01 00 push 0x160b8 + 0x687fa8 call 0x7c8e17；0x4f54a0 于 0x4f5dcc c7 45 00 a0 a8 7e 00 写 [ebp]=0x7ea8a0 = .?AVHouseClass@@；0x68810f c6 85 ed 01 00 00 01 置 +0x1ed=1。HouseClass 构造器体 1023 条、首 ret 0x4f6537、最大字段 0x160b4、对象尺寸 0x160b8。

**F · 0x50b6f0 实参即 HouseClass*.** 0x50b6f9 / 0x50b703 读 [ecx+0x1ec] / [ecx+0x1ed]，对应 0x4f56e5 88 9d ec 01 00 00 / 0x4f56eb 88 9d ed 01 00 00；模式非 0 分支 0x50b716 8b 15 4c 3d a8 00 + 0x50b71e 3b ca 0f 94 c0 = (ecx == 本位 House)。217 直接调用点中 174 个 ecx 由 mov ecx,[X+0x21c] 装入（8 指令窗口 146 个）；CreateTeam 0x731083 / 0x73108d / 0x731095 即此链。

**G · 直接解引用 355 处.** mov REG,[BASE+0x21c] 后 8 条内以 REG 为基址且未重定义。样例 0x413f98 → 0x413fa3 8b 40 34、0x4140d6 → 0x4140dc、0x415a60 → 0x415a66、0x43bf0b → 0x43bf11、0x44004f → 0x5778 byte 写、0x7398de → 0x7398e4 读 [eax+0x5708] 并在 0x7398f3 写 [edx+0x5750]。

**H · 字段包含律.** 83 个互异偏移中 75 个落构造器 [ebp+off] 写集合；8 个未命中 0x108 / 0x258 / 0xe54 / 0x5704 / 0x5708 / 0x5714 / 0x5720 / 0x5750，其中 0x5704 后 call [edx+0x14]（子对象虚调用）、0xe54 六写者邻近无 HouseClass vptr；TechnoClass 侧最大字段仅 0x514 ⇒ 量级不符，主结论不受影响。

**I · 同偏移跨类复用真因.** 0x669a54 所属函数两次 call 0x7514d0（0x6699fe / 0x669a3f）；0x7514d0 = 按名查表返回索引（0x75151b 8b c6 返回 esi、0x751516 83 c8 ff 返 −1、表 [0xb1d37c]、计数 [0xb1d388]、初始化 byte [0xb1d384] 唯一写 0x750311=1、比较器 0x7c8d20 ASCII 折叠 strcmp：0x7c8d4a 2c 41 / 3c 1a / 1a c9 / 80 e1 20 / 02 c1 / 04 41）。该处 +0x21c 存索引。

**J · 对齐反控.** +0x218 引用 416、+0x220 引用 70、+0x21a / +0x21b 引 0、+0x21d / +0x21e 各 1。

**K · 复算与子代理.** _r289/m35_final_verify.py 27 PASS / 0 FAIL、m42_ext.py 8 PASS / 0 FAIL、m43_recheckA.py 7 PASS / 0 FAIL；m39 / m40 / m45 / m46 为明细。子代理 #1064 hy4flash-free/exec R289_A_21CPTR 25 轮（独立得 487 直接解引用 / 187 ecx 传递，与主会话 355 / 174 的差异已定位为指令窗口与去重口径，定性一致）、#1065 hy4flash-free/exec R289_B_LOOKUP 22 轮（0x7514d0 索引语义、三全局定性、0x7c8d20 折叠 strcmp 全对上、主体类 vptr 如实报不确定）。#1066 deepseek/audit 发起后长期 running，轮末未回收，结论未采纳。

**L · 未取得.** ① 0x68ace9 的索引来源 [0xa8022c]+idx*4；② HouseClass +0x1ec 业务名；③ 8 个未命中偏移的子对象归属；④ 0x6f3f40 后续 [eax+0x84] 链语义。
"""
p='lead/LEAD_LOCK'
d=open(p,'rb').read(); assert d.count(b'\r')==137
add=LOCK.replace('\r\n','\n')
if not d.endswith(b'\n'): add='\n'+add
with open(p,'r+b') as f: f.seek(0,2); f.write(add.encode('utf8'))
d2=open(p,'rb').read(); print("LEAD_LOCK CR=%d LF=%d bytes=%d"%(d2.count(b'\r'),d2.count(b'\n'),len(d2))); assert d2.count(b'\r')==137
