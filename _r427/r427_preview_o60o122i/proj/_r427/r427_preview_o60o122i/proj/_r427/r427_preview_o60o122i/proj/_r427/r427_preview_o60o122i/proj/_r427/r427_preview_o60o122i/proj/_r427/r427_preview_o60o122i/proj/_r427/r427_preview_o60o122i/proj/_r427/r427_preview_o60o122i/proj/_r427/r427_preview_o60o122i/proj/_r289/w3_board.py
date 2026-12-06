p='lead/next_re_20261117_r14/STATUS_BOARD.md'
d=open(p,'rb').read()
print("before: CR=%d LF=%d"%(d.count(b'\r'),d.count(b'\n')))
assert d.count(b'\r')==0
ENTRY = """
## R289（2026-12-02）· TechnoClass+0x21c = HouseClass* 定案（推翻 R288 的「标量」裁决）：vtable 槽 9 = 0x6f3f40 的「判空 + 本位 House 单例比较 + +0x41a 逐布尔」形态 + 355 处直接解引用 + [0xa83d4c] = 玩家本位 HouseClass*（对象尺寸 0x160b8）+ 0x7514d0 = 按名查表返回索引（同偏移跨类复用的真因）

- 开局问题：+0x21c 是标量（队伍/所属方索引、引用计数）还是对象指针，指向哪个类。三条判据：① 指针语义必有「读进寄存器后直接作内存基址」站点；② 指针消费者必是「判空 + 与单例比较 + 派生缓存布尔」；③ R288「零处指针形态」只要一条直接解引用即被推翻。三条全命中。
- TechnoClass 身份：0x7f4960 的 RTTI = .?AVTechnoClass@@（vt−4 取 COL、COL+0xc 取 TD、TD+8 取名）；构造器 0x6f4500 于 0x6f450d c7 06 60 49 7f 00 写 [esi]=0x7f4960，0x6f4515 / 0x6f451c / 0x6f4523 写 +4/+8/+0xc = 0x7f4944 / 0x7f493c / 0x7f4934（四条同 RTTI 视图）；0x6f4610 89 9e 1c 02 00 00 清 +0x21c、0x6f4616 88 9e 1a 04 00 00 清 +0x41a；0x6f4623 b9 78 ec a8 00 + 0x6f462c ff 52 10 把 this 登记进 0xa8ec78（DynamicVectorClass<TechnoClass*>，R288 已直证）。
- 唯一消费者 = vtable 槽 9 = 0x6f3f40：0x6f3f43 8b 86 1c 02 00 00 读 +0x21c；0x6f3f49 85 c0 + 74 18 判空；0x6f3f4d 39 05 4c 3d a8 00 与 [0xa83d4c] 比较；0x6f3f55 c6 86 1a 04 00 00 01 相等写 +0x41a=1；0x6f3f5e c6 86 1a 04 00 00 00 不等写 0；0x6f3f65 起 call [eax+0x84]。⇒ +0x21c 是指针，+0x41a 是「是否本位玩家」缓存布尔（九写者中 6 处为本位玩家重算：0x6f3f55 / 0x6f3f5e / 0x7018dd / 0x7018e8 / 0x701751 / 0x707a94）。
- [0xa83d4c] = 玩家本位 HouseClass*：0x688109 89 2d 4c 3d a8 00 存 ebp，被 0x6880ff 85 c0 + 0x688107 75 0d 门控（[esp+0x10]==0）；ebp 由 0x687fc3 call 0x4f54a0 返回（0x687fc8 8b e8），分配点 0x687f9b 68 b8 60 01 00 push 0x160b8 + 0x687fa8 call 0x7c8e17；0x4f54a0 于 0x4f5dcc c7 45 00 a0 a8 7e 00 写 [ebp]=0x7ea8a0 = .?AVHouseClass@@；同站点 0x68810f c6 85 ed 01 00 00 01 置 +0x1ed=1。HouseClass 构造器 1023 条、首 ret 0x4f6537、最大字段 0x160b4、对象尺寸 0x160b8。
- 0x50b6f0 实参即 HouseClass*：0x50b6f9 / 0x50b703 读 [ecx+0x1ec] / [ecx+0x1ed]，正是 0x4f56e5 88 9d ec 01 00 00 / 0x4f56eb 88 9d ed 01 00 00 的清零点；模式非 0 分支 0x50b716 8b 15 4c 3d a8 00 + 0x50b71e 3b ca 0f 94 c0 = (ecx == 本位 House)。217 个直接调用点中 174 个 ecx 由 mov ecx,[X+0x21c] 装入（8 指令窗口 146 个）；CreateTeam 0x731083 / 0x73108d / 0x731095 即此链。
- 直接解引用 355 处（判据：mov REG,[BASE+0x21c] 后 8 条内以 REG 为基址且此前未重定义）：0x413f98 → 0x413fa3 8b 40 34、0x4140d6 → 0x4140dc、0x415a60 → 0x415a66、0x43bf0b → 0x43bf11、0x44004f → [eax+0x5778]、0x7398de → 0x7398e4 读 [eax+0x5708] 且 0x7398f3 写 [edx+0x5750]。
- 字段包含律：83 个互异解引用偏移中 75 个落 HouseClass 构造器 [ebp+off] 写集合；8 个未命中 0x108 / 0x258 / 0xe54 / 0x5704 / 0x5708 / 0x5714 / 0x5720 / 0x5750，其中 0x5704 后 call [edx+0x14]（子对象虚调用）、0xe54 六写者邻近无 HouseClass vptr；TechnoClass 侧最大字段仅 0x514 ⇒ 量级不符，主结论不受影响。
- 同偏移跨类复用真因：0x669a54 所属函数两次 call 0x7514d0（0x6699fe / 0x669a3f）；0x7514d0 = 按名查表返回索引（0x75151b 8b c6 返 esi、0x751516 83 c8 ff 返 −1、表基址 [0xb1d37c]、计数 [0xb1d388]、初始化 byte [0xb1d384] 唯一写 0x750311=1、比较器 0x7c8d20 为 ASCII 折叠 strcmp：0x7c8d4a 2c 41 / 3c 1a / 1a c9 / 80 e1 20 / 02 c1 / 04 41）；该处 +0x21c 存索引。
- 对齐反控：+0x218 引用 416、+0x220 引用 70、+0x21a 与 +0x21b 引用 0、+0x21d 与 +0x21e 各 1 ⇒ 0x21c 的 1302 条引用是真实对齐 dword 字段。
- 复算：_r289/m35_final_verify.py 27 PASS / 0 FAIL、m42_ext.py 8 PASS / 0 FAIL、m43_recheckA.py 7 PASS / 0 FAIL；m39_deref.py / m40_offsets.py / m45_gaps.py / m46_gapctx.py 为明细。全部复用 _r281_lead/insn.tsv，未重扫 .text、未对整段开 detail。首版 m14/m15/m16 因操作数空格归一化与「目的/源」判定口径出过 2 次空表，已改判据并保留脚本。
- 四件套：R14_COMMON 2.357（CR 1081，LF 20145→20169）、台账 §1410（CR 337，LF 52008→52030）、LEAD_LOCK SM（CR 137，LF 12155→12181）、看板第 289 轮（CR 0）；四份 .bak 于 R17_LEAD_BASELINE 以 wx 独占创建并断言旧 sha 与 CR。
- 子代理：#1064 hy4flash-free/exec R289_A_21CPTR 25 轮（独立得 487 直接解引用 / 187 ecx 传递，与主会话 355 / 174 差异定位为指令窗口与去重口径，定性一致）、#1065 hy4flash-free/exec R289_B_LOOKUP 22 轮（0x7514d0 索引语义、三全局定性、0x7c8d20 折叠 strcmp 全部对上，主体类 vptr 如实报不确定）。#1066 deepseek/audit R289_C_AUDIT 发起后长期 running（turns 0），轮末未回收、结论未采纳，如实记录。
- 未取得：① 0x68ace9 的索引来源 [0xa8022c]+idx*4；② HouseClass +0x1ec 业务名；③ 8 个未命中偏移的子对象归属；④ 0x6f3f40 后续 [eax+0x84] 链语义。
- 下轮待办：R290 继续 gamemd.exe 静态本体取证：(1)【最高】0x68ace9 的 [0xa8022c]+idx*4 索引来源与 0x52d9c9 / 0x685231 两处清零的上游条件，定 [0xa83d4c] 的生命周期；(2) HouseClass +0x1ec 置 1 路径（0x6880ad 的 [esp+0x10]==0 语义）与 +0x1ee（0x7398ff 写 1）三者关系；(3) 0x5704 / 0x5708 / 0x5714 / 0x5720 / 0x5750 五个子对象视图的类型归属（0x445265 的 call [edx+0x14] 与 0x7398de 的写点）；(4) 0x6f3f40 后续 [eax+0x84] 调用链与 +0x514 字段用途；(5) 次优先门禁：C11 十二永不 FAIL id 现态复测、C7 三死分支找自然真实行、C20 realpath/inode 一致性。禁投项与元审计红线不变。
"""
add=ENTRY.replace('\r\n','\n')
if not d.endswith(b'\n'): add='\n'+add
with open(p,'r+b') as f: f.seek(0,2); f.write(add.encode('utf8'))
d2=open(p,'rb').read()
print("after: CR=%d LF=%d bytes=%d"%(d2.count(b'\r'),d2.count(b'\n'),len(d2)))
assert d2.count(b'\r')==0
