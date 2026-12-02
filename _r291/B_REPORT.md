# R291-B · MultiplayerGameMode 容器字节级 RTTI/虚表验证与字段 +0x28 消费者

## 元信息

exe sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
insn.tsv sha256 = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e / 1392706 lines
二进制读取 492 / 512 字节；耗时 26.31 秒；明细见 b_r291.txt。

## 1. RTTI / COL / 主视图

COL 布局（本 PE 实测）：vtable-4 处保存指向 COL（Complete Object Locator）的 4 字节指针；COL+0x0c 为 TypeDescriptor，COL+0x10 为 CHD。
0x7eed1c 处原始字节 28 6f 80 00 是 COL 指针 0x806f28；沿此指针读到 COL=0x806f28，原始字节 00 00 00 00，TD=0x8307f0、name=.?AV?$DynamicVectorClass@PAVMultiplayerGameMode@@@@。
0x7ee38c 同样是 COL 指针 0x806270；真基类 COL=0x806270：TD=0x82dbb0、name=.?AV?$VectorClass@PAUNodeNameType@@@@，属于 NodeNameType 模板族，与 MGM 向量不同族。
CHD=0x806f18（由 COL+0x10 指向）：numBaseClasses=2，BCD 基类=.?AV?$DynamicVectorClass@PAVMultiplayerGameMode@@@@,.?AV?$VectorClass@PAVMultiplayerGameMode@@@@。
结论：vtable 0x7eed20 是 DynamicVectorClass<MultiplayerGameMode> 主视图。依据：COL 0x806f28 的 TD 名为 DynamicVectorClass<MultiplayerGameMode>、COL+4 coff=0，且 CHD 0x806f18 的 numBaseClasses=2，含 VectorClass<MultiplayerGameMode> 与 DynamicVectorClass<MultiplayerGameMode> 自身；0x7ee390 属 NodeNameType 族基类视图，不在本容器内。

## 2. 虚表槽

从 0x7eed20 起共 7 槽，停止原因 dword 0x00806f58 not code；槽值全部位于 .text 且有指令入口；末尾下一 dword 0x806f58 是 COL 指针，不是槽。
每槽地址/dword/入口存在性/入口前 8 条反汇编见 b_r291.txt S2。

## 3. +0x28 消费者

全语料 [reg+0x28] 命中 7240 条；相关宿主 29 个，相关访问 55 条。判据为宿主引用 0x7eed20 或位于 0x5d5f30/0x5d5e10 一跳/二跳调用链。
最核心消费者是 0x5d5f30 的 0x5d5fe6 cmp [eax+0x28],ecx（读），回退链 0x5d5e10 的 0x5d5ec7 mov eax,[0xabfda4] / 0x5d5ecd mov eax,[eax]。

## 4. 初始化与 INI 链

元素类型 MultiplayerGameMode 的 vptr 写站点=0。INI 窗口证据：0x698413 push 0x83efd0（GameMode）、0x698418 push 0x82642c（MultiPlayer）、0x698422 call、0x698430 mov [ebp+4],eax、0x69843a mov [ebp+4],eax。
静态证据不足。缺失形态：同一函数内既有 0xa8b23c 读取又写对象字段 [reg+0x28]（排除 esp/ebp 栈局部），或 0x698430/43a 的 getter 返回值直接流入对象 +0x28 写站点；当前语料未出现该组合。31 处 [esp+0x28]/[ebp+0x28] 命中均为栈局部，不构成元素字段写入。

## 5. 反控与 PASS/FAIL

PASS=14 FAIL=0
- main COL name = DynamicVectorClass<MultiplayerGameMode>: PASS .?AV?$DynamicVectorClass@PAVMultiplayerGameMode@@@@
- main COL coff-equivalent zero (complete object): PASS 
- main CHD numBaseClasses >= 1: PASS 2
- base COL name = VectorClass<MultiplayerGameMode>: PASS .?AV?$VectorClass@PAVMultiplayerGameMode@@@@
- 0x7eed1c holds COL pointer 0x806f28: PASS 
- vtable slot count = 7: PASS slots=7
- vtable immediately followed by COL-like dword: PASS 0x00806f58
- relevant consumers found: PASS count=55
- static INI -> +0x28 bridge reported insufficient: PASS bridges=0
- misaligned 0x007eed1f COL parse fails: PASS 
- misaligned 0x007eed21 COL parse fails: PASS 
- 0x7ee390 CHD -> VectorClass<PAUNodeNameType> not MGM: PASS .?AV?$VectorClass@PAUNodeNameType@@@@
- 0x7eed20 immediate refs > 0: PASS refs=13 immbytes=13
- binary byte budget <=512: PASS read=492
