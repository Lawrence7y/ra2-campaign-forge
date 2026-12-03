# R293CJ 证据汇总（静态本体两问：slot2 函数体语义与双 vtable 对照）

轮次：R293（第 293 轮，接续 R293CI）。工作目录 /home/t628/projects/ra2-campaign-forge。全部静态，未启动 gamemd.exe，无孤儿进程，未对整段 .text 开 md.detail=True。

## 本轮问题与判据（开工先写）

- Q1：0x5d8730 作为 0xabfda0 容器（0x7eed20 DynamicVectorClass<MultiplayerGameMode*>）的 slot2(+8) 间接调用目标，能否由字节证据锁定为一个 Set_Capacity/resize 方法并给出精确字段语义？H1=是（完整函数体显示容量调整、字段读写、分配/释放调用）；H2=否。区分观察：0x5d8730..ret 的完整指令解码、[esi+off] 位移集合、直接 E8 目标。
- Q2：基类 vtable 0x7eed40 的 slot2=0x5d8590 与 0x5d8730 是否实质同构？H1=同构；H2=实质不同。区分观察：两函数体归一化指令流 diff、完整字段位移集、直接/间接调用集、c7 05 写点分布。

## 实测交付

### Q1 → H1（0x5d8730 = Set_Capacity，字段语义闭合）

- 入口字节 53558b6c240c5685ed（0x5d8730），完整 67 条指令至 0x5d87d4 ret 8（c20800）。3 个直接/间接调用点已核：
  - 0x5d8752 e8c0061f00 → call 0x7c8e17（分配器，参数 lea eax,[ebp*4]）
  - 0x5d8799 e89f031f00 → call 0x7c8b3d（释放旧数组）
  - 0x5d87be ff520c → call [edx+0xc]（零 used 路径经 vptr 间接）
- [esi+off] 位移集合（含裸 [esi]）实测 = {0x0, 0x4, 0x8, 0xc, 0xd, 0x10}：
  - +0（裸 [esi]）仅 0x5d87ba mov edx,[esi] 取 vptr 供 0x5d87be 间接调用
  - +4 数组指针：读 0x5d8768/0x5d877e/0x5d8795，旧数组先 0x5d87a1 置零，0x5d87aa 写新数组 edi
  - +8 已用计数：读 0x5d876f，写 0x5d87b2（ebp = 新 capacity）
  - +0xc 布尔标志：写 0x5d8742（0）/0x5d8762（1）
  - +0xd 释放标志：读 0x5d878e，写 0x5d87b5（sete al）
  - +0x10 容量：读 0x5d87c4，写 0x5d87cb（used < capacity 时下调 capacity 到 used）
- 元素拷贝循环：0x5d8784 8b5482fc = mov edx,[edx+eax*4-4]（源旧数组 [esi+4]），0x5d8788 895487fc = mov [edi+eax*4-4],edx（目的新数组），scale 4 表示元素为 4 字节指针，与 MultiplayerGameMode* 一致。
- .text 全域 disasm_lite + raw rel32 双法计数：指向 0x5d8730 的 E8 直接边 = 0，E9 边 = 0（与上轮一致，运行期仍靠间接虚调用）。E8/E9 总数因 strict disasm 在 0x46f59d 数据岛截断而不可复算（卡 A 声称 55424/2634、审计 resync 68253/15006、raw 81715/9133 口径各异），不作为事实落盘；零边结论两法一致，可靠。

### Q2 → H2（两 slot2 实质不同；订正子代理首 ret 截断假象）

- 0x5d8590 完整函数体到 0x5d863b（下一函数 0x5d8640），含三个 ret 8：0x5d85d2（早退失败）、0x5d862b（主 ret）、0x5d863b（零计数尾）。
- 完整 [esi+off] 集合 = {0x0, 0x4, 0x8, 0xc, 0xd}，与 0x5d8730 的 {0x0,4,8,0xc,0xd,0x10} 不同：基类版缺 +0x10 容量字段写，但同样有 +0 裸 [esi]（0x5d862e）、+4/+8/+0xc/+0xd。
- 调用集：0x5d85b6 → 0x7c8e17（分配）、0x5d8606 → 0x7c8b3d（释放）、0x5d8632 ff520c → call [edx+0xc]（间接）。卡 B 原报「28 指令、仅 +0xc、仅一调用」系首 ret 0x5d85d2 截断假象；审计 1351 与主会话复算均订正。
- 直接 E8 边到 0x5d8590 = 0，E9 边 = 0（raw rel32 双法）。
- c7 05 imm32 写点（全部目标 0xabfda0，0xabfda8 在 .text 无 c7 写）：写 0x7eed20 共 8 处 = 0x5d5af1/0x5d5e45/0x5d5ea5/0x5d5f01/0x5d604d/0x5d60a0/0x5d6181/0x5d61d4；写 0x7eed40 共 1 处 = 0x5d5b28。另有 mov-imm/store 链 0x5d79f5 bf20ed7e00 → 0x5d7a05 893da0fdab00（写 0x7eed20）。合计 10 个静态 vptr 写站点。
- 符号与 .rdata：0x7eed20 = ?$DynamicVectorClass@PAVMultiplayerGameMode@@，raw [0x7eed28]=0x5d8730；0x7eed40 = ?$VectorClass@PAVMultiplayerGameMode@@，raw [0x7eed48]=0x5d8590，均与 symbols.json vfuncs[2] 一致。

## 正反控制

- 正控：0x5d759a 8954246c、0x5d5af1 c705a0fdab0020ed7e00、0x5d8730 入口 53558b6c240c5685ed 三处均被扫描器检出；0x5d8906 vptr 写 0x7eed40 检出。
- 负控：伪全局 0xabfdfc、伪 vptr 0x7eee78、0x7fffffff 的 c7 写计数 0；symbols.json 无 0x7eee78 类。
- 哈希：gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688。

## 子代理轮次

- free 1349 卡 A：16 轮 / 2.47 分，Q1=H1（含字段 +0 的准确声明），无 OVERTIME。
- free 1350 卡 B：13 轮 / 4.23 分，Q2=H2（首 ret 截断导致 base body 声明需订正），无 OVERTIME。
- audit 1351 deepseek：21 轮 / 5.98 分，PARTIAL，抓出 B 函数体截断与 A2 总数不可复算两处；无 OVERTIME。

## 规则 D 主会话复算

- ruleD_final.txt：A 字段集 {0,4,8,0xc,0xd,0x10} PASS、三 ret/三调用 PASS、两函数 E8/E9 零边 PASS、写点 8+1+链 PASS、符号/rdata PASS。
- 订正记录：ruleD_recalc.txt（初版正则漏裸 [esi]、dec 未截 ret）、ruleD_corrected.txt（截 ret 但正则仍漏裸 [esi]、B 窗漏第三段）、ruleD_final.txt（最终版全部订正）。
- 审计 A2 总数 55424/2634 不可复算，保留为零边结论，总数不落盘。B2 订正：0xabfda8 无 c7 写，全部 10 处写 0xabfda0。

## 未取得（不得预估）

- 0xabfda0 运行期实际装载 0x7eed20 还是 0x7eed40、间接调用落点 0x5d8730/0x5d8590 的运行期选择，留 win-main 动态派单；本轮不声称静态锁定。
- F23/F35/F24/F29 台账裁定与 C16/C16b/C7/C20/C11 门禁未取得项维持次优先，本轮不处理。
