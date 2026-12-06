# R294A 静态本体取证（主会话复算）

- 轮次：R294A
- 问题一：0x48e740 构造函数是否把 0x490490 清理的 56 个成员在单一阶段统一清零？
- 问题二：0x490490 的三处直接调用方是否都以同一个 vptr=0x7e5358 的 ConvertClass 对象为 this？

## 判据与实测

1. 语料：`_r281_lead/insn.tsv`（1,392,706 行，地址升序）；原始 `ra2bench/gamemd.exe`，sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`。
2. 0x48e740 CFG 函数体共 312 条指令。对 `mov [esi+disp],src` 形式逐条统计：
   - esi 相对存储总数 102，不同 disp 96 个（含 disp=0 的 vptr 存储；执行卡口径排除 disp=0 报 95，属统计口径差异而非矛盾）。
   - 清理集合 0x0c..0xe8 步长4 共 56 个 disp，每个恰有 1 条存储，共 56 条；全部源为 ebx，且 ebx 由 0x48e751 `xor ebx, ebx` 置零，其后至 0x48e84c 之间没有对 ebx 的其他写。=> 单一清零阶段，非多个类型化阶段。
   - 跨家族审计修正：构造函数中 ebx 零写连续覆盖 0x0c..0x168 步长4 共 88 槽（末条 0x48e917 [esi+0x168]），0x490490 清理的 56 槽是该连续区间的前缀子集，不是构造函数的全部清零范围。96 个不同 esi disp 含 disp=0 的 vptr 存储；执行卡报 95 为排除 disp=0 的口径差异。
   - 0x48e740 唯一 vptr 立即数安装为 0x48e93b `c70658537e00` = `mov [esi],0x7e5358`，位于 56 槽清零区之后（清零始于 0x48e759）。0x48e955 `push 0x100` 是唯一立即数分配。
   - 非零/其他阶段存储位于 0xec..0x184（不在清理集合），包括 0x48e92f 写 [esi+0x178]=ebx、0x48e95f 写 [esi+0x178]=eax、0x48e9f0 写 [esi+0x170]=eax、0x48ea10 写 [esi+0x174]=edx、0x48eb60 写 [esi+0x180]=eax、0x48eb6d 写 [esi+0x184]=ecx。它们不构成 56 槽清理集合的一部分。
3. 直接调用方三处，TSV E8 与原始字节双重核对：
   - 0x49040a `e881000000` -> 0x490490；宿主 0x490400：0x490402 `mov esi,ecx`、0x490404 `mov [esi],0x7e5358`、0x49040a `call 0x490490`。
   - 0x49121a `e871f2ffff` -> 0x490490；宿主 0x491210：0x491212 `mov esi,ecx`、0x491214 `mov [esi],0x7e5358`、0x49121a `call 0x490490`。
   - 0x4911df `e8acf2ffff` -> 0x490490；宿主 0x491100：0x4911ca `[esi+0x180]=eax`、0x4911d7 `[esi+0x184]=ecx`、0x4911dd `mov ecx,esi`、0x4911df `call 0x490490`。该路径在调用前没有本函数内的 vptr 安装，ecx=esi 来自外部实参；静态证据不能证明它是与另两处相同的初始化路径，但 0x180/0x184 写入与构造函数尾部字段集合一致。
4. 正反控：清理集合覆盖 56/56 且步长4；0x178 作为负控确实在构造函数中被写入但不属于清理集合；vptr 立即数 0x7e5358 在 TSV 中仅见于构造函数与两个薄壳的 `mov [esi],imm`，不存在其他 push。22 个引用地址的 TSV 字节与 PE 原始字节逐字节一致。

## 结论

- Q1：单一清零阶段成立。56 个清理槽在 0x48e759..0x48e8e8 由 ebx=0 连续写入，无类型化分阶段证据；vptr 安装在清零之后，0x100 分配紧随其后。
- Q2：三处调用方分为两种具体类：
  - 0x49040a / 0x49121a 在调用前直接安装 0x7e5358，符号表反查为 ConvertClass（vfunc_count=1，唯一虚函 0x491210），确定是 ConvertClass 对象。
  - 0x4911df 的 ecx=esi 中 esi 来自 0x4911bc `mov esi,[esp+0x18]`，该槽在 0x49112a 由 `mov ecx,[ecx+eax*4]` 取得；其上游对象构造函数 0x556520 在 0x556523 安装 0x7ed0a4，符号表反查为 LightConvertClass（vfunc_count=2：0x556520/0x556090），随后 0x556529 调用 ConvertClass 薄壳 0x490400。因此 0x4911df 实际处理的是 LightConvertClass（派生于/包含 ConvertClass 的对象家族），不是同一具体类，但仍命中 ConvertClass 的清理代码。

## 复算方式

```bash
python3 _r294/r294a/lead_recalc.py > _r294/r294a/lead_recalc.txt 2>&1
```

结果：10 PASS / 0 FAIL；跨家族审计发现 88 槽连续清零修正后，主会话 final_recalc.py 复算 14 PASS / 0 FAIL（审计 audit.txt 自身因 NameError 在声明2处中断，其结论未直接采信）。补充复算：0x4911df 上游 0x556523 `c706a4d07e00` 与 0x556529 `e8d29ef3ff` 已由原始 PE 字节核对；symbols.json 中 007E5358=ConvertClass、007ED0A4=LightConvertClass。
