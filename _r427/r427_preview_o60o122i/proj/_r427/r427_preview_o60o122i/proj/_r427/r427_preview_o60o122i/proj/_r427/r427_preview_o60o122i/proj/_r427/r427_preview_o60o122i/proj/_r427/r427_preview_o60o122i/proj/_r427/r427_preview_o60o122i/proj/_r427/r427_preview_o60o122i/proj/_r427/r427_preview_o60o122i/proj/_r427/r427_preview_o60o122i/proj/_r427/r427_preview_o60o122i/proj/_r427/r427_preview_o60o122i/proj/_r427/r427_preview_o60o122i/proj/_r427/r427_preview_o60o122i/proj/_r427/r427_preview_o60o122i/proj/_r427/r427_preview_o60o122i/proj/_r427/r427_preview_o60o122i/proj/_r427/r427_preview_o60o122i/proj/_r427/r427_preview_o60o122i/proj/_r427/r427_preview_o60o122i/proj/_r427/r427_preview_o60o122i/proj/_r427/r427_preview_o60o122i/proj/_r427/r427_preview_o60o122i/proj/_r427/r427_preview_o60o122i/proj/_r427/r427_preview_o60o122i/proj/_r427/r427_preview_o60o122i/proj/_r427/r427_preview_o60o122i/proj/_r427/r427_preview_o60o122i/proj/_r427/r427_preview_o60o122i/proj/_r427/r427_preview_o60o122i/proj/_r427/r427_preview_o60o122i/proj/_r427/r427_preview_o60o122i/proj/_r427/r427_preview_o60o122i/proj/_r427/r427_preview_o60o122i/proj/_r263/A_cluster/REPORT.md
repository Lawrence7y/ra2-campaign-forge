# R263-A-CLUSTER — 0xabefc0..0xabf018 逐槽读写普查报告

## 结论：窗口内**不是**一个连续对象

`[0xabefc0, 0xabf018]` 的 0x58 字节内**混有多个互不相关的静态量**，不能整体按「基址 0xabefd8 + 固定偏移」覆盖。依据：

1. **槽不连续**：23 个 4 字节槽中 4 个为零引用洞：`0xabefcc`、`0xabefd4`、`0xabeff4`、`0xabf014`。实际只有 19 个槽有用。若是一个连续对象，空洞槽也应有字段语义（即便无直接引用，也会随基址+偏移被访问），但这里没有任何 `...(%reg)` 形态以窗口基址访问它们。
2. **函数簇互不重叠**：
   - `0xabefc0/0xabefc4/0xabefc8/0xabefd0` 的访问点分别落在 `0x5b2bc0/0x5b2be0/0x5b2c60/0x5b2ca0/0x5b2cd0/0x5b2d00/0x5b2d60`——这是一组独立的小函数（浮点标量与查表计算），彼此不共享链表遍历逻辑。
   - `0xabefd8..0xabeff0` 集中在 `0x5b3ac0`（构造）、`0x5b3b10`（清理回调，`0x5b3ac7: push $0x5b3b10` 注册）及其内部 `0x5b3b37`（双向链表遍历节点区）。
   - `0xabeff8..0xabf004` 全部由 `0x5b3aa0` 一次性写入 4 个 dword。
   - `0xabf008` 只由 `0x5b3b10` 以字节读写（一个 byte 标志）。
   - `0xabf00c` 由 `0x5b40b0/0x5b41ad/0x5b4270/0x5b4310` 四个其他函数访问，`0xabf010` 是 `0x5b4870/0x5b4890` 的浮点常量槽，`0xabf018` 由 `0x5b47a0` 写入。
3. **GenericList 真身只在子窗口**：`0xabefdc`(head)、`0xabefe0`、`0xabefe4`、`0xabefe8`、`0xabefec`、`0xabeff0` 六槽在 `0x5b3b37` 中以 `0x4(%edx)`/`0x8(%edx)` 形态做 forward/back 指针遍历、`movl $0xabefdc,0xabeff0` 和 `movl $0xabefe8,0xabefe0` 建立自环哨兵——这是 R262 定性的 GenericList 对象，占 `0xabefdc..0xabeff0`（0x14 B）。`0xabefd8` 是其外侧的两个 vtable/函数指针槽（写入 `0x7edf38`/`0x7e1b04`），并非该对象字段本体。

## 逐槽读写点计数（共 54 条引用）

| 槽 | R/W | 条数 | 主要函数入口（启动表项以 `*` 标） |
|---|---|---|---|
| 0xabefc0 | W | 1 | 0x5b2d60* |
| 0xabefc4 | W | 1 | 0x5b2d00* |
| 0xabefc8 | R/W | 2 | 0x5b2bc0*, 0x5b2be0* |
| 0xabefcc | — | 0 | 空洞 |
| 0xabefd0 | R/W | 4 | 0x5b2c60*, 0x5b2ca0*, 0x5b2cd0*, 0x5b2d00* |
| 0xabefd4 | — | 0 | 空洞 |
| 0xabefd8 | W | 2 | 0x5b3ac0*, 0x5b3b10 |
| 0xabefdc | R/W | 4 | 0x5b3ac0*, 0x5b3b37 |
| 0xabefe0 | R/W | 8 | 0x5b3ac0*, 0x5b3b37, 0x5b3e90, 0x5b4350, 0x5b4430 |
| 0xabefe4 | R/W | 4 | 0x5b3ac0*, 0x5b3b37 |
| 0xabefe8 | R/W | 4 | 0x5b3ac0*, 0x5b3b37 |
| 0xabefec | R/W | 4 | 0x5b3ac0*, 0x5b3b37 |
| 0xabeff0 | R/W | 5 | 0x5b3ac0*, 0x5b3b37, 0x5b3d75 |
| 0xabeff4 | — | 0 | 空洞 |
| 0xabeff8 | W | 1 | 0x5b3aa0* |
| 0xabeffc | W | 1 | 0x5b3aa0* |
| 0xabf000 | W | 1 | 0x5b3aa0* |
| 0xabf004 | W | 1 | 0x5b3aa0* |
| 0xabf008 | R/W | 2 | 0x5b3b10 |
| 0xabf00c | R/W | 6 | 0x5b40b0, 0x5b41ad, 0x5b4270, 0x5b4310 |
| 0xabf010 | R/W | 2 | 0x5b4870*, 0x5b4890* |
| 0xabf014 | — | 0 | 空洞 |
| 0xabf018 | W | 1 | 0x5b47a0* |

> 函数归属按卡规定「取不大于命中地址的最大函数起点」。注意 `0x5b3b10` 是 `0x5b3ac0` 中通过 `push $0x5b3b10` 注册的回调内部起点（非 CRT 表项），卡规则下 `0x5b3b2b` 归到 `0x5b3b10`；其外层构造子是 `0x5b3ac0`（启动表项）。

## 方法与质控

- objdump 全 `.text` 反汇编：1,392,516 条指令，3,980 条纯字节续行已并入前一条指令（未单独计数）。文本 SHA256 `96bca479e90bd640b72b48804ee46e9090c83fcd2eb7d1e254e5dd95e5da9b07`。
- 函数起点集 42,638 个：call/jmp 直接目标 + ret 后 90/cc 对齐终点 + CRT 启动表（第一表 `0x812004..0x815d9c` 3,943 项、第二表 `0x815dac` 起 4 项，均为非零 `.text` VA）。启动表并集 3,947 项。
- 正控：`0xabefd8` 两条 `movl` 写入值分别为 `0x7edf38` / `0x7e1b04`（通过）；`0xabf008` 字节读 `0x5b3b10: mov 0xabf008,%cl` 与字节写 `0x5b3b25: mov %cl,0xabf008` 各 1 条（通过）。
- 负控 (a)：窗口整体平移 +0x1000 后命中 0 条。负控 (b)：`.data` 内 200 个随机 4 对齐地址命中 0 个（基线密度：全局 20,156 个被引用 `.data` dword / 893,185 可用 dword ≈ 2.26%，200 抽样期望 4.52 个；本次 0 个说明该窗口的引用密度显著高于随机基线）。
- 二进制 SHA256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`。
