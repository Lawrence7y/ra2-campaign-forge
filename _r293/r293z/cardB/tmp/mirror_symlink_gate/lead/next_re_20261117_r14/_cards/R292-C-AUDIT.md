# R292-C · 只读跨家族审计（A/B 两份报告）

## 角色
只读审计员。不得修改任何产物文件，不得写新脚本到 _r292/ 以外的位置（可写 _r292/c_*.py 供自证）。
禁止对整段 .text 开 detail=True；只用 _r281_lead/insn.tsv 与 _r287b/lib.py。

## 审计对象
1. _r292/A_REPORT.md（+0x1EC 定名）
2. _r292/B_REPORT.md（0x85 描述符字段表）

## 必审命题（逐条给出 CONFIRMED / PARTIAL / REJECTED 与复算命令输出）
A1. 0x689e90 是 fent(0x68ad0c)；该函数体内对 +0x1EC 只有 1 处引用且为写（0x68ad0c）。
A2. 0x64c380 是 fent(0x64c9f4)；体内对 +0x1EC 共 2 处引用，0x64c4fb 读、0x64c9f4 写。
A3. 0x64c4fb 序列为 mov cl,[eax+0x1ec] / test cl,cl / jne 0x64c513 / mov cl,[eax+0x1ed] / test / je 0x64cc3d，构成「+0x1EC 或 +0x1ED」布尔回退。
A4. 0x64c9f4 清零点位于 EXIT 事件（事件类型 0x13）移除玩家路径：紧邻 push 0x824fd8 Computer、call 0x501640、push 0x837e04 Removing a player。
A5. 报告称 0x689e90 有 145 条 push 0x8xxxxx 字面量、0x64c380 有 19 条，是否可复算。
A6. 报告称 byte 读 92、dword 读 68、word 读 0：请复核其口径（是否含 cmp 形态、是否排除栈局部、dword 68 是否含 call 间接形态），并指出口径描述是否足够严谨。
B1. 0x5b70ac push 0x85 → call 0x7c8e17 分配；0x5b70d0 lea ecx,[esi+0x28] → 0x5b70d3 call 0x53ecb0 初始化 +0x28 的 10 字节子对象。
B2. +0x28 子对象是 10 字节 POD 键（非虚函数对象），0x53ecb0 用 0xff 填充、0x53ee70 逐字节比较。
B3. +0x4b 语义为 HouseType 索引（-3 无效），写站点 0x5b70ea 与 0x696f99 / 0x696fa6。
B4. +0x53 为顺序号/优先级（建屋循环取最小），不是数组下标。
B5. +0x73 插入置 -1，0x697d2d 复位 -1。
B6. 报告称字段覆盖 +0x00..+0x7b，0x7f..0x84 无字段写站点；请复核 133 字节内是否存在被漏掉的 byte/word 形态字段。

## 硬性要求
- 每条给：站点地址、原始字节、反汇编文本、以及你的复算命令与输出片段。
- 必须包含至少 3 条反控（例如：换一个不相干偏移确认不被命中；用只含 cmp 的口径确认数字会变；确认某地址不属于所称函数）。
- 明确指出报告中任何口径含糊、数字不可复算、或结论超出证据的地方。
- 报告写入 _r292/C_AUDIT.md。
- 禁止反引号。
- 轮次上限 50，一次到位。
