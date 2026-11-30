# R264 C 卡（跨家族只读审计）：复核 R264 六项实测数字

## 角色与边界
只读审计。不得修改任何文件（R14_COMMON / LEAD_LOCK / LEDGER / STATUS_BOARD / BOARD_ARCHIVE / FACT_INDEX 一律只读）。
允许写自己的产物目录 _cards/_r264/C_audit/。

## 待复核的六项（逐项给出 CONSISTENT / INCONSISTENT + 你独立算出的数字）
1. 0x4cad50（tan 查表封装）e8 直接调用点 = 255 个；0x4cade0（atan 查表封装）e8 直接调用点 = 511 个。两者的调用函数并集 = 763 个不同函数入口（760 个各 1 站点、3 个各 2 站点）。
2. tan 主形 252 个函数体形状完全相同：fld A ; fsub B ; sub esp,8 ; fstp [esp] ; call 0x4cad50 ; fmul C ; add esp,8 ; fmul ds:0x7e1738 ; call 0x7c5f00 ; mov ds:W,eax ; ret。且 252 个 W 槽（.data 内 4 字节）互不相同、地址严格递增（0x0087e288 起、0x00b78120 止）。
3. 全部 1008 个槽（每记录 A/B/C/W 各一）在整段 .text 内各自「恰好 1 个写点」，0 个 0 写、0 个多写。
4. 0x4cac40 是浮点平方根（不是钳位）：体内 fcom 0.0 处理 0 与负号，随后指数减半 + 尾数表查 0x8650bc。该表 8192 项，第 i 项按 float 位模式解读为 sqrt(1 + i/8192)（dword 当尾数位读 1+raw/2^23，抽样最大误差 1.18e-7）。据此 0x403ce0 的 C 槽值 = sqrt(2 * 256^2) = 362.0386 = 256*sqrt(2)。
5. 0x7c5f00 的取整模式由 ds:0x822d80 的 dword 决定，实测 = 0x00000E7F；其 bit10-11 = 3，即 RC=3 = 向零截断（truncate），不是 round-to-nearest。
6. 浮点常量 pi/180 = 0.017453292519943295 在全文件共 254 份副本（.rdata 253 + .data 1），其中 252 份被 252 个记录的 A/B 生成函数各读 1 次，2 份未被任何记录读（0x007f4fb8 与 0x00839530）。

## 复算要求
- 用 python3 + pefile 直读 ra2bench/gamemd.exe，不要重跑 objdump（可用 /tmp/text_r264_a.txt 的 Intel 反汇编文本，69,543,320 字节，1,401,556 行）。
- 每一项给出你自己命令的输出摘要（地址 + 字节 + 计数），不得把我的数字当依据。
- 反控至少两条：把目标地址改成相邻错误地址（如 0x4cad51、0x4cade1）确认命中变 0；把第 5 项的 0x00000E7F 换成别的控制字模式验证你的 bit 提取方法。
- 预算 50 轮；一条命令输出多项证据；禁止把同一事实拆成多次单点命令。
- 结论写 _cards/_r264/C_audit/REPORT.md，逐项列 CONSISTENT/INCONSISTENT 与差异。
