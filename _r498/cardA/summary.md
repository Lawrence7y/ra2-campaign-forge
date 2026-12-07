# S498-R498-A 取证结论

## 输入与基线

目标文件为 ra2bench/gamemd.exe。单次取证脚本测得 sha256 为 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，文件大小 4825360 字节，ImageBase 为 0x400000。节表包括 .text、.rdata、.data、.rsrc、.detour。R497 锚点全部成立：0x4d1c00 实测 e8 6b d1 fd ff，0x4d1c05 实测 a0 f1 2c 82 00 84 c0，0x822cf1 初值 01。错误锚 +1 与 +2 均不匹配。

## 0x822cf1 的写入者判定

全 .text 字节扫描 f1 2c 82 00 共 4 处，分别是 0x4d1c06、0x705e16、0x71c30a、0x71c47d。向前回溯逐条 detail 解码后，4 处全部属于同一形态：a0 f1 2c 82 00，即 mov al, byte ptr [0x822cf1]，均为 read。write 为 0，unknown 为 0。全 .text 64KB 分块 linear-lite 后对命中项 detail 复核也得到 4 条绝对地址读取，0 条以寄存器加 disp32 形式访问 0x822cf1。

因此 H1 静态绝对写入不成立：没有以 0x822cf1 为内存操作数的 c6 05、88 05、89 05、a2、c7 05 指令。H3 别名或自修改也不成立：linear-lite 检测到的 [reg+0x822cf1] 为 0，且 b8 f1 2c 82 00 与 68 f1 2c 82 00 两种立即数载体计数均为 0。

判定 H2 成立：0x822cf1 位于 .data，节内偏移 0x10cf1，原始 32 字节以 01 01 00 0a 00 00 00 ff ff ff ff 01 00 00 00 开始，装入即值为 01，静态代码只读取它。周围 64 dword 落在 .text 数值范围的 6 项均是 ASCII 片段被误读为数值，真实 .text 指针为 0。静态结构支持它是装入即有的全局标志，运行期值应由库、初始化代码或外部写入维护；但本机静态取证无法指认具体写入者，这是仍缺证据。

一个重要对照：错误地址 0x822cf2 的裸 f2 2c 82 00 出现 41 次，其中 a0 f2 2c 82 00 字面 6 次，按正确指令边界解码为绝对内存操作数 37 次，包含 0x44a141 的 a2 f2 2c 82 00、多处 c6 05 f2 2c 82 00 与 88 1d f2 2c 82 00。这说明同一扫描方法确实能发现真实静态写入，而 0x822cf1 的 0 写入不是扫描失效。卡片要求的错误 disp 精确字面命中为 0 在本实测中不成立，已按实测保留；deadbeef 仍为 0。

## 0x4aed70 的返回语义与三个站点

对 0x4aed70 的 E8 入站调用共 166 个。后续 24 字节内出现 a0 f1 2c 82 00 的站点正好 3 个：0x4d1c00、0x71c304、0x71c477。三处解码顺序完全一致：call 0x4aed70，mov al, byte ptr [0x822cf1]，test al, al，je 分支。

0x4d1c00 站点：call 后紧接 a0 f1 2c 82 00，test 在 0x4d1c0a，je 在 0x4d1c0c，目标 0x4d2311。
0x71c304 站点：call 后紧接 a0 f1 2c 82 00，test 在 0x71c30e，je 在 0x71c310，目标 0x71c353。
0x71c477 站点：call 后紧接 a0 f1 2c 82 00，test 在 0x71c481，je 在 0x71c483，目标 0x71c4c3。

按正确指令边界解码后，未发现真实 [eax+0x822cf1] 或 [reg+0x822cf1] 字段访问；误从 ff a0 中间起译得到的伪指令已被排除。三处 al 实际来源是 moffs 绝对字节读取，test al,al 后 je 在 al 为 0 时跳转，非零时继续顺序路径。

0x4aed70 从入口线性 detail 到首 ret 共解码 368 条，push 53，rep stos 0，rep movsd 0，call 20，mov [reg+disp] 写入 74。入口 sub esp,0x94 并保存 ebx、esi、edi，尾部 ret 0x38，说明它更像带栈上对象或缓冲输出的函数。返回尾部在 0x4af26e 从栈取 ecx，test ecx,ecx，非零则 mov eax,[ecx] 并通过 call [eax] 间接调用；但 0x4af284 的 call 0x43ae50 后没有明显的 mov eax, 返回值指令。因此静态证据不足以断言 EAX 是堆对象指针；更稳妥的结论是 EAX 返回语义至少不是这三个 call 后分支所测试的值，因为这三个站点随后用 mov al, [0x822cf1] 覆写 AL，test al,al 测的是全局标志而非 0x4aed70 的 EAX 返回值。EAX 高 24 位在该 call 后到 test 前未再被设置，但 test al,al 只看 AL，所以 JE 只由 0x822cf1 决定。

## 正反控

正控非零 4 项：0x4d1c05 A0 读取成立，0x705e15 解码为 a0 f1 2c 82 00 并读取成立，E8 入站 0x4aed70 为 166，扫描得到 mov al 读取 4 条。

负控：错锚 +1、+2 不匹配，deadbeef 为 0。错误 disp 的裸字面、moffs 字面和解码后绝对操作数计数分别为 41、6、37，非零；这被记录为实测反证，用于确认方法对静态写入敏感，而不是把 0x822cf1 的零写入解释成工具漏检。

## 产物

取证脚本、证据 JSON 与本摘要均位于 _r498/cardA/。未修改 EXE、FACT_INDEX、check_disc.py 或任何判据。未启动 gamemd.exe，未做动态注入。
