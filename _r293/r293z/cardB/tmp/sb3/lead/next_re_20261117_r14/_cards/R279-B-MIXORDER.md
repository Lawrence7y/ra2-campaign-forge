# 卡 R279-B-MIXORDER（执行 / exec，轮次配额 80）

## 背景与目标
R278 已把 0x530460 定性为主游戏 MIX 批量装载器（入口字节 81 ec 98 01 00 00 = sub esp,0x198），并实测它推入的字符串依次为 CONQMD.MIX / GENERMD.MIX / GENERIC.MIX / ISOGENMD.MIX / ISOGEN.MIX / CONQUER.MIX / CAMEOMD.MIX / CAMEO.MIX / MAPSMD%02d.MIX 等。遗留两个未取得项：

- U3：0x530460 内各 MIX 段落的**先后依赖与失败回退**——每个段落是否带返回值检查、检查失败后是跳过、重试还是提前返回；段落之间是否有共享的栈上对象（如 0x4739f0 返回的对象）传递。
- U4：MixFileClass 构造器 0x5b3c20 写出的字段中，+0x1c 子表的元素类型、+0x14 与 +0x18 两个头字段的含义（是文件数 / 表偏移 / 校验和，还是别的）。

## 输入
- 二进制：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 指令全表：/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv（4 列 TSV：地址 TAB 字节 TAB 助记符 TAB 操作数）
- 工具库：/home/t628/projects/ra2-campaign-forge/_r279/n_util.py

## 必须完成的取证（一次命令批量完成）
1. 给出 0x530460 的函数边界：入口、所有 ret 地址与 ret 形式、栈帧大小、总指令数；用 insn.tsv 确认下一个函数入口（0x530460 之后第一条满足"前一字节为 ret 或 int3/nop 填充"的地址）。
2. 列出 0x530460 体内**全部** push 立即数地址（imm 落在 0x7e1000..0xb96000 段内）并反解字符串；对每条给出它所在基本块的首地址。
3. 对每个 MIX 字符串 push 点，向后 12 条指令窗口，判定该段落是否检查返回值（test/cmp + 条件跳转），给出判定依据的指令地址；归纳成表：字符串 / push 地址 / 后续是否检查 / 跳转目标 / 不检查时是顺序继续还是跳过。
4. 给出 0x530460 体内所有 call [reg+disp] 的 disp 与调用地址；以及所有直接 call 的目标地址（去重后按地址排序）。
5. MixFileClass：从 0x5b3c20 起逐条反汇编到第一个 ret 后填充止（窗口上限 0x1dc+0x20 字节），列出所有 mov [esi+disp],src / mov byte [esi+disp],src 的 disp、指令地址、源（立即数给值，寄存器给同函数内上一次定义该寄存器的指令地址）。
6. 对 +0x14 / +0x18 / +0x1c 三个字段，用 insn.tsv 全表检索 + 0x14] + 0x18] + 0x1c] 形态但**仅限基址寄存器为 MixFileClass 实例可信来源的调用点**：即先找出所有 call 0x5b3c20 的调用点，再在调用点之后 0x40 条指令内检索对同一寄存器 +0x14/+0x18/+0x1c 的读写，给出地址与助记符。若命中太少（少于 3 条），改为报出 0x5b3c20 自身对这些偏移的写入值，并明确声明"外部消费者静态未找到"。
7. 正控与反控：
   - 正控：0x530460 首条必须是 81 ec 98 01 00 00；0x5b3c20 必须写 [esi+4] / [esi+8] / [esi+0xc] / byte [esi+0x10] / byte [esi+0x11] / byte [esi+0x12] / [esi+0x14] / [esi+0x18] / [esi+0x1c]；0x5b3c20 内必须出现 call 0x7d5408。
   - 反控：确认 0x5304a0 不是函数入口（0x53049f 为 8d 4c 24 10）；确认 0x530460 与 0x5301a0 之间没有互相 call。

## 工具与方法约束
- python3 + capstone + pefile。只允许静态读，不许运行 gamemd.exe。
- 严禁对整段 .text 一次开 detail=True（OOM 红线）；只对目标函数窗口（每次 <= 0x400 字节）detail。
- 一次命令输出全部证据，禁止逐条单点命令磨轮次。
- 卡面与产物文件里不要出现反引号字符。

## 交付
脚本 /home/t628/projects/ra2-campaign-forge/_r279e/e1_mixorder.py，输出 tee 到 e1_mixorder.txt。最终消息给：
- 0x530460 边界与 MIX 段落顺序表（字符串 / push 地址 / 是否检查 / 失败行为）
- 检查/不检查的实测计数
- MixFileClass 字段写入表（disp / 指令 / 源），以及 +0x14/+0x18/+0x1c 的语义结论（不确定就明说）
- 正反控实测值 + 你认为最不确定的两条
