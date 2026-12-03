# R295B — 0x7c9442/0x7c93e8 分配释放内核静态界定（hy4flash-free/exec，80 轮）

工作目录：/home/t628/projects/ra2-campaign-forge
只读来源：_r281_lead/insn.tsv、ra2bench/gamemd.exe、out/reverse/symbols.json；产物放 _r295/r295b/。
本卡无反引号。所有数字必须实测，禁止预估。

## 背景
R295LEAD 已证 0x7c8e17 是薄壳：push 1; push [esp+8]; call 0x7c9442; pop ecx; pop ecx; ret。
0x7c8b3d 是薄壳：push [esp+4]; call 0x7c93e8; pop ecx; ret。
两入口自身零字段写。二者调用宿主交集 584，非严格一一配对。

## 本卡问题与判据
Q：0x7c9442 与 0x7c93e8 的函数体能否静态界定为通用堆 API（HeapAlloc/HeapFree/operator new/delete 或 CRT malloc/free 的 thunk）？
H1 强证：函数体直接 call 已知 Win32/CRT 导入符号（如 kernel32.HeapAlloc/HeapFree、msvcrt.malloc/free）且参数传递与 known signature 一致，或包含明确的特征字节序列（如 6a 01 ff 15 导入表 IAT 调用）。
H2 弱证：函数体仅通过 IAT 间接调用未知导入槽，无法映射到具名 API，但能证明是通用分配/释放接口（参数仅 size/ptr，无类字段写）。
H3 排除：函数体含具体类 vptr 写或对象字段写，说明是类专用而非通用接口。
可同时给出 H1/H2 的证据等级，但必须区分事实与推断。

## 交付（一次命令完成取证+统计+校验，可复算）
写脚本 _r295/r295b/cardB.py 一条命令打印 _r295/r295b/cardB.txt，含：
T1. 0x7c9442 与 0x7c93e8 从入口到首个 ret 的完整指令列表（地址、bytes、mnemonic、operands），逐条复制 insn.tsv 原文。
T2. 两函数体内所有直接 call 目标与所有间接 call 的指令地址/bytes；对间接 call，解析 ModRM 得到目标槽地址或寄存器。
T3. 所有导入 IAT 引用：从 gamemd.exe 导入表（pefile）枚举 kernel32/msvcrt 等 DLL 中与 HeapAlloc/HeapFree/malloc/free/operator new/delete 相关的函数名及 IAT VA；检查 T2 的间接 call 目标槽是否命中其中，输出命中与否。
T4. 两函数体内所有写型指令（严格内存目标判定，如 mov [mem],reg），列地址与偏移；若为 0 明确写 0，并说明是通用接口还是类专用。
T5. 对 T1 中全部地址按 PE 原始字节核对 hex 串一致性（ImageBase 0x400000，节表 RVA 映射），列 PASS/FAIL 计数。
T6. 正反控：正控至少 3 条已知写（0x5c14a5/0x5c14e1/0x5c1540）判为写；反控至少 3 条读（如 0x5d5ec7）判为非写；IAT 名解析在至少 2 个已知导入名上自测；输出 SELFTEST PASS/N FAIL，FAIL 不交付结论。

## 纪律
- 不运行游戏，不做动态取证，不读取运行期堆。
- 严禁整段 .text detail=True 一次性 disasm；只读 insn.tsv 和 PE 小窗口。
- 不追查 harness/server.py/re_guardian.py/re-tool 源码、历史轮次取消原因、COMPACT_STATE 槽窗口、st_mtime_ns、控制字符普查。
- 产物全 LF、CR=0、禁止反引号。
