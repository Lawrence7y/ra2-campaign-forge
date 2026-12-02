# R285-A-HOTKEYTABLE · gamemd.exe 46 个命令类的 INI 键串全表

## 目标
静态测出 Init Commands 注册的 46 个命令类各自的 INI 键名（来自其 vtable 槽 1），并给出每类的类名、vtable 地址、槽 1 实现地址、槽 1 体内的格式串地址与串文本。禁止跑动态，禁止启动 gamemd.exe。

## 已确认前提（可直接用，不要重复验证）
1. 镜像 ra2bench/gamemd.exe，sha256 前 16 位 73201cc021497c95，ImageBase 0x400000。
2. 46 个命令类的 vtable 由 R284 用 RTTI 定名，例如 0x7ebe14 = MultiplayerDebugCommandClass、0x7eb84c = CreateTeam。
3. 基类 vtable 0x7ebe3c 槽 5/6/7 = 0x535bd0 / 0x535be0 / 0x535bf0；0x7eb84c 槽 1 = 0x535c20，其体为 mov eax,[ecx+4]; push eax; push 0x826f84; push 0xa8f5b4; call 0x7c8ef4; add esp,0xc; mov eax,0xa8f5b4; ret，0x826f84 处是串 TeamCreate_%d，0xa8f5b4 是 .data 内的格式化缓冲。

## 具体任务
1. 枚举 46 个类 vtable 的地址清单（以 RTTI 为准：vtable-4 是 .rdata 的 COL，COL+12 指向 .data 的 TypeDescriptor，名字从 TypeDescriptor+8 起；这条口径 R284 已实测 46/46 命中，直接沿用）。
2. 对每个 vtable 取槽 1（vtable+4）的指针，反汇编该函数直到 ret（必须做分支可达 walk，不能停在第一个 ret 就收；若体内有 jmp 到更远地址也要跟进，jmp 目标小于当前地址才视为尾跳）。
3. 解析槽 1 体内所有 push 立即数里落在 .rdata 的指针，读出该处的 C 字符串（最多 64 字节，遇 0 截断）。判定哪个是格式串（含 %d 或 %s）、哪个是写缓冲（落在 .data 或 .bss 的固定地址）。若槽 1 体内有 call，记录被调函数地址（预期会是 0x7c8ef4 一带的 sprintf 类，或它自己的包装）。
4. 输出表：行号 / 类名（RTTI 原名，含 .?AV 前缀）/ vtable 地址 / 槽 1 地址 / 槽 1 体内指令条数 / ret 地址清单 / 格式串地址 / 格式串文本 / 写缓冲地址。
5. 统计：有多少个类共享同一个槽 1 地址（若共享则给出共享组的类名清单）；有多少个类的槽 1 是 xor al,al 或 ret 这类空体。
6. 交叉核对：对 CreateTeam 类，用 R284 已测的 10 个 id（1..10）验证格式串 TeamCreate_%d 与 [ecx+4] 的关系，并说明 [ecx+4] 是命令对象内偏移 +4 的 id 字段（给出一条字节证据：某个 CreateTeam 构造子在 [eax+4] 写立即数的指令地址与字节）。

## 输出与交付
- 脚本写 /home/t628/projects/ra2-campaign-forge/_r285/A_hotkeytable.py，全部输出重定向到 _r285/A_hotkeytable.txt，一条命令完成：timeout 600 python3 _r285/A_hotkeytable.py > _r285/A_hotkeytable.txt 2>&1
- 脚本必须自带正反控：
  - 正控：0x7eb84c 槽 1 必须解析出 TeamCreate_%d（已知真值）。
  - 正控：基类 0x7ebe3c 槽 5 必须是 0x535bd0，且其体为 xor al,al 后 ret 4（已知真值）。
  - 反控：不能把槽 5/6/7 当成键串来源（这三槽是 2 到 5 条的空体，没有 push 字符串）。
  - 反控：类数必须恰好 46；若不等于 46 就是 RTTI 口径又错了，要报告而不是改阈值。
- 脚本末尾打印 PASS/FAIL 汇总行，形如 PASS P1 ... 或 FAIL P1 ...，正反控全 PASS 才算交付。
- 内存纪律：严禁对整段 .text 开 md.detail=True 一次性 disasm；只在目标函数的小窗口（不超过 4 KB）开 detail，或全段用 disasm_lite。
- 不要修改仓库里除 _r285/ 以外的任何文件，不要碰 STATUS_BOARD.md、R14_COMMON.md、LEAD_LOCK、check_disc.py。

## 交付格式
最终回答给出：脚本路径、txt 路径、46 行表的关键列（类名/槽 1 地址/串文本）、共享组统计、PASS/FAIL 汇总、以及任何与前提冲突的实测差异（如实报告，不要迎合前提）。
