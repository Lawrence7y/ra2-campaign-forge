# R211S2 跨家族只读审计（deepseek / 非主力家族复核）

- 目标：`ra2bench/gamemd.exe`，4825360 B，sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`（卡面前缀 73201cc0 一致）
- 依据：`_r185/pe185.py` 的 RAW/r2o/sec_of/dw + capstone 32 位 `disasm_lite`（detail=False），并用 `i686-w64-mingw32-objdump -D -b binary -m i386 -w --insn-width=16` 与 `pefile` 双路独立复算
- 段表（实测）：.text 00401000 vsize 003df38d rawsize 003e0000 / .rdata 007e1000 / .data 00812000 / .rsrc 00b7a000 / .detour 00b93000；.data 文件背面止于 0087e000，虚拟尾至 00b79be4
- 只读：本卡仅新增 `_r211/audit_s2/` 下 probe*.py、verify.py、*.txt、*.bin；未改动任何既有文件

## 判定（每条一行，数字全部为本卡实测）

| # | 判定 | 我的实测数字与依据 |
|---|---|---|
| C1 | **TRUE** | 导入目录 RVA=007955c0、Size=340(0x154)=17×20；非空描述符 16 个 + 1 个全零终止记录；thunk 槽合计 372；序号导入 33。逐 DLL 槽数/序号数：KERNEL32 162/0、USER32 96/0、GDI32 22/0、ADVAPI32 9/0、SHELL32 1/0、ole32 15/0、OLEAUT32 11/11、WINMM 5/0、WSOCK32 19/19、DDRAW 1/0、DSOUND 1/1、VERSION 3/0、COMCTL32 7/1、IMM32 6/0、binkw32 13/0、xyr.dll 1/1；求和 372/33 与总数自洽。pefile 独立复算同为 16 描述符/372 槽（其 ordinal 计数只有 3，因 ordlookup 替 OLEAUT32、WSOCK32 补了名字，故 33 只能由 LUT 高位判定） |
| C2 | **TRUE** | 12/12 逐字节从 hint/name 表读取并匹配：7e1144 SetUnhandledExceptionFilter、7e11c8 InterlockedIncrement、7e11cc InterlockedDecrement、7e15d8 CoRegisterClassObject、7e15d0 OleUninitialize、7e15dc CoDisconnectObject、7e11e0 CloseHandle、7e11dc WaitForSingleObject、7e11f0 Sleep、7e1224 FreeLibrary、7e1214 ExitProcess、7e1240 GetModuleHandleA；pefile 独立复核 12/12 同名 |
| C3 | **TRUE** | 0x815da8=00000000、+4=007c979c、+8=007cb33d、+c=007d386a、+10=007d9fac（+14 起为 0）。消费者 0x7cbdaf 的 6 条相关指令：7cbdba push 0x815dbc / 7cbdc4 call 0x7cbed3，7cbdc9 push 0x815da4 / 7cbdce push 0x812000 / 7cbdd3 call 0x7cbed3（区间元素数 5 与 3945，(hi-4) 分别为 007d9fac 与 007bc950） |
| C4 | **TRUE** | 47B/14 条/唯一 ret 0x7c97ca；168B/60 条/0x7cb3e4；28B/7 条/0x7d3885；17B/4 条/0x7d9fbc；四段字节全长被指令全覆盖（47/47、168/168、28/28、17/17）。objdump 独立复核条数 14/60/7/4、ret 地址一致 |
| C5 | **TRUE** | 7d9fac: push 0x7d9f66 / call [0x7e1144] / mov [0xb7856c],eax / ret（17B 4 条）；7d9fbd: push [0xb7856c] / call [0x7e1144] / ret（13B 3 条）；过滤器 7d9f66 共 70B/24 条/唯一 ret 0x7d9fa9(ret 4)：cmp [eax],0xe06d7363 → cmp [eax+0x10],3 → cmp [eax+0x14],0x19930520 → jmp 0x7dc1c2，否则走 7d9f89 分支后 ret 4。**次序校正与细节见下节 N1** |
| C6 | **TRUE** | 116B/33 条/唯一 ret 0x7b8723。读 0xb7816c(7b86b0)、0xb78140(7b86ca/7b86de)、0xb78154(7b86e8/7b86f9)、0xb78168(7b870c)；call [0x7e11dc] at 7b86f3（push 0x1388 先入栈）；CloseHandle 指针装 ebx(7b86b6) 后 call ebx 于 7b8700、7b8716；Sleep 指针装 esi(7b86d4) 后 push 0/call esi 循环；写 0xb78138=1@7b86c0、0xb7816c=0@7b8702、0xb78168=0@7b8718。全镜像指向 7b86b0 的 rel32：E9 仅 0x6bec44、E8 0 个、jcc 0 个，指针 dword 引用 0 个 |
| C7 | **TRUE** | 0x6be1c0..0x6bec49 = 2697B，线性解码 798 条、字节覆盖 2697/2697、指令边界上 0 个 ret，首条 push ebx、末条 0x6bec44 jmp 0x7b86b0，整体解码恰好收在 0x6bec49。E8→0x6be1c0 全镜像仅 0x6bed48，E9 0 个。**附加事实见 N2** |
| C8 | **TRUE** | dword 0x89a29c 小端全镜像搜索 9 处，逐一命中卡面地址且全在 .text：00429202、004292d0、004292e6、004292ed、004292fa、004f693c、006bd6be、006be151、006becbd；把 PE 头与段间 slack 一并纳入也是 9 处（无镜像外泄漏） |
| C9 | **TRUE** | 0x6be14e = 6a 00 / 68 9c a2 89 00 / ff 15 dc 15 7e 00（CoDisconnectObject(0x89a29c,0)）；0x6becba 同形。紧邻上下文实测顺序为：call [0x7e1384]（OLEAUT32 #34 = RevokeActiveObject，pefile/ordlookup 双证）→ mov [0x840a74],0xffffffff → 上述 CoDisconnectObject → call [0x7e15d0](OleUninitialize)。两处均为该顺序（A: 6be13e/6be144/6be14e/6be15b；B: 6becaa/6becb0/6becba/6becc7） |
| C10 | **TRUE** | 0x7cb33d 体 168B/60 条：eax=[0xb79be0]；为 0 → eax=0x200；否则 cmp eax,0x14 后 jge 保留、否则 eax=0x14（即 max(v,0x14)）；再 push 4 / push eax / call 0x7d3374（0x7d3374 首部 imul esi,[esp+0x14] ⇒ 元素宽×个数）→ [0xb78bc4]；失败 push 4 / push 0x14（并把 [0xb79be0] 回写 0x14）/ 再 call 0x7d3374；仍失败 push 0x1a / call 0x7cd917。填充循环 7cb392..7cb3ab：eax=0x87bf50 起、+0x20、cmp eax,0x87c1d0 jl ⇒ 20 项（(0x87c1d0-0x87bf50)/0x20=20），末项 0x87bf50+0x20×19=0x87c1b0，上界常量 0x87c1d0 |

## 复核中发现的、卡面未写或写法可再收紧的点

- **N1（C5 次序）**：卡面写「先比 [eax] 与 0xe06d7363、再比 [eax+0x14] 与 0x19930520、再比 [eax+0x10] 与 3」，实测次序是 [eax] vs 0xe06d7363(7d9f6d) → [eax+0x10] vs 3(7d9f75) → [eax+0x14] vs 0x19930520(7d9f7b)，后两者位置对调。三个比较项与常量本身全部正确，故 C5 仍判 TRUE，但后续卡面应改写次序。
- **N1b（C5 兜底分支）**：命中 0xe06d7363 之外并非直接「用 [0xb7856c] 处理」：7d9f89 先判 [0xb7856c] 非空、再 call 0x7dc1aa 探测，只有返回值非 0 且指针非空才 push esi / call [0xb7856c]，否则 xor eax,eax，最后 ret 4。卡面写法是简化，不构成错误。
- **N2（C7 的引用全貌）**：0x6be1c0 除 0x6bed48 这一 rel32 调用外，还有**唯一一处指针型引用**——0x6bd83c `push 0x6be1c0` 后 0x6bd841 call 0x7c978a（该包装体形如 thunk 注册/线程入口登记，0x7c970c 内操作 0xb78bc0/0xb78bbc）。卡面「唯一 rel32 调用站点」本身为 TRUE，但若下游据此断言「只有 1 个消费者」会漏掉这条。0x6be1c0 前 3 字节为 90 90 90（对齐全 nop），函数起点成立。
- **N3（objdump 假数字陷阱）**：不加 `-w --insn-width=16` 时 objdump 会把长指令的续行另起一行计入，实测 c7 得 799（真值 798）、c6 得 36（真值 33）、c4c 得 8（真值 7）。这是此前几轮条数对不上的唯一来源。
- **N4（IAT 布局）**：372 个槽的 VA 不连续（0x7e1000..0xb93758 之间按描述符分块：ADVAPI32 0x7e1000、COMCTL32 0x7e1028、DDRAW 0x7e1048、DSOUND 0x7e1050、GDI32 0x7e1058、IMM32 0x7e10b4、KERNEL32 0x7e10d0、OLEAUT32 0x7e135c、SHELL32 0x7e138c、USER32 0x7e1394、VERSION 0x7e1518、WINMM 0x7e1528、WSOCK32 0x7e1540、binkw32 0x7e1590、ole32 0x7e15c8、xyr 0xb93758）。卡面 C1 的「372 个 IAT 槽」是 thunk 计数，不是连续区间长度，下游引用时须注意口径。
- **N5（C9 位置）**：0x6be14e 与 0x6becba 并不在同一函数：前者位于 0x6be1c0 之**前**的函数内（该函数以 0x6be173 ret 0x10 收尾），后者位于 0x6bec49 之**后**的函数内（起点 0x6bec50 push ecx / call 0x7cbddc）。两者互为镜像的 OLE 反注册+释放序列，但「两处」不是同一函数的两条路径。
- **N6（C10 额外副作用）**：分配成功路径还会把选定的 count 回写 [0xb79be0]（7cb357），失败重试路径强制写 0x14（7cb372）。卡面未提，不影响 C10 判定。

## 可复算的最小命令（一条到位，约 40 s）

```
cd /home/t628/projects/ra2-campaign-forge && timeout 290 python3 _r211/audit_s2/verify.py
```

该脚本一次输出：镜像 sha256/大小、C1（rva/size/描述符/槽/序号/逐 DLL）、C2（12 槽名）、C3（表二 5 项 + 消费者 6 条指令 + 两区间元素数）、C4（4 段 字节/条数/ret/覆盖）、C5（三段反汇编 + 过滤器比较项）、C6（116B/33 条/全局/3 个 IAT 站点）、C7（2697B/798 条/末条）、C8（9 处地址+段）、C9（两处上下文）、C10（60 条 + 3 个 call + 20 项/末项/上界）、以及全段 E8/E9/jcc/指针 四类指向 7b86b0 与 6be1c0 的站点清单。
辅助产物（同目录，可删）：probe.py/probe2..7.py 与其 *_out.txt、verify_out.txt、c4a/c4b/c4c/c4d/c6/c7/filt/s9a/s9b.bin（供 objdump 独立复核的裸片段）。

## 我无法确定

1. **0x7dc1aa 的语义**（C5 兜底分支）：只确认它在 7d9f93 被以 [0xb7856c] 为实参调用、返回值决定是否继续调旧过滤器；未逐字节确认它是「判定该指针是否为合法 SEH 过滤器」还是别的校验。
2. **C7 的「同一函数体」是否严格无内部入口**：线性解码 2697B 全覆盖、边界上 0 ret、末端 tail-jmp，静态证据支持单函数；但无法排除运行期经 0x6bd83c 那条 `push 0x6be1c0` 传入的地址被当作独立入口（该指针交给 0x7c978a，其语义未定，见 N2）。
3. **C1 口径的唯一性**：「372 槽 / 33 序号」依赖「thunk 计数」口径；若按 IAT 连续区间或按 pefile 的 imports 列表长度统计会得到别的数（pefile 的 ordinal 计数为 3）。此处不认为卡面错，只是口径未在卡面固化。
4. **0x7cd917 是否 noreturn**（C10/C4 的 OOM 分支）：实测体内有 3 个 ret（7cd93b/7cd95f/7cd988）、被 10 个 E8 站点调用，形态像 terminate/abort 家族；未逐字节确认失败后是否必然不返回，因此「失败则 push 0x1a 调 0x7cd917」之后的控制流走向不作断言。
5. **0x7d3374 的失败返回值确切条件**：只读到首部（imul 求 size、-0x20 上界比较、0x87c584 阈值分支、走 0x7cd9f5/0x7cfb13/0x7cda56），未追完其返回 0 的全部分支，故 C10「失败」判定的触发条件仅为与卡面一致的语义等价描述。
