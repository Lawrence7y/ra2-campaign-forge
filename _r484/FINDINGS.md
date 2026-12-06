# R484 静态取证裁定

## 待回答的游戏代码问题
R483 发现的 .rdata 锚点 0x7e8b38/0x7e8b1c/0x7e8b14/0x7e8b0c 究竟是编译器生成的每类虚表、手写回调数组，还是普通数据？能区分候选解释的观察是：对象初始化是否把四个基址按连续槽位一次性写入，以及表内项是否呈现接口 thunk 关系。

## 两卡交付
- 任务 2595（HY4-free，申请 80 轮，实际 15 轮/5.93 分，无 OVERTIME）：_r484/cardA/{forensic.py,evidence.json,summary.md}。逐槽解码 25/6/1/1 项，统计 E8/E9 入站、字面量出现、严格 COL 链接，结论为函数指针表但静态证据不足以区分编译器 RTTI 关闭的回调表与手写回调表。
- 任务 2596（HY4-free，申请 80 轮，实际 17 轮/3.65 分，无 OVERTIME）：_r484/cardB/{forensic.py,evidence.json,summary.md}。独立扫描 .text 指针 run、RTTI 正控、序言分类、外部指针，声称四个基址由对象初始化连续写入，判为 compiler vtable；但其站点地址与判别理由在脚本中硬编码，需主会话复算。

## 主会话规则 D 复算
_r484/main_recompute.py 18/18 PASS；输出 _r484/main_recompute.json 与 .txt。全流程静态，64KB 分块 lite，detail=True 仅用于命中目标；未启动 gamemd.exe，无孤儿进程。

关键复算结果：
1. run 长度：0x7e8b38=25 项，0x7e8b1c=6 项，0x7e8b14/0x7e8b0c=各 1 项；四 run 前后 dword 均指向 .rdata 而非 .text。
2. 8 个唯一初始化站点一致执行四条 mov dword ptr [esi/edi+disp],imm32：0x4d088d、0x4d0909、0x4d0a06、0x4d0cb2、0x4d0fa5、0x4d140e、0x4d1663、0x4d255c。每站点依次写入 [0]=0x7e8b38、[4]=0x7e8b1c、[8]=0x7e8b14、[12]=0x7e8b0c。Card B 的叙述把首站点写成 0x4d0a00，实际写指令起始于 0x4d0a06（字面量 dword 位于 0x4d0a08）；其结论方向成立但地址叙述不精确。
3. 0x7e8b1c 的前三项分别位于 0x4105e0、0x4105f0、0x410600，均为 sub dword ptr [esp+4],4 后 jmp 到 0x7e8b38 的前三项目标 0x410260、0x410300、0x410310，构成 COM 接口 thunk 关系。
4. 严格 RTTI 正控存在（COL 987、TypeDescriptor 962），但四个基址的 COL 字段引用均为 0；0x7e8b1c 自身无 RTTI 支撑，符合非多态 COM 接口表特征。
5. 两卡在“是否严格 MSVC RTTI 虚表”上均同意为否；分歧仅在“是否可称编译器虚表”。本轮复算裁定：四表是一组由程序初始化代码一致安装的接口函数指针表（compiler-generated 或等价手写 COM vptable），不是严格 RTTI 支撑的 C++ 多态虚表；0x7e8b38/0x7e8b1c 为表基址，0x7e8b14/0x7e8b0c 为同一对象后续数据指针槽。

## 未决与边界
- 这些接口表的运行期对象身份、调用者分派路径与槽值变更仍留 win-main 动态派单。
- 是否由编译器自动生成而非手写，仅凭静态字节不能与 RTTI 关闭的编译器输出或手写等价代码唯一区分；能确定的事实是连续槽初始化、接口 thunk 关系和无严格 RTTI 链接。
- 未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py 业务判据；未运行任何动态取证。
