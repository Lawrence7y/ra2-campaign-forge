# R486 静态取证裁定（主会话规则 D 复算 65/65 PASS）

## 待回答的游戏代码问题
R484/R485 证明八个站点把同一组四指针写进对象连续槽位，但表内 31 个方法体语义与 0x4d2665 的虚调用落点仍未逐项取证。本轮问：0x7e8b38 的 25 项与 0x7e8b1c 的 6 项究竟呈现怎样的方法签名族，以及 0x4d2544 安装对象在 0x4d2665 的 call [edx+0x60] 命中哪个槽位/目标。可区分观察是每项的字节与返回形态、thunk 链、EDI 的数据流和槽 0x60 对应的表项。

## 两张 HY4-free 执行卡
- 任务 2602（HY4-free，申请 80 轮，实际 72 轮/14.05 分，[OVERTIME: 实测 14.05' vs 预算 8.0']）：_r486/cardA/{forensic.py,evidence.json,summary.md}。逐项解码 25+6 表项、指令签名聚类、E8 入边与八安装器局部入口。最终 evidence 指纹 80c736a18d914142，自检 25/25。
- 任务 2603（HY4-free，申请 80 轮，实际 40 轮/18.38 分，[OVERTIME: 实测 18.38' vs 预算 8.0']）：_r486/cardB/{forensic.py,evidence.json,summary.md}。追 0x4d2544..0x4d2690 窗口内 EDI 来源、0x4d2db0 行为、0x4d2665 虚调用链及全 .text 的 mov reg,[reg] / call [reg+0x60] 形态。最终 evidence 指纹 0f31bcf0801bcd82，自检全部通过。
- 两卡均 succeeded，wait_subagents 正式结果见 _r486/wait_result.txt；主会话未用卡片自报数字替代复算。

## 主会话规则 D 独立复算
_r486/main_recompute.py 65/65 PASS，输出 _r486/main_recompute.json 与 .txt。独立从原始 EXE 重算：EXE sha256、节表基址、四表 run 长度、31 个表项全部落 .text 且互异、槽 24 唯一目标、E8 原始字节入边、0x7e8b1c 前三项 thunk 字节与跳转目标、QueryInterface 前缀字节、AddRef/Release-like 常量一桩、slot-reset 写 +0xc、0x4d28d0 读 +0x34/+0x38 与 ret 4、八站点四常量写入顺序、0x4d2547 allocator-like 调用、0x4d2665/0x4d266e 调用链、两卡片自检与证据指纹。全 .text 相关宽扫描为 disasm_lite / <=64KB 分块；detail 仅用于单址。

## 裁定
1. 0x7e8b38 的 25 项与 0x7e8b1c 的 6 项都是 .text 代码地址且互异；0x7e8b1c 前三项 0x4105e0/0x4105f0/0x410600 是指向 0x7e8b38 前三项的 sub [esp+4],4 + jmp thunk，构成 COM IUnknown 式 thunk 形态。
2. 0x410260 首字节序列 8b44240c5385c075，包含 null 检查返回 0x80004003 与 ret 0xc，支持 QueryInterface-like 签名；0x410300/0x410310 均为 mov eax,1; ret 4 常量桩，支持 AddRef/Release-like no-op 签名，但 AddRef/Release 的槽位先后不能仅凭静态字节确定。
3. 0x410230 实测读全局 0xa8b230 并在两条路径写 [this+0xc]=eax，ret 4，是 slot-reset 签名；是否析构须运行期所有权证据。
4. 0x4d2544 窗口内 0x4d2547 call 0x4d2db0 以 ecx=esi 传参，结果在 eax，没有 mov edi,eax；0x4d255c 首次把入参 EDI 当对象基址写四槽。故 EDI 是函数入口带入的对象指针，不是 0x4d2db0 的返回对象。
5. 0x4d2665 mov edx,[edi] 读取刚安装的 0x7e8b38，0x4d266e call [edx+0x60] 对应 25 项表的第 24 项，目标 0x4d28d0 唯一；该目标读 [ecx+0x34]/[ecx+0x38]，做 16 位组合后写 [eax]，ret 4。没有直接写回 EDI 槽 0，但别名改写可能仍存在，运行期动态类型不可判。

## 边界与未决
- 未改 EXE、FACT_INDEX、DISC_RECHECK、check_disc.py 业务判据；未启动 gamemd.exe；无整段 detail；无孤儿进程。
- E8 原始字节扫描与卡 A 的线性指令边界口径不同（81715 vs 55424；0x7c8b3d 4499 vs 3790），属统计口径差异，不作为事实冲突；本轮裁定只采用两口径共同支持的方向性结论与各自可复算数字。
- 卡 A 的局部入口搜索与 R485 的函数边界搜索口径不同：本轮不覆盖 R485 的八入口结论，也不把局部前驱误称函数入口。
