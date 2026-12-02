# R210S2 跨家族只读审计卡（deepseek）：静态单例 vptr 安装站普查与 TiberianSunClassFactory 对象模型结论复核

## 环境与纪律
- 工作目录 /home/t628/projects/ra2-campaign-forge，目标 ra2bench/gamemd.exe（4825360 B）
- 公共 PE 助手 /home/t628/projects/ra2-campaign-forge/_r185/pe185.py：import 后可用 RAW、r2o(va)、dw(va)、sec_of(va)、cstr(va)、B（段字典）、SECS
- 只读审计：只允许写 /home/t628/projects/ra2-campaign-forge/_r210/audit_s2/ 下的产物；禁止修改任何既有文件
- 严禁对整段 .text 一次性 md.disasm() 且 detail=True；全段扫描只用字节 pattern 或 md.disasm_lite() 加不大于 64KB 分块
- 所有命令带 timeout，单命令不超过 300 秒；一次命令输出全部证据
- 每条判定只能是 TRUE / FALSE / PARTIAL，并给出你自己实测的数字作为依据

## 待复核结论（逐条独立实测，不许照抄）
- C1 虚表 0x7ea564 的槽数为 5（五槽全部落在 .text），第 6 个 dword 0x7ea578 = 0x00802400 是 .rdata 指针，故不是槽。
- C2 dw(0x7ea564-4) = 0x8023b8，其 TD 名字为 .?AVTiberianSunClassFactory@@；继承链三项 = TiberianSunClassFactory / IClassFactory / IUnknown。
- C3 全镜像按小端搜索 0xa8e8c8 得 2 个命中：0x4e7ce2（指令 mov dword ptr [0xa8e8c8], 0x7ea564 的立即数位）与 0x6bc436（push 0xa8e8c8 的立即数位）；且 0xa8e8c8 的 r2o 为 None（BSS）。
- C4 极简初始化器共 5 个（函数体恰为一条 mov [BSS],imm32 加一条 ret）：0x429200、0x4e7ce0、0x4e7de0、0x753a3a、0x753aba。
- C5 .data 中静态构造表起点 0x812004、终点（不含）0x815da4，共 3944 项，全部指向 .text；0x429200 在索引 372（表址 0x8125d4），0x4e7ce0 在索引 1197（表址 0x8132b8）；0x4e7de0 与 0x753a3a、0x753aba 不在该表内。
- C6 0x812000~0x812003 这 4 字节为 0x00000000，故这段是两条独立表（0x812004 起 3944 项 + 0x815da8 起另一表），请独立判断 0x815da8 处是否为一张表（我自己测出 0x815da8 的首 dword 不是 .text 地址，count=0，若你测出不同请给出字节）。
- C7 对象 0x89a29c：安装的 vptr 为 0x7e36d4，RTTI 类名 .?AVApplicationClass@@，槽数 11，紧邻其前的 GUID 0x7e36c0 = {96F02EC3-6FE8-11D1-B6FD-00A024DDAFD1}。
- C8 对象 0x87f7e8：静态存在两处写入不同 vptr —— 0x40d1b2 写 0x7e1964（.?AVMouseClass@@，55 槽）、0x4f4233 与 0x4f4c0b 写 0x7ea6fc（.?AVGScreenClass@@，22 槽）；故该槽的 live vptr 静态不可定，只能记为运行期状态。
- C9 0x429270（TiberianSunClassFactory 的 CreateInstance）体内比较的 GUID 是 0x7e36c0 {96F02EC3}、0x7f7c90 {00000000-0000-0000-C000-000000000046}、0x7ea6e8 {96F02EC7-6FE8-11D1-B6FD-00A024DDAFD1} 三个；失败返回 0x80070057 / 0x80040110 / 0x80004002，以及调用 0x7c8b3d 释放。
- C10 0x429210（slot0 QueryInterface）只比较两个 IID：0x7f7ca0 与 0x7f7c90，成功时 mov [edx],eax 并 call dword ptr [ecx+4]（AddRef 等价），失败返回 0x80004002，参数为空返回 0x80004003。

## 输出
写 _r210/audit_s2/audit.md：C1..C10 每条一个判定行（TRUE/FALSE/PARTIAL + 实测数字），末尾列「我无法确定」的条目。禁止猜测。
