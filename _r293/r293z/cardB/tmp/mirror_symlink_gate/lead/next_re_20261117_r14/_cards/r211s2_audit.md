# R211S2 跨家族只读审计卡（deepseek）：IAT 全表 + 表二 CRT 初始化器定名 + 关闭链结论复核

## 环境与纪律
- 工作目录 /home/t628/projects/ra2-campaign-forge，目标 ra2bench/gamemd.exe（4825360 B，sha256 前缀 73201cc0）
- 公共 PE 助手 /home/t628/projects/ra2-campaign-forge/_r185/pe185.py：import 后可用 RAW、r2o(va)、dw(va)、sec_of(va)、B、SECS
- 只读：只允许写 /home/t628/projects/ra2-campaign-forge/_r211/audit_s2/ 下的产物，禁止修改任何既有文件
- 严禁对整段 .text 一次性 md.disasm() 且 detail=True；全段扫描只用字节 pattern 或 md.disasm_lite() 再加不大于 64KB 分块
- 所有命令带 timeout，单命令不超过 300 秒；一条命令输出一个判定所需的全部数字
- 每条判定只能是 TRUE / FALSE / PARTIAL，并给出你自己实测的数字作为依据；数字必须自己算，不许照抄本文

## 待复核结论（逐条独立实测）
- C1 PE 导入目录 RVA=0x7955c0、Size=0x154，共 16 个导入描述符、372 个 IAT 槽、其中 33 个是按序号导入。DLL 槽数：KERNEL32 162、USER32 96、GDI32 22、ADVAPI32 9、ole32 15、OLEAUT32 11、WINMM 5、WSOCK32 19、VERSION 3、COMCTL32 7、IMM32 6、binkw32 13、SHELL32 1、xyr.dll 1、DDRAW 1、DSOUND 1。
- C2 指定 IAT 槽的确切导入名：0x7e1144 = KERNEL32.SetUnhandledExceptionFilter；0x7e11c8 = KERNEL32.InterlockedIncrement；0x7e11cc = KERNEL32.InterlockedDecrement；0x7e15d8 = ole32.CoRegisterClassObject；0x7e15d0 = ole32.OleUninitialize；0x7e15dc = ole32.CoDisconnectObject；0x7e11e0 = KERNEL32.CloseHandle；0x7e11dc = KERNEL32.WaitForSingleObject；0x7e11f0 = KERNEL32.Sleep；0x7e1224 = KERNEL32.FreeLibrary；0x7e1214 = KERNEL32.ExitProcess；0x7e1240 = KERNEL32.GetModuleHandleA。
- C3 表二 0x815da8 起首 dword 为 0，其后四项是 0x7c979c / 0x7cb33d / 0x7d386a / 0x7d9fac；消费者 0x7cbdaf 先以 0x815da8..0x815dbc 调 0x7cbed3，再以 0x812000..0x815da4 调 0x7cbed3。
- C4 四个函数体的字节长度分别是 47 / 168 / 28 / 17 字节，指令条数 14 / 60 / 7 / 4，各自唯一的 ret 是 0x7c97ca / 0x7cb3e4 / 0x7d3885 / 0x7d9fbc。
- C5 0x7d9fac 体恰为 push 0x7d9f66 / call [0x7e1144] / mov [0xb7856c],eax / ret；0x7d9fbd 体是以 [0xb7856c] 为实参再调 [0x7e1144] 后 ret。被装的过滤器 0x7d9f66 体内比较 dword [eax] 与 0xe06d7363、dword [eax+0x14] 与 0x19930520、dword [eax+0x10] 与 3，命中则 jmp 0x7dc1c2，否则用 [0xb7856c] 处理并 ret 4。
- C6 0x7b86b0 体 116 字节 / 33 条指令 / 唯一 ret 0x7b8723；体内读全局 0xb7816c、0xb78140、0xb78154、0xb78168，调用 IAT 0x7e11e0（CloseHandle）与 0x7e11f0（Sleep）与 0x7e11dc（WaitForSingleObject，参数 0x1388），并写 0xb78138=1、0xb7816c=0、0xb78168=0。全 .text 内 rel32 目标为该地址的站点只有 1 个，是 0x6bec44 的无条件 jmp（E9），没有 call 站点。
- C7 0x6be1c0 起到 0x6bec49 是同一函数体（2697 字节 / 798 条指令 / 体内无 ret / 以 0x6bec44 jmp 0x7b86b0 收尾）；它唯一的 rel32 调用站点是 0x6bed48。
- C8 全镜像按小端搜索 0x89a29c 的 dword 出现位置共 9 个，全在 .text：0x429202、0x4292d0、0x4292e6、0x4292ed、0x4292fa、0x4f693c、0x6bd6be、0x6be151、0x6becbd。
- C9 0x6be14e 起是 push 0 / push 0x89a29c / call [0x7e15dc]（即 CoDisconnectObject(0x89a29c,0)），0x6becba 起是同形重复；两处都紧跟在「把 [0x840a74] 置 -1 并调 OLEAUT32.#34」之后。
- C10 0x7cb33d 体：先取 [0xb79be0]，为 0 时用 0x200、否则取 max(值,0x14)，再用元素宽 4 调 0x7d3374 分配并存入 [0xb78bc4]；失败则用 0x14 重试一次，仍失败则 push 0x1a 调 0x7cd917；成功后把 0x87bf50 起、步长 0x20、共 20 项（末项 0x87c1b0，上界常量 0x87c1d0）的地址依次写入该数组。

## 输出
写 _r211/audit_s2/audit.md：C1..C10 每条一行判定（TRUE/FALSE/PARTIAL + 你的实测数字），末尾列「我无法确定」的条目。禁止猜测，禁止照抄。
