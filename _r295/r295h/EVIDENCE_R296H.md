# R296H 静态本体证据：+4 分配指针析构配对与四全局容器真入口簇

## 问题与判据

本轮两个游戏代码问题：Q1，0x5c5990 读 [esi+4] 后是否把同一分配指针交给释放器；Q2，四全局容器头引用是否构成单一小函数族管理的生命周期。判别观察：Q1 看读值是否经 push eax 无条件改写到 0x7c8b3d 且随后清零；Q2 看真实入口函数内是否存在四写簇与后续读/比较，且入口须有 call/jmp 入边。全静态，未启动游戏。

## Q1 字段级析构配对（H1）

函数静态入口 0x5c5990，前界为 0x5c5986 ret 4 加 0x5c5989..0x5c598f NOP，首 ret 0x5c59d6，窗口 24 条，PE ImageBase 0x400000 下 24/24 字节一致。唯一 [esi+4] 读在 0x5c5993 字节 8b4604；test eax,eax 后按 [esi+0xd] 分支，0x5c59a7 push eax，0x5c59a8 call 0x7c8b3d，0x5c59ad add esp,4，0x5c59b0 mov [esi+4],0。第二处 0x5c59cb call 0x7c8b3d 的实参是 0x5c59ca push esi 即 this，不是 [esi+4]。三写入点 0x5c5a6d/0x477c1d/0x5c5abd 均为 894604。全 .text 原始 E8 rel32 扫描和语料文本扫描均显示到 0x5c5990 的直接入边为 0，因此只证字段级配对，不证 this 来自 0x5c1470 嵌入成员族，不推断运行期对象身份。

## Q2 四全局容器头簇（H1，带入口订正）

语料 1,392,706 行，四全局引用 0xabfda0=29、0xabfda4=22、0xabfdb0=29、0xabfdb4=18，合计 98。三组真入口函数 0x5d5ac0、0x5d5e10、0x5d5ed0 各有完整四写簇：count 写、vt 0x7eed20 写、reserve 0xa 写、capacity 写，12/12 簇指令字节 PE 复算一致。0x5d5e73 与 0x5d6000 是 ret 后无 call/jmp 入边的伪入口，必须剔除；0x5d5b20 是回调地址型字面量（17 个 push、零 call/jmp 边），不能当被调用函数入口。注册器 0x5d7ce0 窗 89 条，四全局两引用：0x5d7d03 mov ecx,0xabfda0 交给 0x5d7d08 call 0x5d86d0，0x5d7d1a cmp esi,[0xabfdb0]；工厂 0x5d82b0 窗 20 条零引用、零直接调用者；注册器唯一 E8 调用点 0x52caf6 字节 e8e5b10a00。邻槽 0xabfdac 有 10 个 1 字节写，与四 dword 目标零重叠。

## 子代理与复算

free 执行卡 #1408（S1050）15 轮 303 秒无 OVERTIME，交付 _r296h/a/cardA.py 与 cardA.txt；#1409（S1051）40 轮 634 秒，OVERTIME 2.57 分钟，交付 _r296h/b/cardB.py 与 cardB.txt。deepseek 审计卡 #1410（S1052）42 轮 627 秒，OVERTIME 2.45 分钟，交付 _r296h/audit/audit_recalc.py、audit_recalc.txt、AUDIT_R296.md，15/15 PASS，并指出 cardA 第二个参数跟踪表行误导、cardB 入口模型混入伪入口。主会话独立复算脚本 _r296h/lead/lead_recalc_r296h.txt 17/17 PASS，包括 PE/语料 sha256、24/24 字节、零直接入边、98 引用、唯一注册 E8 与邻槽计数。

## 门禁与边界

check_disc.py 现态保持 exit 1、2 FAIL（C16 348/350 与 C16b unpinned），本轮不回填；FACT_INDEX V657 不回退。运行期对象身份、容器运行期值、间接调用落点留 win-main。无游戏启动，无孤儿取证进程。
