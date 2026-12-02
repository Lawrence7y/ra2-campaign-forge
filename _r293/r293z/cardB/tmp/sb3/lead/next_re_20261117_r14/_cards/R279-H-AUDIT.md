# 卡 R279-H-AUDIT（只读审计 / audit，轮次配额 50）

## 身份与禁令
你是跨家族只读审计员。只读、只算、不改任何文件（除你自己的产物目录 _r279a/）。禁止运行 gamemd.exe。禁止对整段 .text 开 detail=True（OOM 红线）。一次命令输出全部证据，禁止逐条单点命令磨预算。50 轮内必须一次交付，超时即视为失败。

## 待审结论（逐条给 CONFIRMED / REFUTED / UNDETERMINED，并给出你自己算出的数字）
本轮（R279）主会话在 gamemd.exe 静态取证得到以下 9 条结论。你的任务是独立复算，不要采信我给的说法，也不要替我找解释——只判真假。

- P1：AbstractTypeClass 主虚表 0x7e2000 的槽 25（+0x64，函数 0x410a60）是 LoadFromINI：体内 call 0x528a10（ReadString）2 次、call 0x528660（WriteString）0 次，并先 call 0x526b00 清对象 +4/+8。
- P2：同表槽 26（+0x68，函数 0x410b90）是 SaveToINI：体内 call 0x528660 2 次、call 0x528a10 0 次，并先 call 0x5257c0。
- P3：该规律在 13 个 view0 恰 27 槽的类上无一例外（类表：AbstractTypeClass 0x7e2000 / AITriggerTypeClass 0x7e2a50 / CampaignClass 0x7e4a28 / HouseTypeClass 0x7eab58 / ScriptTypeClass 0x7f1008 / SideClass 0x7f2ec0 / TagTypeClass 0x7f45c4 / TaskForceClass 0x7f4680 / TeamTypeClass 0x7f47d0 / TiberiumClass 0x7f5728 / TriggerTypeClass 0x7f5904 / WarheadTypeClass 0x7f6b30 / WeaponTypeClass 0x7f73b8）。请自行对每类读 T=u32(COL+4)，取 u32(T+0x64) 与 u32(T+0x68)，用 capstone 在 <=0x500 字节窗口内数 call 0x528a10 / call 0x528660 的次数。
- P4：槽 11（+0x2c）是 GetTypeID：12 个叶子类各返回不同立即数，实测 WarheadTypeClass 0x32、WeaponTypeClass 0x31、TeamTypeClass 0x23、TaskForceClass 0x21、TagTypeClass 0x2d、TiberiumClass 0x2e、ScriptTypeClass 0x1b、SideClass 0x1c、AITriggerTypeClass 0x3b、CampaignClass 0x0a、HouseTypeClass 0x0e、TriggerTypeClass 0x27；抽象基类 AbstractTypeClass 该槽仍是 0x4c9150（xor eax,eax; ret）。
- P5：槽 12（+0x30）是 GetObjectSize，同 12 类各返回不同立即数：Warhead 0x1d0、Weapon 0x160、Team 0xf8、TaskForce 0xd4、Tag 0xa4、Tiberium 0x128、Script 0x234、Side 0xb4、AITrigger 0x110、Campaign 0x3a0、House 0x1b0、Trigger 0xb4。
- P6：0x7e2000 与 0x7e1f50 两表在槽 0..22 上并非全同：不同处只有槽 8（ATC 0x410c30 / AC 0x4105a0）与槽 13（ATC 0x410be0 / AC 0x410410）。
- P7：全局 0x887680/0x887684/0x887688 三个 dword 在全镜像里只有 6 条指令引用：3 条写（0x410112 / 0x410117 / 0x41011c，函数 0x410110 内，写 eax 而 eax 由 0x410100 的 xor 模式清零上下文给出）、3 条读（0x4104c4 / 0x4104ce / 0x4104d7，都在槽 18 函数 0x4104c0 内）。由此得结论：槽 18 的默认坐标输出恒为 (0,0,0)。
- P8：0x410c30 是 AbstractTypeClass 的标量删除析构：先写 4 个 vptr（0x7e2000/0x7e1fe4/0x7e1fdc/0x7e1fd4），再用 0x410c80..0x410c96 的循环把 this 从全局 0xa8e968 容器中压实移除（0xa8e978 是它的元素计数），然后 call 0x4101f0（基类 4 写构造），最后按 [esp+0xc] 的低位调 0x7c8b3d 释放。
- P9：0x410800（AbstractTypeClass 构造）在尾部 0x410945 把 this 追加进同一容器：mov ecx,[0xa8e978] / inc ecx / mov [0xa8e978],ecx / mov ecx,[0xa8e96c] / mov [ecx+eax*4],ebp。即 AbstractTypeClass 的实例是被全局登记且析构时摘除的。

## 你需要的输入
- 二进制：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 指令全表（4 列 TSV：地址 TAB 字节 TAB 助记符 TAB 操作数，1392706 行）：/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
- 工具库：/home/t628/projects/ra2-campaign-forge/_r279/n_util.py（rd / u32 / u8 / sec_of / SECS / _data / txt）
- 段表（实测）：.text VA 0x401000 vsize 0x3df38d raw 0x1000 rawsz 0x3e0000；.rdata VA 0x7e1000 vsize 0x30074；.data VA 0x812000 vsize 0x367be4 raw 0x412000 rawsz 0x6c000（raw 到 0x87e000 为止，其后为 BSS）

## 交付
脚本写到 /home/t628/projects/ra2-campaign-forge/_r279a/a1_audit.py，输出 tee 到 a1_audit.txt。
最终消息只给：P1..P9 每条一行判定 + 你实测的关键数字（次数 / 立即数 / 地址），以及你认为最可疑的一条及其理由。不要写长篇解释。
