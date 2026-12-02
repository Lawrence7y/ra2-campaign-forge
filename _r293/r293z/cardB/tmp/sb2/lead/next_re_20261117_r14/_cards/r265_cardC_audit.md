# R265 跨家族只读审计卡：AudioEvents 簇四条结论独立复核

## 你的角色
只读复核（role=audit）。禁止修改仓库任何文件，只在报告里给数字与判定。只读工具：python3 + pefile + objdump 文本 + rg。

## 目标文件
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe（PE32 i386，ImageBase=0x400000）。
已知段：.text VA 0x401000 vs 0x3df38d raw 0x1000 size 0x3e0000；.rdata 0x7e1000；.data VA 0x812000 vs 0x367be4 raw 0x412000 size 0x6c000；.rsrc；.detour。

## 待复核的六条断言（逐条给 TRUE / FALSE / 无法判定，并给出你实测的数字）

断言 1：.data 的文件实体只覆盖 0x812000..0x87e000，因此 0x87e180 及之后全部是未初始化 BSS（加载时清零）。请用 pefile 打印 .data 的 VirtualAddress/Misc_VirtualSize/PointerToRawData/SizeOfRawData 四个数，并算出未初始化尾部字节数。

断言 2：下列 14 个槽在整段 .text 内的小端 4 字节立即数出现次数分别为
0x87e180=38、0x87e250=7、0x87e1b8=4、0x87e28c=18、0x87e290=4、0x87e294=14、0x87e298=12、0x87e29c=3、0x87e2a0=27、0x87e2a4=3、0x87e2a8=13、0x87e2ac=4、0x87e2b0=3、0x87e2b4=4（合计 154）。
方法：读 .text 原始字节，对 struct.pack('<I',addr) 做 find 循环。请给出你自己的 14 个数与合计。

断言 3：0x87e294 的内容不是常量标签，而是「audio 类工厂对象指针」：初始化器 0x403ed0 在 0x403eef 执行 mov DWORD PTR ds:0x87e294,esi，其中 esi=edx=入参；唯一调用点 0x406d09 在此之前执行 mov edx,DWORD PTR ds:0x87e724、mov ecx,DWORD PTR ds:0x87e728，而 0x87e724 是 0x4011c0 的返回值，0x4011c0 的 ecx 入参为 0x81626c。请核验：
 (a) 0x403ed0 的 edx 是否确实落到 0x87e294；
 (b) 0x403ed0 是否有除 0x406d09 之外的 call 站点；
 (c) 0x87e724 的写入点是否只有 0x406cf0 附近与 0x406d86 附近；
 (d) 0x81626c 处的字符串字面量是什么（读 .rdata 原始字节，给出可读文本）。
另请注意：0x87e294 还被 10 处用于 cmp DWORD PTR [reg+0xc],0x87e294 形式（把对象 +0xc 字段与此指针比较）。请核验这 10 处的指令原文与地址。

断言 4：0x87e28c = AudioEvents 当前计数、0x87e290 = 其历史最大值。判别依据：(a) 0x81624c 处字符串是 AudioEvents : %05d - Max: %05d；(b) 该字符串在 .text 内只有 1 处引用 0x406784；(c) 0x406772 读 0x87e290、0x406777 读 0x87e28c 后顺序 push 给格式化调用 0x7c8ef4；(d) 0x405240..0x40525c 序列为 inc 当前值、与最大值比较、仅当更大时更新最大值。请逐条核验并给数字。

断言 5：0x87e2b4 是 0x4041d0 的重入保护：0x4041e0 读它、非零即跳到 0x4046f0 提前返回；0x404204 无条件写 1；0x4046d6 与 0x4046e6 写 0 后返回。请核验这四个地址的指令原文，并确认 0x4041d0 内是否存在任何把 0x87e2b4 写成非 0 非 1 值的路径。

断言 6：0x87e298 是一个定长块池管理器：0x403f29..0x403f51 依次 push 0x2000、push 0xc8、edx=0x100000、call 0x4019e0；0x4019e0 内部先 push 0xe8 分配头部并 rep stos 清零 0x3a 个 dword，再把 ecx 存入 [ebx]，把第二实参（0x2000）存入 [ebx+0x18]，随后两次调用 0x4074d0：第一次 ecx=0x100000/(arg+0x1c)、edx=arg+0x1c，第二次 ecx=0xc8、edx=0x64。请核验并给出两次 0x4074d0 的 (块数, 每块字节) 实测值。

## 负控（必须做）
- 把 0x87e180 换成 0x87e184、0x87e250 换成 0x87e254、0x87e1b8 换成 0x87e1bc、0x87e28c 换成 0x87e38c，各跑一次同样的 4 字节扫描，给出四个命中数（预期全为 0）。
- 断言 6 若成立，第二次 0x4074d0 的 ecx 应等于 0xc8（200），如果你实测是 0x2000 或别的值，请如实写并指出我的栈偏移推导错在哪。

## 输出
报告写到 /home/t628/projects/ra2-campaign-forge/_r265/AUDIT_REPORT.md，结构：六条断言各一节（结论 + 实测数字 + 命令），负控一节，最后列「与主会话不一致的条目」清单（没有就写无）。
一条命令尽量输出多项证据，不要逐条磨。轮次预算 50 轮。不得修改任何已有文件。
