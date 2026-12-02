# 卡 R280R-C-AUDIT-VERIFY（只读复核 / audit）

你只做只读复核，不得修改任何文件，不写脚本落盘（可临时写到 /tmp）。请逐条判定下列 7 条命题，每条给 CONFIRMED / REFUTED / UNDETERMINED，并给出你自己实测的地址与字节作为依据。

工具提示：指令缓存表在 /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv，TSV 四列（十六进制地址 / 十六进制字节 / 助记符 / 操作数），无表头，1392706 行。二进制在 ra2bench/gamemd.exe，ImageBase 0x400000。禁止对整段 .text 开 md.detail=True。

## 命题

P1. 0x52f60b 是 nop 填充而不是函数入口。依据应为：0x52f60a 是 ret，0x52f60b..0x52f60f 是 5 条 nop，且 0x52f60b 既不是 call 目标也不是任何分支目标，文件原始字节中不存在等于 0x52f60b 的小端 dword。

P2. 函数 0x52f620 是一个命令行/启动参数解析器。依据应为：函数体 [0x52f620,0x52fb40] 内 push 的立即数指向 .rdata 字符串，且这些字符串形如 -record、-play、-ATTRACT、-CD、-WIN 等命令行开关。

P3. 全 .text 对 0x52f620 的直接 call 恰 1 处，位于 0x6bc08c。

P4. 0x6bc08c 所在函数的入口是 0x6bb9a0，且 0x6bb9a0 的唯一直接调用者是 0x7cd8ea；0x7cd8ea 位于 PE 入口函数内（PE 入口 VA 为 0x7cd80f）。

P5. 全局 0xa8d5f8 在整个镜像中的直接写者恰 6 个：0x48cf9a、0x52dc3b、0x52dd10、0x52dd2a、0x52e96a、0x52f9f2；其中唯一置 bit2（值 4）的是 0x52f9f2，且全镜像不存在清 bit2 的掩码（即没有 and 该 dword 的 0xfb 掩码）。

P6. 0x52f9f2 的置 bit2 由命令行开关 -ATTRACT 触发，判定链为 0x52f9d9 push 0x826520 → 0x52f9df call 0x7ca4b0 → 0x52f9e7 test eax,eax → 0x52f9e9 je 0x52f9fc → 0x52f9eb mov eax,[0xa8d5f8] → 0x52f9f0 or al,4 → 0x52f9f2 mov [0xa8d5f8],eax。并且 0x826520 处的字符串实际是 -ATTRACT。

P7. 录像读块（0x52db40..0x52dc07 那 7 次 call dword ptr [reg+0x24]）是否执行由 esi 决定而非由标志位决定：0x52db09 mov eax,[0xa8b238] / 0x52db0e cmp eax,ebx / 0x52db10 jne / 0x52db12 mov esi,0x12 / 0x52db19..0x52db24 得 esi=0x10 或 0x11；随后 0x52dcd5 lea eax,[esi+1] / 0x52dcd8 cmp eax,0x12 / 0x52dcdb ja 0x52e446，故 esi==0x12 时读块必不执行。

## 额外要求
Q1. 请指出上述 7 条中你认为依据最弱的一条，并说明需要什么额外证据才能钉住。
Q2. 请独立检查：0x52db33 的 test 掩码是 2 还是 4；0x52dce8 的 test 掩码是 2 还是 4。

## 禁止
不得修改 lead/ 下任何文件；不得运行 gamemd.exe；不得追查 harness / re-tool / server.py / re_guardian.py。
