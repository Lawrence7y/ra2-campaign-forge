# R209 执行卡 · 装载器/写回器前置不对称 + 0x410a60/0x410b90 语义补全（只读静态，t628 本机）

## 环境
工作目录 /home/t628/projects/ra2-campaign-forge
二进制 ra2bench/gamemd.exe（sha256 前 8 位 73201cc0）
公共映射模块 _r185/pe185.py 提供 RAW / r2o(va) / dw(va) / cstr(va) / sec_of(va)

## 硬红线
1. 严禁对整段 .text 开 detail=True 一次性 disasm。只用两种模式：(a) md.disasm(buf,addr,count=1) 单条；(b) md.disasm_lite 64KB 分块。
2. 只用 capstone + pefile 或纯 struct，不要外部联网。
3. 所有命令带 timeout，不留孤儿进程。
4. 每条结论必须给 地址 + 字节序列(hex) + 指令文本。禁止预估数字，先实测再写。
5. 卡面不许出现反引号（本卡已遵守，你写产物文件也不要用反引号）。

## 任务（一次脚本跑完，输出到 /home/t628/projects/ra2-campaign-forge/_r209/feeder_out.txt）
请写一个脚本 _r209/feeder.py，用「递归可达定体」求下列函数体（从入口出发，沿 jcc/jmp 顺序流，遇到 ret 停，cap=0x1200），然后回答 T1..T9。定体函数模板（照抄可用）：

def ins_of(entry,cap=0x1200):
    seen=set(); work=[entry]; ins={}
    while work:
        a=work.pop()
        while a<entry+cap:
            if a in seen: break
            b=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+16],a,count=1))
            if not b: break
            i=b[0]; seen.add(a); ins[a]=i
            mn=i.mnemonic
            if mn.startswith('ret'): break
            if mn=='jmp' and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
                break
            if mn.startswith('j') and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
            a+=i.size
    return ins

T1. 求 0x526b00 的函数体：ins 数、跨度、ret 立即数、它读写对象偏移（[ecx+off] / [esi+off] 形态）清单。判断它是不是 INI section 切节/定位键的 helper（看是否调 0x528a10 族或 push 字符串常量）。
T2. 求 0x526810 的函数体：同上；判断它与 0x528a10 的关系（是否 0x528a10 的包装/带默认值的简化读）。
T3. 求 0x528660 的函数体：ins 数、跨度、ret 立即数、压栈形参顺序（从 push 序列反推），并确认它是「字符串写入器」而非读取器。
T4. 求 0x5257c0 的函数体：同上，确认它是不是「整数写入器」，与 0x5275c0 是否同一函数（地址对比）或不同函数。
T5. 求 0x528a10 的函数体：ins 数、跨度、所有 ret 的立即数（逐个列出）、内部对 0x889f64 的引用次数与每处指令（应为读缓冲），以及失败返回路径的返回值。
T6. 求 0x734e60 的函数体（0x410a60 里 push 0xd7 与 "D:\\ra2mdpost\\AbsType.cpp" 后调用）：ins 数、ret 立即数、形参个数。
T7. 求 0x7c91d0 的函数体：ins 数、跨度、ret 立即数，并判断是否为 strncpy/strncpy_s 族（看是否 rep movs 或逐字节循环）。
T8. 交叉引用：在 .text 中对如下 4 个地址做「call 直接调用」的全量计数与调用点地址清单（用 disasm_lite 64KB 分块线性扫，只匹配 call 加该立即数目标）：0x410a60 / 0x410b90 / 0x475540 / 0x475610。每项给出调用点总数 + 前 20 个地址（十六进制）。
T9. 对称成因判定：0x410a60（装载前置，103 条）在 0x410a86 有 je 早退返回 al=0；0x410b90（写回前置，30 条）恒返回 al=1。请核对 0x526810 与 0x5257c0 二者返回值语义，给出「为何装载器需要存在性判定而写回器不需要」的可复算依据（例如 0x526810 返回是否 [section] 是否存在，0x5257c0 返回是否恒 1 或 void）。若无法从字节确证，明确写 UNKNOWN 并说明缺哪一条证据。

## 交付格式
feeder_out.txt 内每项以 "T<n>." 开头，每条断言后跟 [OK] 或 [UNKNOWN]。
脚本自带至少 3 条反控（例如：故意查一个不存在的入口应返回空；0x410b90 必须命中 30 条；0x510f60 必须命中 20 条），反控结果也写进输出。
最后一行打印 FAILS=<n>（正反控失败总数，应为 0）。
