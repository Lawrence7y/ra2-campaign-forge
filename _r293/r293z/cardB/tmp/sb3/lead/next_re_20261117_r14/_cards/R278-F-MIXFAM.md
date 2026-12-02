# 卡 R278-F-MIXFAM（执行 / exec，轮次配额 80）

## 背景与目标
上一轮把 0x530000 定性为「MIX 登记扫描器」：它用 FindFirstFileA 匹配 0x826620 = ECACHE*.MIX 与 0x826614 = ELOCAL*.MIX，把命中项构造成 MixFileClass（构造器 0x5b3c20，vptr 0x7edf50）后插入全局 0x884d90（DynamicVectorClass<MixFileClass*>）。遗留两个未取得项，本卡专攻：

- U1：0x530000 之后的两个同族函数 0x5301a0 与 0x5304a0 各自做了什么、写入哪些全局变量、通配串分别是什么（线索：EXPANDMD%02d.MIX / CACHEMD.MIX / RA2MD.MIX / RA2.MIX）。
- U2：0x5b3c20 构造出来的 MixFileClass 字段布局（每个字段的偏移、写入它的指令地址、值的来源），以及 0x7d5408 的返回值语义（它返回的是指针、长度还是状态码；调用点 0x530055 之后这个返回值被怎么用）。

## 必须完成的取证（一次命令批量完成）
1. 用 /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv（四列 TSV：地址 TAB 字节 TAB 助记符 TAB 操作数，1392706 行）定位 0x5301a0 与 0x5304a0 的函数边界：给出入口地址、ret/结尾指令地址、栈帧大小（sub esp,N 或 push 序列累计）、以及体内所有 call 的目标（直接地址与 IAT 槽两种都要给）。
2. 对这两个函数各给出：所有 push 的字符串常量地址 + 反解出的字符串；所有 mov [全局],reg 或 mov [全局],imm 形式的目标全局地址与值来源；以及 0x884d90 / 0xabeff0 是否在其中出现（出现就给指令地址）。
3. 用全镜像字节扫描反查：字符串 ECACHE、ELOCAL、EXPAND、CACHEMD、RA2MD、RA2.MIX 各自出现在哪些地址（给出地址与完整字符串），并列出每个字符串地址在 insn.tsv 里被 push 的指令地址。
4. MixFileClass 字段：读 0x5b3c20 起约 0x200 字节的指令，给出 [this+0x0] .. [this+0x28] 每个偏移被哪条指令写入、写入值是什么（立即数就给数值，寄存器就上溯同帧内的定义指令地址）。给出对象总字节数（找 push 0xNN 的分配点）。
5. 0x7d5408：给出它的入口、ret 类型（ret / ret N）、返回寄存器、以及所有 call 0x7d5408 的调用点地址（在 insn.tsv 里统计 call 与 jmp 两种）。对每个调用点说明返回值被写到哪里。
6. 正控与反控：
   - 正控：0x530000 体内必须出现 0x826620 与 0x826614 两个 push；0x884d90 插表指令必须能在 0x530000..0x530195 内找到。
   - 反控：确认 0x5301a0 与 0x5304a0 不是 0x530000 的内部基本块（即 0x530000 函数体内没有任何 jmp/call 落到这两个地址）；确认 0xabeff0 与 0x884d90 不是同一个全局。

## 工具与方法约束
- 解释器：python3；可用 capstone、pefile。/home/t628/projects/ra2-campaign-forge/_r279/n_util.py 里有 rd / u32 / u8 / sec_of / SECS / _data / txt。
- 只允许静态读。不许运行 gamemd.exe。
- 严禁对整段 .text 一次开 detail=True 反汇编（会 OOM）；只对目标函数的小窗口（每次不超过 64KB）开 detail。
- 一次命令输出全部证据，禁止把一个事实拆成多次单点命令。
- 卡面与产物中不要使用反引号字符。

## 交付
脚本写到 /home/t628/projects/ra2-campaign-forge/_r278f/f1_mixfam.py，输出 tee 到 f1_mixfam.txt。最终消息给：
- 0x5301a0 与 0x5304a0 的定性一句话各自是什么 + 通配串 + 写入的全局
- 六个字符串地址表与它们的 push 点
- MixFileClass 字段表（偏移 / 写入指令 / 值来源）
- 0x7d5408 返回语义结论与全部调用点
- 正反控实测值 + 你认为最不确定的一条
