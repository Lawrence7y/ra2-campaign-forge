# S456-R456-B 结论摘要：0x7CF7E8 二次索引的目标数组基址与步长语义

- 角色=exec，家族=hy4，provider=magpie-anthropic，model=work/cn:hy4flash-free
- 目标：ra2bench/gamemd.exe（PE32, ImageBase 0x400000）
- 取证方式：纯静态（PE + capstone 局部 detail 解码 + 原始字节搜索），未启动 gamemd.exe，无动态取证，无孤儿进程。
- EXE_SHA256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476

## 判定：H1（同源数组）—— 主区分点静态闭合；H2 被否定

区分 H1/H2 的决定性观察（ecx 基址是否同源）静态证据充分且明确：

1. **ecx 基址同源（否定 H2 的"被覆盖/另有来源"）**：
   - 窗口 0x7CF821..0x7CF99C 内 `[ebp-0x10]` 全程仅 3 次触摸：0x7CF821 `mov [ebp-0x10],ecx`（写）、0x7CF97A `mov ecx,[ebp-0x10]`（读）、0x7CF986 `mov ecx,[ebp-0x10]`（读）。
   - 即 0x7CF821 写入的合成地址（R455 闭合的 0x204/0x144 链结果）到 0x7CF97A 之间**没有任何 `[ebp-0x10]` 写入或读取**，中间 ecx 的 38 次写均来自其它操作数，与 `[ebp-0x10]` 无关。
   - 0x7CF97A 的前驱（控制流）是 0x7CF96F `jne 0x7cf97a`；指令本身为 `mov ecx,[ebp-0x10]`，紧接 0x7CF97D `lea ecx,[ecx+edi*8]`。二次索引的 ecx 基址确来自 0x7CF821 的合成地址，无中间覆盖。

2. **edi 边界由 0x7CF8AE..0x7CF8BB 限定（与 H1 一致）**：
   - 到达 0x7CF97A 的路径：0x7CF8BC `mov ecx,[ebp-4]` → 0x7CF8BF `and ecx,1` → 0x7CF8C2 `mov [ebp-0x14],ecx` → 0x7CF8C5 `jne 0x7cf96b` → 0x7CF96B `cmp [ebp-0x14],0` → 0x7CF96F `jne 0x7cf97a`。该路径上 edi 链已执行完毕。
   - edi 链：0x7CF8AE `mov edi,ebx` → 0x7CF8B0 `sar edi,4` → 0x7CF8B3 `dec edi` → 0x7CF8B4 `cmp edi,0x3f` → 0x7CF8B7 `jbe` → 0x7CF8B9 `push 0x3f` / 0x7CF8BB `pop edi`（上限 clamp 到 0x3f）。即 edi = clamp((ebx>>4)-1, 0x3f)，sar 4 表明 ebx 以 16 字节为单位累加 `[ebp-8]`/`[ebp-4]`。
   - 说明：调度卡写"cmp edi,0x3f 在 0x7CF8B7"，实测 cmp 在 0x7CF8B4、jbe 在 0x7CF8B7、clamp pop 在 0x7CF8BB，地址需按此修正。

3. **步长 8 编码高度局部聚集但不为本函数专有**：
   - 8d0cf9（lea ecx,[ecx+edi*8]）全 .text 仅 4 处：0x4565AD、0x45660D、0x7CF97D、0x7CF989；本函数窗口 [0x7CF7E8,0x7CF9C0) 内 2 处（0x7CF97D/0x7CF989）。
   - 0x7CF7E8..0x7CFBE8 解码 347 条中，含 edi*8 的 lea 仅这 2 条 —— 步长 8 的二次索引在本函数内确仅出现两次。
   - 但全镜像另有 0x4565AD/0x45660D 两处，故不能称"本函数专有编码"。

4. **字段访问模式与同类节点一致（静态结构）**：
   - 0x7CF97D `lea` 后 0x7CF980 `mov ecx,[ecx+4]` 读 +4 字段；0x7CF986 重装基址、0x7CF989 `lea`、0x7CF98C `mov [edx+8],ecx`（把槽地址写入 edx+8）、0x7CF98F `mov [ecx+4],edx`。这与窗口前段 0x7CF89A/0x7CF8A8 的 [ecx+4]/[ecx+8] 双向链接写法同构，支持"步长 8 的槽、槽内含可读 +4 字段"的结构判断。

## 实测数字清单

- 窗口 0x7CF821..0x7CF99C：解码 133 条；write_ecx=38、write_edi=17；touch_[ebp-0x10]=3、touch_[ebp-4]=4；call=0。
- 数据流窗口 0x7CF821..0x7CF97A：ecx/edi 写共 49 条；0x7CF97A 直接 `mov ecx,[ebp-0x10]`（regs_write 经 operands/CS_AC_WRITE 复核，capstone5 的 regs_write 弃用字段不可用）。
- 字节锚（10 个全部 @VA=True、@VA+1=False）：
  - 894df0 @0x7CF821：filewide=5 / text=5
  - 8b4df0 @0x7CF97A、0x7CF986：各 filewide=31 / text=31
  - 8d0cf9 @0x7CF97D、0x7CF989：各 filewide=4 / text=4
  - 8bfb @0x7CF8AE：filewide=733 / text=728
  - c1ff04 @0x7CF8B0：filewide=5 / text=5
  - 4f @0x7CF8B3：filewide=6713 / text=3888
  - 83ff3f @0x7CF8B4：filewide=2 / text=2
  - 6a3f @0x7CF8B9：filewide=76 / text=24
- 全 .text 搜索：8d0cf9=4 处（0x4565AD/0x45660D/0x7CF97D/0x7CF989）；8b4df0=31 处（本窗口 0x7CF97A/0x7CF986）。
- 正反控：POS 三锚（0x7CF821/0x7CF97A/0x7CF97D）3/3 命中；NEG 0xDEADBEEF=0、错锚 8d0cfa=0，双反控归零。
- 证据文件：_r456/cardB_evidence.txt（484 行，SHA256=fc7c9b5d9fc218fb222bf865bc0cb28167ab8dee43b65864dc97292c558ae758）。

## 仍缺证据 / 不升格边界

- **不升格运行期身份**：纯静态无法确认 `[ebp-0x10]` 指向的具体运行期对象类型、所属表/容器或该数组的元素身份；本卡只判"基址同源 + 索引步长"，不判对象运行时语义。
- **不把数据等价升格为函数指针语义**：0x7CF980 `mov ecx,[ecx+4]` 读到的是数据字段，静态证据不支持将其解释为函数指针或调用目标；窗口内 call=0，无间接调用证据。
- **"8 字节节点槽"仅为静态结构推断**：证实 lea 步长为 8、槽内有可读 +4 字段与可写 +4/+8 链接字段，但无法从静态证明节点大小"恰好 8 字节"（可能只是 ≥6 的 8 字节对齐槽，或更大对象的字段偏移）；此项按静态可证范围描述，不作大小确证。
- **控制流路径未穷尽全函数**：0x7CF821..0x7CF97A 的线性解码已覆盖可区分窗口，但未对 0x7CF821 之前的函数入口做全路径支配分析；若存在跳入本窗口并改写 `[ebp-0x10]` 的外部路径，理论上可影响结论，但当前 133 条局部解码与 10 锚正反控均未显示此类路径。
- 判定 H1 的结论强度限定于"可区分问题"三项（同源基址、edi 边界、步长局部性）；涉及运行期身份与函数指针语义的部分一律保留为未定。
