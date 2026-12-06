# R412 Card B · facts.md

**角色**：R17 静态逆向执行员（hy4 / executor）；只读反汇编，未启动 `gamemd.exe`。
**结论**：**H1 成立（有保留）**——`[edx+0x284]` 写入的毫秒浮点有**静态可读的上层消费者**：`0x720e50` getter 以索引取同一对象数组，`fld [edx+0x284]` 后传给 `0x7c5f00`。第二次「除 1000」不在 0x7208dc 指令本身，而在 `0x7208dc call 0x7c9380` 这个 64 位除法辅助函数：分子 = `eax`(0x408560 返回的毫秒) 与 `edx`，分母 = `0x3e8`(1000) 与 `0`，结果 `eax` 被 `fild/fstp` 写回 `[edx+0x284]`。字段语义与音频播放进度/时间戳一致，但静态证据不足以断言具体 UI/回调动作。

## 1. 身份校验与反控

| 项 | 实测值 |
|---|---|
| exe | `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe` |
| exe sha256 | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` |
| `.text` 起址 / 大小 | `0x401000` / `4,063,232` 字节 |
| `.text` sha256 | `c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738` |
| 主窗口 `0x720880..0x7209a0` sha256 | `c90554979bce22371c9cb62fe8cc2f7cb3485b67bae5902fce22767f19be5763` |
| 关键窗口 `0x7208c0..0x7208f2` sha256 | `90c97b286b81ab0905f36fae98184f0ead4a42c8f77e8398e93feae4bebcbde1` |

- **正控**：`0x7208ce` 原始 5 字节 `e8 8d 7c ce ff`，首字节 `e8`，`rel32=-3244915`，目标 `0x7208ce+5-3244915 = 0x408560`。detail 反汇编：`call 0x408560`。
- **错位反控**：从 `0x7208cf` 起反汇编得到 `8d7cceff lea edi, [esi + ecx*8 - 1]`，与正确指令明显不同。
- **全 `.text` 直接 call `0x408560` 唯一性**：以 `e8 + rel32` 字节模式扫描，命中 **1 处**（`0x7208ce`）。

## 2. 写入链（`0x7208ce..0x7208ec`）

```
0x7208b8 e8537dceff  call 0x408610           ; 前置调用，含 bytes/sec 计算（R410/R411）
0x7208c1 8b6f18      mov ebp, [edi+0x18]      ; 取对象数组基址
0x7208c4 8b542410    mov edx, [esp+0x10]
0x7208c8 8d4c2418    lea ecx, [esp+0x18]
0x7208cc 03ee        add ebp, esi             ; ebp = 数组基址 + 索引偏移
0x7208ce e88d7cceff  call 0x408560            ; 返回毫秒整数 eax
0x7208d3 6a00        push 0                   ; 64位除数 high = 0
0x7208d5 68e8030000  push 0x3e8               ; 64位除数 low = 1000
0x7208da 52          push edx                 ; 64位被除数 high
0x7208db 50          push eax                 ; 64位被除数 low = 毫秒
0x7208dc e89f8a0a00  call 0x7c9380            ; 64/64 除法辅助
0x7208e1 8b5500      mov edx, [ebp]           ; edx = 目标对象指针
0x7208e4 89442414    mov [esp+0x14], eax      ; 保存除法结果
0x7208e8 db442414    fild dword [esp+0x14]    ; 整数 -> float(ST0)
0x7208ec d99a84020000 fstp dword [edx+0x284] ; 写对象字段 +0x284
```

`fstp dword [edx+0x284]` 的机器码 `d9 9a 84 02 00 00` 中 `84 02 00 00` = disp32 `0x284`，`modrm=0x9a`（mod=10，reg=011，rm=010=edx）。

## 3. 上层消费者：`0x720e50`

```
0x720e50 8b442404        mov eax, [esp+4]        ; 索引
0x720e54 8b5124          mov edx, [ecx+0x24]     ; 数组长度
0x720e57 3bc2            cmp eax, edx
0x720e59 7314            jae 0x720e6f
0x720e5b 8b4918          mov ecx, [ecx+0x18]     ; 同一对象数组
0x720e5e 8b1481          mov edx, [ecx+eax*4]    ; 对象指针（与写入时 [ebp] 同构）
0x720e61 d98284020000    fld dword [edx+0x284]   ; 读回毫秒浮点 -> ST0
0x720e67 e894500a00      call 0x7c5f00           ; 消费 ST0（浮点参数）
0x720e6c c20400          ret 4
0x720e6f 33c0            xor eax, eax
0x720e71 c20400          ret 4
```

- getter 窗口 `0x720e50..0x720e74` sha256：`93bed06be5511d23fcce9a742863e9a409b34aaf86a1ca6710b1379eb4cc200c`。
- 另一个读取点：`0x720dfd cmp byte [ecx+0x289], bl`、`0x720dd0 mov al, byte [ecx+0x289]`——紧邻 `+0x284` 的 `+0x289` 状态字节，说明该对象在 `0x720dxx` 的 UI/状态选择路径中被反复访问（同对象身份线索）。
- **全 `.text` disp32=0x284 字节模式命中 35 处**，逐一 detail 复核后：
  - 浮点访问共 **2 条指令**：`0x7208ec fstp dword [edx+0x284]`（写内存字段）、`0x720e61 fld dword [edx+0x284]`（读内存字段），均在 `0x7208xx` 对象路径。注：capstone 将 `fstp` 的操作数访问标记记为 R（源于 ST0 弹出语义），故 `evidence.json` 的 `disp284_float_reads` 列表含两条；实际内存方向依 x86 语义判定为 `fstp` 写 / `fld` 读。
  - 其余 33 处均为整数 `mov/lea/call dword [reg+0x284]`（如 `0x719983 mov [edx+0x284], ecx`、`0x719b23 mov ecx, [ecx+0x284]`、`0x5f7237 mov [ebp+0x284], ebx` 等），属于不同对象类型或栈帧槽位，**不是**本毫秒字段。

## 4. 第二次除 1000 的确切位置与语义

- 调度卡说「0x7208dc 附近第二次除 1000」：`0x7208dc` 本身是 `call 0x7c9380`，不是 `div` 指令；真正的 `div` 在该辅助函数内。
- `0x7c9380..0x7c93e8` sha256：`84d17e172ff5e6bce23b7837cc15439649f685d00b3cdff9cc07cae79a0a88f2`。关键片段：
  ```
  0x7c9382 mov eax, [esp+0x18]   ; divisor high
  0x7c938a mov ecx, [esp+0x14]   ; divisor low  = 0x3e8
  0x7c938e mov eax, [esp+0x10]   ; numerator high = edx
  0x7c9392 xor edx, edx
  0x7c9394 div ecx               ; 64/32 或 64/64 除法路径
  0x7c9398 mov eax, [esp+0xc]    ; numerator low = ms
  0x7c939c div ecx               ; 结果 eax = ms / 1000
  ```
- cdecl 调用者压栈顺序（从右到左）：`push 0`(divisor high) → `push 0x3e8`(divisor low) → `push edx`(num high) → `push eax`(num low)。辅助函数用 `ret 0x10` 清 16 字节参数，验证 4 参数映射无误。
- 结论：第二次除 1000 作用于 **`0x408560` 返回的毫秒整数**，得到**秒级数值**（`eax`），随后 `fild` 成浮点写入 `[edx+0x284]`。注意：R411 已证 `0x408560` 分子是 RIFF data 字节数、`[ecx+0x14]` 是 bytes/sec，结果本就是毫秒；再除 1000 得到秒。因此 `[edx+0x284]` 的浮点语义更可能是**以秒为单位的浮点时长/进度**，而非"毫秒浮点"。这是 H1 的精修：字段来自毫秒链，但写入值是秒。

## 5. 假设判定

| 假设 | 判定 | 依据 |
|---|---|---|
| H1 | **成立（精修）** | 上层消费者 `0x720e50 fld [edx+0x284] → call 0x7c5f00` 实证存在；第二次除 1000 = ms→s，写入的是秒浮点 |
| H2 | 排除 | 存在明确静态可读消费者 `0x720e61`，不是"仅写无读" |
| H3 | 排除 | `0x7208ec` 与 `0x720e61` 使用同构对象数组（`[reg+0x18]` → `[ecx+eax*4]` → `[obj+0x284]`），且 `0x7208c1` 的 `ebp=[edi+0x18]` 与 getter 的 `[ecx+0x18]` 对应；非不同对象类型 |
| H4 | 部分保留 | 无法静态确定 `0x7c5f00` 的具体动作（是否 DirectSound/UI 刷新）；需符号或动态采样才能命名"

## 6. 仍缺证据 / 后续建议

- `0x7c5f00` 无符号，未能静态确认它是 DirectSound 缓冲区定位还是 UI 文本格式化；若需定名，建议在 `win-main` 节点做动态采样或查 `out/reverse/symbols.json` 是否已有条目（本次只读本机静态库，未追查符号表内容）。
- `0x408560` 的被除数 RIFF data 字节数与 `[ecx+0x14]` bytes/sec 来自 R410/R411，本卡片未重新验算其内部指令（仅验证唯一调用点）。
- 全 `.text` 字节模式扫描按 `disp32==0x284` 命中 35 处，可能有极少数使用 8/16 位位移或 `disp32` 被拆分的访问未覆盖；但浮点 `+0x284` 仅 2 处，与音频字段强相关。

## 7. 产物

- `evidence.json`：完整机器可读证据（含逐条反汇编、SHA256、控制实验、消费者 getter、divfunc）
- `commands.log`：取证命令与方法记录
- `progress_field_probe.py`：v1 全段线性扫描尝试（保留作方法记录，因 `.text` 嵌入数据导致失步，结论以 v2 为准）
- `progress_field_probe_v2.py`：v2 字节模式确定性扫描 + 逐命中 detail 复核（最终采用）
