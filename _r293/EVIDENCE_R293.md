# EVIDENCE_R293 · 0xa8b238 定名 = 存档属性 GameType（+0x3F0 双向等价）

基座：ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476（4825360 B）
指令台账：_r281_lead/insn.tsv，1392706 行，首个 0x401000，末个 0x7e038c
段表（m05_va 实测）：.text va=0x401000 vs=0x3df38d raw=0x1000 ；.rdata va=0x7e1000 vs=0x30074 raw=0x3e1000 ；.data va=0x812000 vs=0x367be4 raw=0x412000 ；.rsrc va=0xb7a000 ；.detour va=0xb93000 ；ImageBase 0x400000

## 0 · 本轮待回答的问题
R292 已把 0xa8b238 的值集收到 {0..5}（30 写 / 181 内联比较），但没回答「谁把它从 0 改成非 0」。
本轮问：**初值是每局现算，还是从存档恢复。**
区分观察：若来自存档，则必存在「结构化存储 → 对象字段 → 全局」的写路径，且保存侧以同一属性 id 把该字段写回；若由 Init.CPP 现算，则全部写点都应落在 0x52d9a0 一族内，且不存在可往返的同名字段。

结论：命中前者。0xa8b238 ≡ 存档对象 +0x3F0 ≡ 属性 id 0x66 "GameType"。

## 1 · 属性名表 0x83D658（13 项，(id, wchar_t*)）
| # | id | nameptr | 名字 |
|---|---|---|---|
| 0 | 0x2 | 0x83D7F8 | Scenario Description |
| 1 | 0x3 | 0x83D7DC | Player House |
| 2 | 0x9 | 0x83D7CC | Version |
| 3 | 0x10 | 0x83D7A8 | Internal Version |
| 4 | 0xc | 0x83D790 | Start Time |
| 5 | 0xd | 0x83D770 | Last Save Time |
| 6 | 0xa | 0x83D75C | Play Time |
| 7 | 0x12 | 0x83D73C | Executable Name |
| 8 | 0x4 | 0x83D724 | Player Name |
| 9 | 0x8 | 0x83D708 | Player Name2 |
| 10 | 0x64 | 0x83D6E8 | Scenario Number |
| 11 | 0x65 | 0x83D6D4 | Campaign |
| 12 | 0x66 | 0x83D6C0 | **GameType** |

表尾算术自洽：13×8=104，0x83D658+104=0x83D6C0，恰为 GameType 串的首字节（反控：第 14 槽读出 id=0x610047 / ptr=0x65006d，不是合法对）。
查找器 0x683000 全文（36 条）：
```
683000  xor edx,edx
683002  mov eax,0x83d658
683007  cmp dword ptr [eax],ecx
683009  je  0x683019
68300b  add eax,8
68300e  inc edx
68300f  cmp eax,0x83d6c0
683014  jl  0x683007
683016  xor eax,eax
683018  ret
683019  mov eax,dword ptr [edx*8+0x83d65c]
683020  ret
```

| 借用 | helper | 目标写入形态 | 关键间接调用 |
|---|---|---|---|
| 变长路径（id 0x66） | 0x6824b0（73 条） | 不自己写 edi，而是 `push 4`（0x682530）+ `push edi`（0x682532）+ `call [edx+0xc]`（0x682534）⇒ 交给 IPropertyStorage::Write 按 4 字节写 | [edx+0xc] / [edx+0x10] |
| 定长路径（id 0x66） | 0x682570（85 条） | 自己写 `[edi],0` 预置（0x68258a）+ `[edi],edx` 回填（0x682621），先 `call [ecx+0x10]` 取类型/长度、再 `call [ecx+0xc]` 读 | [ecx+0x10] / [ecx+0xc] |

两条路径都落到 [ebx+0x3F0]，一条走「按 4 字节直接 Read/Write」，一条走「先判类型再回填」，因此 id 0x66 的字段宽度为 **dword**（与 GameType 的取值域 0..5 相符，也与 0x6812d0 getter 用 `mov eax,[ecx+0x3f0]` 一致）。

## 2 · 载入器 0x681840 的 id → 字段映射（三组平行）
0x681840 为 CFG 走查后的函数体（856 条，范围 0x681840..0x68214c），属性读取调用共 13 处：
```
68191c  call 0x682570     dest [ebx+4]
681952  call 0x682570     id 0x10 (Internal Version)
68198e  call 0x682d30     id 0xc  -> [ebx+0x3d8]
6819ca  call 0x682d30     id 0xd  -> [ebx+0x3e8]
681a06  call 0x682d30     id 0xa  -> [ebx+0x3e0]
681a40  call 0x6822f0     id 0x12
681aa1  call 0x6822f0
681b04  call 0x682570     id 0x64 -> [ebx+0x18c]
681b40  call 0x682570     id 0x65 -> [ebx+0x188]
681b7c  call 0x682570     id 0x66 -> [ebx+0x3f0]     <== 本卡目标
681f48  call 0x682150     id 0x12
681fa5  call 0x682150
68210f  call 0x6824b0     id 0x66 -> [ebx+0x3f0]     <== 变长路径
```
id 0x66 三连（原始字节）：
```
00681b6c  8b442414        mov   eax,dword ptr [esp+0x14]
00681b70  8d93f0030000    lea   edx,[ebx+0x3f0]
00681b76  52              push  edx
00681b77  6a66            push  0x66
00681b79  50              push  eax
00681b7a  8bcb            mov   ecx,ebx
00681b7c  e8effe0700      call  0x682570
```
```
00682103  8d93f0030000    lea   edx,[ebx+0x3f0]
00682109  8bcb            mov   ecx,ebx
0068210b  52              push  edx
0068210c  6a66            push  0x66
0068210e  55              push  ebp
0068210f  e89c030000      call  0x6824b0
```

## 3 · helper 0x682570 经 edi 间接写目标（本轮关键漏判点）
```
682570  sub esp,0x18
682573  mov eax,[esp+0x1c]
682579  mov edi,[esp+0x2c]        <== 第 3 参数 = dest 指针
68257d  lea edx,[esp+0x2c]
682581  mov dword ptr [esp+0x2c],0
68258a  mov dword ptr [edi],0     <== 预置
682590  mov ecx,dword ptr [eax]
682592  push 0x12
682594  push 0x7f7d10            <== FMTID_UserDefinedProperties
68259a  call dword ptr [ecx+0x10] <== IPropertyStorage 元数据
6825f1  push 1
6825f4  call dword ptr [ecx+0xc]  <== IPropertyStorage::Read
68261d  mov edx,[esp+0x18]
682621  mov dword ptr [edi],edx   <== 把读回值写进目标
```
GUID 实测：0x7f7d10 = e0 85 9f f2 f9 4f 68 10 ab 91 08 00 2b 27 b3 d9（FMTID_UserDefinedProperties）；0x7f7d00 = 3a 01 00 00 00 00 00 00 c0 00 00 00 00 00 00 46（IID_IPropertySetStorage）。

## 4 · 往返闭环
载入 0x67e440（255 条，0x67e440..0x67e72c，4 个 ret：0x67e4bd/0x67e546/0x67e5a1/0x67e72c）：
```
67e44d  push 0x83d620        => "\nLOADING GAME [%s]\n"（全语料唯一引用）
67e45a  lea ecx,[esp+0x124]
67e461  call 0x680ff0        <== 构造，+0x3f0 清零
67e4c2  lea ecx,[esp+0x124]
67e4c9  push eax
67e4ca  call 0x681840        <== 载入，把存档 GameType 写进 +0x3f0
67e4cf  test eax,eax
67e4d5  jl 0x67e535
67e4dc  lea ecx,[esp+0x124]
67e4e3  call 0x6812d0        <== getter: mov eax,[ecx+0x3f0] / ret
67e4e8  mov dword ptr [0xa8b238],eax   <== 全局被赋为存档值
```
保存 0x67cef0（353 条，0x67cef0..0x67d2fd）：0x67cff8 mov edx,[0xa8b238] → 0x67d005 push edx → 0x67d006 call 0x6812c0（setter：mov [ecx+0x3f0],eax / ret 4，全语料唯一调用点）。
序列化器 0x6812e0（591 条，唯一调用者 0x67d055）两处 id 0x66 写出：
```
68158d  mov edx,[esi+0x3f0]
681598  push 0x66
68159d  call 0x682b80
6817fb  mov edx,[esi+0x3f0]
681804  push 0x66
681807  call 0x682a90
```

## 5 · 构造函数 0x680ff0 真语义（objdump 校正 insn.tsv 失步）
insn.tsv 在 0x680ff9 失步：
```
680ff9  c7      .byte 0xc7
680ffa  80      .byte 0x80
680ffb  8801    mov byte ptr [ecx],al        <- 垃圾
680ffd  0000    add byte ptr [eax],al        <- 垃圾
680fff  ff      .byte 0xff
681000  ff      .byte 0xff
681001  ff      .byte 0xff
681002  dec dword ptr [ecx+0x18c88]         <- 垃圾
...
68104f  add bl,al                            <- 垃圾
```
objdump 真值（窗口 0x680ff0..0x681051）：
```
680ff0  mov eax,ecx
680ff2  xor ecx,ecx
680ff4  mov DWORD PTR [eax],ecx
680ff6  mov DWORD PTR [eax+0x4],ecx
680ff9  mov DWORD PTR [eax+0x188],0xffffffff
681003  mov DWORD PTR [eax+0x18c],ecx
681009  mov DWORD PTR [eax+0x3f0],ecx        <== GameType 清零
68100f  mov WORD PTR [eax+0x8],cx
681013  mov WORD PTR [eax+0x108],cx
68101a  mov BYTE PTR [eax+0x190],cl
681020  mov BYTE PTR [eax+0x294],cl
681026  mov BYTE PTR [eax+0x2d4],cl
68102c  mov DWORD PTR [eax+0x3d8],ecx
681032  mov DWORD PTR [eax+0x3dc],ecx
681038  mov DWORD PTR [eax+0x3e0],ecx
68103e  mov DWORD PTR [eax+0x3e4],ecx
681044  mov DWORD PTR [eax+0x3e8],ecx
68104a  mov DWORD PTR [eax+0x3ec],ecx
681050  ret
```
失步全语料统计：15 段（长度仅 2/3/4），累计 37 行。反控：30 个 mode 写站点、全部 +0x3f0 引用、全部 0x83d6xx 引用无一落在失步区。

## 6 · 类归属（不断言）
全语料 +0x3f0 写 5 处：0x6812c4（本类唯一）、0x6f2f7f、0x6f4393、0x6ff0f8、0x711df8。
后四处的宿主字段族：
| 宿主 | 条数 | 触及的同族字段 |
|---|---|---|
| 0x6f2b40 | 345 | +0x108,+0x188,+0x18c,+0x294,+0x3d8,+0x3dc,+0x3e0,+0x3e4,+0x3ec,+0x3f0,+0x3f8,+0x3fc |
| 0x6f4300 | 126 | +0x3d8,+0x3dc,+0x3e0,+0x3e4,+0x3ec,+0x3f0,+0x3f8,+0x3fc |
| 0x6fdd50 | 2060 | +0x188,+0x3d8,+0x3dc,+0x3e8,+0x3f0,+0x3f4,+0x3f8,+0x3fc |
| 0x711ae0 | 220 | +0x3e8,+0x3ec,+0x3f0,+0x3f5 |
结论：字段族重合判据无区分力；0x6f2b40 既非拷贝构造（0 处块拷贝）、也无迹象为拷贝路径。记为「同族布局的更大对象」，不写成「别的类」。

## 7 · 支持性旁证
- 0x43e174 `mov eax,[ebp+0x3f0]` / 0x43e17a test eax,eax / 0x43e17c je 0x43e196 / 0x43e17e `fld dword ptr [ebp+0x3ec]` ⇒ +0x3f0 以 0 作「无」判据，与 mode0「空/未选」语义一致。
- 0x559f9f 的宿主是 **0x559ed0..0x55a048（115 条）**，唯一字面量 0x820dac = SAVEGAME.NET。**订正**：0x559f60 不是函数入口 —— 表内该地址是 `call 0x6810c0`（0x559f5e 是 `jmp 0x559f76`，属于同一宿主体内的分支）。三个属性成组落到相邻字段：0x559f86 → [ebp+0x120]（0x681140）/ 0x559f99 → [ebp+0x1a8]（0x681120）/ 0x559fa4 → [ebp+0x1b8]（0x6812d0，即 GameType getter）。
- SUN.EXE 字面量（0x83d5bc）全语料只有一个引用点：0x67cfee（SAVING GAME 保存侧），不在 0x559ed0 宿主内。此前把 0x559f60 记作「SUN.EXE 宿主」是错的。
- 第二条载入路径：0x67fd20（57 条，唯一调用者 0x559f22；宿主 0x559ed0，115 条，字面量 SAVEGAME.NET）内 0x67fd84 call 0x681840；该路径不写 0xa8b238（body 内 0 处 mode 引用）。

## 8 · 复算
- m10_recalc.py：23 PASS / 0 FAIL（属性表 13 项 / 表尾算术 / 第 14 槽反控 / id→字段三组 / edi 间接写 / mode 往返四点 / 唯一性反控 / 失步反控）
- m11_adjudicate.py：15 PASS / 0 FAIL（执行顺序、edi 写、id 0x66 双目标、序列化双写出、L2 否证）
- 只读 insn.tsv；objdump 仅用 0x680ff0..0x681051（97 B）与 0x468ff0..0x469060 两个窗口；未对 .text 开 detail；无孤儿进程。

## 9 · 维持的判断与缺的证据
维持：mode ≡ +0x3f0 ≡ GameType(id 0x66) 三者等价。

### 9.1 追加：谁来消费这个值（按宿主分组，实测）
| 宿主 | 入口 | 条数 | 字面量 | mode 用法 |
|---|---|---|---|---|
| LOADING GAME | 0x67e440 | 255 | D:\ra2mdpost\... 0x83d620 "\nLOADING GAME [%s]\n" | 0x67e4e8 写全局（恢复） |
| SAVING GAME | 0x67cef0 | 353 | 0x83d5c4 "\nSAVING GAME [%s - %s]\n"、0x83d5bc SUN.EXE、0x83d564 "\nSAVING GAME [%s] - Complete\n\n" | 0x67cff8 读全局（写进存档） |
| LoadDlg 载入触发 | 0x559d60 | 66 | 0x83d5xx D:\ra2mdpost\LoadDlg.CPP | 0x559da9 mov ecx,0xa8b238 传址给 0x69bb40 后 0x559dc5 调 LOADING GAME |
| LoadDlg 另一入口 | 0x559e40 | 35 | D:\ra2mdpost\LoadDlg.CPP | 无 mode 引用；0x559e85 调 SAVING GAME |
| SAVEGAME.NET 读取 | 0x559ed0 | 115 | 0x820dac SAVEGAME.NET | 无 mode 引用；经 0x559f22 调 0x67fd20（内含 0x67fd84 call 0x681840） |
| 存档前置判断 | 0x55dacb | 309 | 无 | 0x55dbcd `cmp [0xa8b238],edi`（edi=0）与 0x55ddaa `mov eax,[0xa8b238]` + 0x55ddaf `cmp eax,3` / 0x55ddb4 `cmp eax,4` ⇒ 仅 mode 3/4 走该分支 |
| Event.CPP | 0x4c7a14 / 0x4c7b1e | 87 / 15 | D:\ra2mdpost\Event.CPP | 各调 SAVING GAME 一次 |

0x69bb40 是一族函数共用的「进入游戏前的全局复位」（36 条：清 [ecx+0x30d8]、写 0xa8eb60、调 0x532130/0x5bf450/0x406e80/0x750fa0/0x7535d0/0x752ca0/0x407150，再走 0x887640 的三个虚函数 +0x1c/+0x14/+0xc），其 6 个调用者中 4 个（0x559dbc / 0x55d145 / 0x55d1d3 / 0x55d27e / 0x48ceb4 共 5 个）在调用前都有 `mov ecx,0xa8b238`（0x55d231 一处由 0x55d214 设好跨 20 字节的间隔后调用）。⇒ **0xa8b238 被当作 thiscall 对象基址使用**，`[ecx+0x30d8]` 就是该对象内 +0x30D8 的 byte 标志（0xa8e310）。
量化：全语料 `mov ecx,0xa8b238` 共 219 处，其中 156 处紧跟一条 direct call（间隔恰 5 字节）；这些被喂 0xa8b238 的 27 个目标函数里，有 **14 个**在体内以 `[ecx+off]` 访问对象字段，最小偏移 0x53/0x57，最大 **0x35a2**（0x69baf7）⇒ 该全局是**一个至少 0x35A6 字节的全局对象的起始字段**，而 +0 的 dword 就是 GameType 值本身。
反控两条：① 全语料对 base+0x30D8（0xa8e310）的**绝对**引用为 0 处，所以「+0x30D8 相对 0xa8b238」只在 ecx 传址语境成立；② 唯一的 ≥0x8000 命中 0x69ba63 `cmp [ecx+0xa8b238],eax` 是假阳性 —— 前一条 0x69ba5e `mov ecx,0x84` 说明 ecx 是整数偏移不是对象基址。已按上述限定写入。

仍缺：
1. GameType 0..5 的逐值业务名（静态只证等价，证不了哪个数字对应哪种对局形态）。
2. 0x67fd20 路径（SAVEGAME.NET）载入后为何不写全局 —— 其调用者 0x559ed0 的上游未追。
3. 序列化器两条写出分支（0x682b80 vs 0x682a90）的选择条件未定。
   **本轮已缩小范围（仍未闭合）**：见 9.3。
4. 0x69bb40 把 ecx=0xa8b238 当对象基址（+0x30d8 为 byte 标志），该全局对象的总长度与其余字段未定。

### 9.2 追加：mode5 的四处落点已定两处（R292 未取得项 ① 缩小）
R292 记「mode5 精确业务名未定，四处落点均无 Init.cpp 类字面量」。本轮按宿主字面量重测：
| 站点 | 真入口 | 条数 | 判据 | 结论 |
|---|---|---|---|---|
| 0x67E3BD | 0x67D300 | 1706 | 0x67E3BD `cmp [0xa8b238],5` / 0x67E3C4 jne / 0x67E3C6 push 0x83D5DC = "Writing Skirmish Session.Options" | **联机局内 = 遭遇战会话选项写入** |
| 0x67F72E | 0x67E730 | 1660 | 0x67F72E `cmp [0xa8b238],5` / 0x67F737 push 0x83D634 = "Reading Skirmish Session.Options" | **联机局内 = 遭遇战会话选项读取**（同函数另有 0x67F7B9 `cmp [0xa8b238],ebx`） |
| 0x687B18 | 0x687932 | 225 | 字面量 TMCJ4F.INI / Official / Basic | 与「Official/Basic 遭遇战配置段」相关，未定 |
| 0x5D614F | 0x5D6130 | 122 | 无 push 字面量 | 仍未定 |

⇒ mode5 的业务名可收窄为「**遭遇战（Skirmish）会话进行中**」：两处是同一对 Skirmish Session.Options 的写/读，另两处一处落在 TMCJ4F.INI 的 Official/Basic 段、一处无字面量。
反控：这两对站点**都不触及 +0x3F0**（b1/b2 内 0 处 0x3f0 引用），说明 0xa8b238 的 mode5 与会话选项块是两条独立路径，不经过存档对象的 GameType 字段 —— 这与「mode 是 GameType 的镜像，但另有会话选项块」一致。
复算：m13_mode5.py 8 PASS / 0 FAIL。

### 9.3 序列化器两趟写的差异（缩小未定项，未闭合）
序列化器 0x6812e0 的 591 条里，属性写出调用分成两趟，两趟用的 helper 家族不同：
| 趟 | helper | 首个 FMTID/形态 | 关键间接调用 |
|---|---|---|---|
| 第一趟 0x681319..0x6815a0 | 0x6829a0 / 0x682b80 / 0x682f00 / 0x682880 / 0x682780 | 0x682b80 直接 push 0x7f7d10 后 `call [eax+0x10]`（IPropertyStorage Open）→ `call [eax+0xc]`（Write） | [eax+0x10] / [eax+0xc] / [edx+8] |
| 第二趟 0x6815c3..0x681839 | 0x682780 / 0x682a90 / 0x682e10 / 0x682640 | 0x682a90 先走 **0x83d658 属性名表线性查找**（`mov eax,0x83d658` / `cmp [eax],edx` / `add eax,8` / `cmp eax,0x83d6c0`）取名字指针，再 `call [edx+0xc]` 与 `call [ecx+0x20]`（slot 8） | [edx+0xc] / [ecx+0x20] / [edx+0x10] |
结论（有限）：第一趟按 **FMTID 0x7f7d10 + 数值 id** 写，第二趟按 **属性名字符串** 写（用到 id→名字表 0x83d658 与 slot 8 的按名接口）。哪一趟在什么条件下执行、两趟是否写同一个存储，静态证据不足，**保持未定**。这条与本轮 GameType 定名互为佐证：两趟都把 id 0x66 当同一个字段（0x68158d 与 0x6817fb 都读 [esi+0x3f0]，都用 push 0x66），所以「+0x3f0 是 GameType」不依赖选哪一趟。

**id 0x66 的两种载入 helper（宽窄路径）**：
| 借用 | helper | 目标写入形态 | 关键间接调用 |
|---|---|---|---|
| 变长路径（id 0x66） | 0x6824b0（73 条） | 不自己写 edi，而是 `push 4`（0x682530）+ `push edi`（0x682532）+ `call [edx+0xc]`（0x682534）⇒ 交给 IPropertyStorage::Write 按 4 字节写 | [edx+0xc] / [edx+0x10] |
| 定长路径（id 0x66） | 0x682570（85 条） | 自己写 `[edi],0` 预置（0x68258a）+ `[edi],edx` 回填（0x682621），先 `call [ecx+0x10]` 取类型/长度、再 `call [ecx+0xc]` 读 | [ecx+0x10] / [ecx+0xc] |

两条路径都落到 [ebx+0x3F0]，一条走「按 4 字节直接 Read/Write」，一条走「先判类型再回填」，因此 id 0x66 的字段宽度为 **dword**（与 GameType 的取值域 0..5 相符，也与 0x6812d0 getter 用 `mov eax,[ecx+0x3f0]` 一致）。


### 9.5 追加（本轮最强定性）：消费方是 LoadOptionsClass（RTTI 实证）
R292 记「0xa8b238 的宿主/消费方未定名」。本轮从虚表反查 RTTI 闭合：

虚表位于 0x7ED2E4，其前 4 字节 0x7ED2E0 存 CompleteObjectLocator 指针 0x8053B8：
```
7ed2e0: 008053b8            <- [-1] CompleteObjectLocator
7ed2e4: 0055a0d0  slot0
7ed2e8: 00559d60  slot1  <- LoadDlg 载入触发（0x559dc5 call 0x67e440 LOADING GAME）
7ed2ec: 00559e40  slot2  <- LoadDlg 存档触发（0x559e85 call 0x67cef0 SAVING GAME）
7ed2f0: 00559eb0  slot3  <- 唯一有直接调用者的槽（0x597d55）
7ed2f4: 00559ed0  slot4  <- SAVEGAME.NET 读取（0x559f22 call 0x67fd20）
7ed2f8: 0055a050  slot5  字面量 LoadDlg.CPP
7ed2fc: 0055a070  slot6  字面量 LoadDlg.CPP
7ed300: 0055a090  slot7  字面量 LoadDlg.CPP
```
RTTI 链（MSVC，逐跳实测）：
```
COL          0x8053b8: [0]=0 [1]=0 [2]=0 [3]=TypeDescriptor 0x829e80 [4]=CHD 0x8053a8
TypeDescriptor 0x829e80: vftable=0x7f9594 spare=0 name = "?AVLoadOptionsClass@@"（前置 . 表示类）
CHD          0x8053a8: [0]=0 [1]=0 [2]=1 [3]=BaseClassArray 0x8053a0
BCA          0x8053a0: [0]=0x805388
BCD          0x805388: [0]=TypeDescriptor 0x829e80 [1]=0 [2]=0 [3]=-1 [4]=0 [5]=0
```
⇒ 类名 **.?AVLoadOptionsClass@@**，单继承、无基类（numBaseClasses=1、mdisp=-1、numContainedBases=0）。

意义：0xa8b238 的 GameType 值由 **LoadOptionsClass 的虚函数**（slot1 载入 / slot2 存档 / slot4 SAVEGAME.NET）驱动或读取；这三个槽**都没有直接调用者**（纯虚表分派，实测 callers 全空），此前按「直接调用者」追溯自然会断链 —— 这正是 R292 未能定名的原因。
反控：这三个地址在全镜像中作为 dword 的引用**各只有 1 处**（就是各自对应的虚表槽），不存在第二个函数指针表。
复算：m14_rtti.py 10 PASS / 0 FAIL。

### 9.6 追加：伴随量 0xa8db30 的独立佐证（与 B 卡结论一致）
0x5f0120（662 条，0x5f0120..0x5f0d39，唯一调用者 0x64b49e）用 0xa8db30 做跳转表分派：
```
5f0120  mov ecx,[0xa8db30]
5f0126  xor al,al
5f0128  cmp ecx,3
5f012b  ja 0x5f016f
5f012d  jmp dword ptr [ecx*4+0x5f0170]
```
表 0x5f0170 四项实测 = 0x5f0142 / 0x5f0142 / 0x5f0134 / 0x5f0154。idx2（即 0xa8db30==2，NullDlg 分支 A 写的就是 2）落在 0x5f0134：`mov ecx,0xa8ea70` / `call 0x5f3450` / `test al,0x80` / 然后 `mov ecx,[0xac1234]` / `mov dl,1` / `0x5f014f jmp 0x5f0690`（尾跳转，正是 B3 提到的那处）。
⇒ 0xa8db30 确为「启动分支阶段」的枚举（0..3 有独立分派目标，其中 0/1 共享 0x5f0142），与 B 卡一致；这一条是主会话独立复算（F1 五项全 PASS），不是抄 B。
反控：该 662 条函数体内 0xa8db30 只出现 1 次（分派点本身），不存在第二次读改写。


