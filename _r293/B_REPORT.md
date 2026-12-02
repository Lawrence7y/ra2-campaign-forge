# R293-B · 0x5ef6ac（NullDlg 宿主）七处 mode 写入与伴随量 0xa8db30

## 结论摘要

0x5ef6ac 不是函数起点，它只是 0x5ef4e0 函数体内部的一个拼串分支汇合点。真正的宿主函数是 **0x5ef4e0..0x5efed5**（公共尾部 ret），共 707 条指令，含 2 个 ret（0x5efed5 成功路径、0x5efed6 失败 stub）；另有 0x5ef4d9 ret 属于前一个函数。

七处 [0xa8b238] 写入分属三条启动分支，写进去的值全部是编译期常量，不存在寄存器传入的非确定值：

- **分支 A（0x5ef70a，单人战役）**：esi=1，写 1；失败改写 0。伴随量 0xa8db30=2。
- **分支 C（0x5ef7b0，另一启动类型，R292 的 0x5f0d60 宿主）**：esi 在 0x5ef802 被重新赋值为 1，0x5ef842 写 1；edi 恒为 0，0x5ef85a 写 0。伴随量 0xa8db30=3。
- **分支 B（0x5efd95）**：esi=2，0x5efdab 写 2；失败改写 0；另一子支 0x5efddd 写 0xa8db30=0（esi=0）、edi=2，0x5efde3 写 2；失败 0x5efdf6 改写 0。伴随量 0xa8db30=1。

0xa8db30 不是「启动子类型」唯一标记，而是一个有 4 个写点、语义为「当前启动分支阶段/子模式」的全局：0=默认/未进入、1=分支 B 前置、2=分支 A 前置、3=分支 C 前置。R292 把 1 定为「单人战役」候选这一点需修正：真正的单人战役前置是 0xa8db30=2（0x5f0690 返回真时），分支 B 前置是 1。主会话可据此重判 R292。

### 反控（全部确认）

- 0xa8db30 全语料只有 4 个写点，不是 5 个（卡片里把两处 cmp 读当成了写点）。
- 0x5b77e0 的调用者恰好 3 个：0x52e1f1、0x5ef726、0x5efde9。
- 0x5ef6ac 无直接 call 调用者，且它不是函数入口。
- 0x5f0690 的调用者只有 0x5ef701 一个（卡片所称 0x5f014f 不存在），已复算推翻。

## 1. 函数边界

指令证据（来自 insn.tsv）：

  005ef4d4  a35412ac00          mov    dword ptr [0xac1254], eax
  005ef4d9  c3                  ret                         <- 前一个函数结束
  005ef4da  90                  nop                         <- 4e0 函数对齐填充
  005ef4e0  81ec98080000        sub    esp, 0x898          <- 真函数起点
  005ef6ac  8b0d68dba800        mov    ecx, dword ptr [0xa8db68]   <- 卡片的假起点
  005efed5  c3                  ret                         <- 主 ret
  005efed6  5e                  pop    esi                  <- 失败 stub（0x5ef50c je 落入）
  005efeda  81c498080000        add    esp, 0x898
  005efee0  c3                  ret
  005efee4  6efe5e00e4f55e00... 跳转表数据（4 项，由 0x5ef5dd jmp [eax*4+0x5efee4] 使用）

0x5ef4e0..0x5efed5 共 707 条指令。0x5ef6ac 处无 callers，它是从 0x5ef6aa jmp 和 0x5ef685 jne 落入的分支汇合点；公共尾部 0x5efeac esi=[esp+0x10]，0x5efec9 eax=esi，0x5efed5 ret。字面量 10 处 push 0x831e84 全部解析为 D:\ra2mdpost\NullDlg.CPP，确认函数归属。

## 2. 分支条件来源与返回值语义

### 0x5f0690（完整函数体 0x5f0690..0x5f0d39，3 个 ret）

调用点：

  005ef6ff  8bcd                mov    ecx, ebp
  005ef701  e88a0f0000          call   0x5f0690
  005ef706  84c0                test   al, al
  005ef708  7439                je     0x5ef743       <- al=0 走默认路径

函数体关键（截取）：

  005f0690  83ec1c              sub    esp, 0x1c
  005f069a  8bf1                mov    esi, ecx
  005f06a1  c644241300          mov    byte ptr [esp+0x13], 0
  005f06c8  e8832d0000          call   0x5f3450
  005f06cd  8bd8                mov    ebx, eax        <- ebx = 位掩码
  005f06e1  f6c310              test   bl, 0x10        <- 三组 test 拼出字符串
  005f06fe  f6c320              test   bl, 0x20
  005f071b  f6c340              test   bl, 0x40
  005f0735  81e780000000        and    edi, 0x80
  005f0752  8b5c2418            mov    ebx, dword ptr [esp+0x18]
  005f0759  84db                test   bl, bl
  005f075b  7419                je     0x5f0776
  005f075d  85ff                test   edi, edi
  005f075f  743c                je     0x5f079d
  005f0761  a1b8daa800          mov    eax, dword ptr [0xa8dab8]
  005f0767  0c01                or     al, 1
  005f076a  a3b8daa800          mov    dword ptr [0xa8dab8], eax
  005f076f  b001                mov    al, 1          <- 成功返回 1
  005f0775  c3                  ret
  ...（另有 0x5f0a99、0x5f0d39 两个 ret，均返回 al）

语义：0x5f0690 读取全局配置位掩码（call 0x5f3450），把 0xa8dab8 的 bit0 置 1（标记已应用），成功路径返回 al=1。0x5ef708 的 je 到默认路径表示：配置条件不满足（不是指定启动模式）时不进入分支 A。

### 0x5b77e0（0x5b77e0..0x5b796d，ret 0x5b796d）

调用者恰好 3 个，参数均为 ecx=栈上结构体地址（lea ecx,[esp+0x240/0x2a0/0xc0]），无其他显式参数。返回 al，语义为初始化是否成功：

  005b7967  8ac3                mov    al, bl          <- bl 为内部成功标志
  005b7969  5e                  pop    esi
  005b796d  c3                  ret

三个调用点用法一致：

  005ef726  e8b580fcff          call   0x5b77e0     ; 分支 A：test al,al / je 0x5ef738
  005ef848  e86351fcff          call   0x5b49b0     ; 分支 C 调用的是 0x5b49b0
  005efde9  e8f279fcff          call   0x5b77e0     ; 分支 B 子支：cmp al,1 / je 0x5efea8
  0052e1f1  e8ea950800          call   0x5b77e0     ; Init.CPP 相位机：test al,al / jne 0x52e344

### 0x5b49b0（0x5b49b0..0x5b4b0e，ret 0x5b4b0e）

调用者 3 个：0x52e1d5、0x5ef848、0x5efdb1。返回 al：

  005b4b08  8ac3                mov    al, bl
  005b4b0e  c3                  ret

分支 C 调用点（0x5ef848）：

  005ef82d  84c0                test   al, al          <- 0x5f0d60 的返回
  005ef82f  7433                je     0x5ef864
  005ef831  8d8c24a0020000      lea    ecx, [esp+0x2a0]
  005ef838  c70530dba80003000000 mov   dword ptr [0xa8db30], 3
  005ef842  893538b2a800        mov    dword ptr [0xa8b238], esi
  005ef848  e86351fcff          call   0x5b49b0
  005ef84d  84c0                test   al, al
  005ef84f  7409                je     0x5ef85a

分支 B 调用点（0x5efdb1）：

  005efd95  be02000000          mov    esi, 2
  005efda1  c70530dba80001000000 mov   dword ptr [0xa8db30], 1
  005efdab  893538b2a800        mov    dword ptr [0xa8b238], esi
  005efdb1  e8fa4bfcff          call   0x5b49b0
  005efdb6  3c01                cmp    al, 1
  005efdb8  7509                jne   0x5efdc3

## 3. 0xa8db30 全语料写点表与 cmp 读点

全语料只有 4 个写点（不是 5 个）：

  地址       原始字节                      反汇编                                        值
  5ef716    c70530dba80002000000          mov dword ptr [0xa8db30], 2                  常量 2（分支 A）
  5ef838    c70530dba80003000000          mov dword ptr [0xa8db30], 3                  常量 3（分支 C）
  5efda1    c70530dba80001000000          mov dword ptr [0xa8db30], 1                  常量 1（分支 B）
  5efddd    893530dba800                  mov dword ptr [0xa8db30], esi                常量 0（esi 在 5efdcf xor esi,esi）

卡片列的 0x52e1c9 / 0x52e1e1 是 cmp 读点，不是写点：

  0052e1c9  391d30dba800          cmp    dword ptr [0xa8db30], ebx    ; ebx 来自 0x52e1c4 的 eax==2 分支
  0052e1e1  833d30dba80002        cmp    dword ptr [0xa8db30], 2      ; 配合 eax==1 判定
  0052e1ea  8d8c24c0000000        lea    ecx, [esp+0xc0]
  0052e1f1  e8ea950800          call   0x5b77e0

语义判定：0xa8db30 不是「启动子类型」的单一等价物，而是「启动分支阶段标记」。它和 0xa8b238 成对出现，但取值不一一对应（分支 A 时 0xa8db30=2 而 0xa8b238=1；分支 B 时 0xa8db30=1 而 0xa8b238=2；分支 C 时 0xa8db30=3 而 0xa8b238=1）。0x52e1c9/e1 的 cmp 只区分「已初始化到某阶段」以决定是否直接调用 0x5b77e0，符合阶段标记而非类型标记。

所有引用（读）地址：0x48d02e、0x48d11c、0x52e1c9、0x52e1e1、0x5b5fc8、0x5b6097、0x5b6d37、0x5b6f47、0x5b7033、0x5ba008、0x5ba0d9、0x5ba757、0x5bab17、0x5bac03、0x5baf27、0x5f0120、0x68ece5、0x69b0ba。

## 4. 三处关键写入的值确定性（地址级证据）

### 0x5ef720（写 esi，值 = 1）

  005ef708  7439                je     0x5ef743          <- 只有 al=1 才落入
  005ef70a  be01000000          mov    esi, 1            <- 最后定义点，紧跟写点前 22 字节
  005ef70f  8d8c2440020000      lea    ecx, [esp+0x240]
  005ef716  c70530dba80002000000 mov   dword ptr [0xa8db30], 2
  005ef720  893538b2a800        mov    dword ptr [0xa8b238], esi

写点前 0x5ef70a 是 esi 唯一最新定义，常量 1。确定。

### 0x5efdab（写 esi，值 = 2）

  005efd95  be02000000          mov    esi, 2            <- 最后定义点
  005efd9a  8d8c245c030000      lea    ecx, [esp+0x35c]
  005efda1  c70530dba80001000000 mov   dword ptr [0xa8db30], 1
  005efdab  893538b2a800        mov    dword ptr [0xa8b238], esi

写点前 0x5efd95 是 esi 唯一最新定义，常量 2。确定。

### 0x5efde3（写 edi，值 = 2）

  005efdcf  33f6                xor    esi, esi          <- esi=0
  005efdd1  bf02000000          mov    edi, 2            <- 最后定义点，常量 2
  005efddd  893530dba800        mov    dword ptr [0xa8db30], esi
  005efde3  893d38b2a800        mov    dword ptr [0xa8b238], edi

写点前 0x5efdd1 是 edi 最后定义，常量 2。确定。

补充：0x5ef85a 写 edi 的值为 0 —— edi 在函数入口 0x5ef597 被 xor edi,edi 清零后，直到 0x5ef85a 之间没有任何 mov/xor edi 指令（已全窗口扫描确认），所以 0x5ef85a 写的是 0。

## 5. 0x5ef842 / 0x5ef85a 的定性

它们属于**同一条分支 C 内的重复写**，不是「进入另一个启动类型」。

完整上下文：

  005ef7b0  57                  push   edi                <- 分支 C 入口
  005ef7f1  a1c8daa800          mov    eax, dword ptr [0xa8dac8]
  005ef802  be01000000          mov    esi, 1             <- esi 重置 1
  005ef80a  57                  push   edi
  005ef818  e8c31e0000          call   0x5f16e0
  005ef81d  85c0                test   al, al
  005ef81f  7458                je     0x5ef879
  005ef821  32d2                xor    dl, dl
  005ef823  b9c0daa800          mov    ecx, 0xa8dac0
  005ef828  e833150000          call   0x5f0d60
  005ef82d  84c0                test   al, al
  005ef82f  7433                je     0x5ef864
  005ef831  8d8c24a0020000      lea    ecx, [esp+0x2a0]
  005ef838  c70530dba80003000000 mov   dword ptr [0xa8db30], 3
  005ef842  893538b2a800        mov    dword ptr [0xa8b238], esi   <- 写 1
  005ef848  e86351fcff          call   0x5b49b0
  005ef84d  84c0                test   al, al
  005ef84f  7409                je     0x5ef85a
  005ef851  89742410            mov    dword ptr [esp+0x10], esi   <- 成功：传 1 到公共尾部
  005ef855  e952060000          jmp    0x5efeac
  005ef85a  893d38b2a800        mov    dword ptr [0xa8b238], edi   <- 失败：改写 0
  005ef860  897c2410            mov    dword ptr [esp+0x10], edi   <- 传 0 到公共尾部
  005ef864  57                  push   edi
  005ef86a  e8d13b0000          call   0x5f3440
  005ef874  e933060000          jmp    0x5efeac

模式与分支 A / 分支 B 完全一致：调用 0x5b49b0 或 0x5b77e0 前写「目标 mode」，失败时回写 0。所以它们是同分支内的成功/失败两次写，不存在「另一个启动类型」。真正的「另一个启动类型」由伴生的 0xa8db30=3 标记。

## 6. 反控细节

a) 0xa8db30 第 6 个写点不存在。全量 rg 扫描 1392706 行，所有含 0xa8db30 写语义的指令只有 4 条（0x5ef716、0x5ef838、0x5efda1、0x5efddd）。断言成立。

b) 0x5b77e0 调用者恰好 3 个，已列于第 2 节。断言成立。

c) 0x5ef6ac 无直接 call 调用者：callers(0x5ef6ac)=[]。间接调用方面，宿主函数内有 21 处间接 call/jmp（如 0x5ef5e6 call ebp、0x5ef7ba call esi、0x5ef5dd jmp [eax*4+0x5efee4]），但没有一处把 0x5ef6ac 作为入口；0x5ef6ac 只由 0x5ef6aa jmp 和 0x5ef685 jne 落入，证据在 0x5ef67f..0x5ef6ac 的 jne 0x5ef6ac（字节 7525）。断言成立。

d) 额外修正：卡片称 0x5f0690 调用者有 0x5f014f，实测 callers(0x5f0690) 只有 0x5ef701（字节 e88a0f0000）。0x5f014f 不存在对 0x5f0690 的调用，请主会话复核卡片来源。

## 复算信息

- 语料：_r281_lead/insn.tsv，1392706 行，sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- 窗口提取产物：_r293/b_windows.txt，485 行，sha256 6afd4ed6fc042fbbf568d70e27746eae848121b7b7ee359f82c023a35d34c5c8
- 脚本：_r293/b_forensics.py（全量语料版，因宿主环境内存竞争被中止，产物 _r293/b_evidence.txt 前 7 节完整可用）
- 复算命令：python3 _r293/b_forensics.py（需充足内存，约 700 MB 可用时 30 秒内完成）
