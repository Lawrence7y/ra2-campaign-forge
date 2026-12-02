# 卡 R272-C · R272 · 跨家族只读审计（audit，不执行写入）

## 角色
审计员（audit）。只读复核，不得修改 _r272/ 下任何文件，不得写任何仓库文件；
可在 /tmp 下写临时脚本，用后删除。禁止动态取证（不启动 gamemd.exe、不注入）。

## 环境
- 工作目录：/home/t628/projects/ra2-campaign-forge
- 样本 ra2bench/gamemd.exe，4825360 字节，md5 4f37486e5b0dbe2ae5f45aeee0f98367，ImageBase 0x400000
- 可用 python3 + pefile + capstone，rg，i686-w64-mingw32-objdump
- 防 OOM：严禁整段 .text 开 detail=True 一次性 disasm；用 disasm_lite 或 <=64KB 分块

## 待复核的 8 条结论（主会话 R272 实测，逐条给 TRUE / FALSE / 部分成立）

A1. 本镜像的导入目录 DataDirectory[1] RVA=0x7955c0（VA 0xb955c0），落在追加的 .detour 节
    （VA 0xb93000，vsz=0x2718，raw=0x497000）；该表 16 条 IMAGE_IMPORT_DESCRIPTOR 的
    Name/FirstThunk 字段是 RVA（须 +0x400000 才能解析出 dll 名）。
A2. 该表 16 个 FirstThunk 为 0x7e1000 / 0x7e1028 / 0x7e1048 / 0x7e1050 / 0x7e1058 /
    0x7e10b4 / 0x7e10d0 / 0x7e135c / 0x7e138c / 0x7e1394 / 0x7e1518 / 0x7e1528 /
    0x7e1540 / 0x7e1590 / 0x7e15c8 / 0xb93758。
A3. DataDirectory[12]（IAT）RVA=0x3e1000 size=0x608，与 .detour 头 dword[8]=0x3e1000、
    dword[9]=0x608 完全一致。
A4. 所以 0x7e10d0..0x7e1354 是 KERNEL32.dll 的 FirstThunk（162 个 thunk），
    0x7e1394..0x7e14bc 是 USER32.dll 的 FirstThunk（96 个 thunk）；两者都不是
    C++ 虚表/静态方法表。R271 写的「0x7e10d0..0x7e1354（162 指针含 5）、
    0x7e1394..0x7e1510（96 含 2）、0x80f2f0..0x80f574、0x80f5b4..0x80f730 为 C++
    虚表块」应撤回。
A5. 这 258 个 thunk 单元的预加载值（0x40f828..0x411064）不是代码地址，而是
    IMAGE_IMPORT_BY_NAME 的 RVA（+0x400000 后落在 .rdata 名字区，格式为 u16 hint + asciiz 名）。
    证据：258/258 全部解得可打印名字，且与 .detour 导入表同一 index 的 OFT 名字 258/258 一致；
    负控（同 RVA +0x40）可打印率显著更低。
A6. 全部 516 个（162+96+162+96）单元格（含 .data 里 0x80f2f0/0x80f5b4 两处副本）
    按 RVA->hint/name 解码全部可打印 516/516；对照 .rdata 非导入区（0x7e1610 的 7 个 dword、
    0x7e5b70 的 180 个 dword）解得 0 个可打印名字。
A7. 0x80f2f0 起整片（到 0x80f7e8 为止）与 0x7e10d0 起偏移 0x2e220 处逐字节相同；
    .data 中 0x80f0e0 另有一份 16 条 descriptor 表（DAT），其 OFT 指向 0x80f2f0 那批 name 副本，
    但其 FirstThunk 字段仍指向 0x7e1xxx 原 IAT。image 内没有任何 dword 指向 0x80f0e0 /
    0x80f2f0 / 0x80f220（三处均 0 引用）。.detour 头 dword[4]=0x40f0e0（文件偏移，对应 VA 0x80f0e0）、
    dword[5]=0x140=320=16 条 descriptor 的字节数、dword[10]=0x793000（.detour 自身 RVA）、
    dword[11]=0x108（DOS 头 e_lfanew）。
A8. 由此，R271 关于「表外 24 处 dword 指向 17 个构造项」的清单里，落在这四个导入名字区的
    命中数为 14（7 个构造项），应剔除；余下 10 处（10 个构造项）不受影响：
    0x50c7e4/.text、0x80f0e0、0x80f11c、0x80f1a8、0x86e1cc、0x870dbc、0x871450、0x871fc4、
    0x872da4、0xb7b5c8。

## 复核要求
1. 自己写脚本复算，不要只看我的打印。每一条给出你的实测数字。
2. 对 A5/A6 用你自己的解码方式独立验证（可以换一种定位 hint/name 的办法）。
3. 特别检查：A4 是否可能过强——即 0x7e10d0 区域是否同时被别的东西当虚表用
   （例如有没有代码把 0x7e10d0 的某个格子当函数指针 call，而非 load 后 call）。
   若确实存在这种用法，明确写出站点，并给出「A4 部分成立」的判定。
4. 检查 A7 的「0 引用」判据是否过松（我查的是精确等于表首的 dword；指出我漏检的寻址形式）。
5. 若发现我哪条错误，给出正确的数字与取得它的命令。

## 交付
写 /tmp 下的脚本与输出，报告正文直接回答（不要写反引号字符）。
每条结论给出：判定、你的实测值、取得值的方法（一行）。
