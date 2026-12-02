# R230R17 X2 执行卡（只读静态取证，gamemd.exe，「C」locale 静态记录 0x87c370）

工作目录：/home/t628/projects/ra2-campaign-forge
只读：禁止修改仓库任何文件；只允许写 _r230_r17/e2/out.txt 一个输出文件。
禁止启动 gamemd.exe（本机 Linux 跑不了）。禁止联网。

## 工具与红线
python3 + capstone + pefile；rg；i686-w64-mingw32-objdump。
防 OOM 硬红线：严禁对整段 .text 开 md.detail=True 一次性 md.disasm()；只用 md.disasm_lite() 或 64KB 分块。命令全带 timeout。数字必须实测打印，禁止预估、禁止凭记忆。

## 可用辅助库（直接 import，不要重写 PE 解析）
sys.path.insert(0,'_r230_r17')
import lib_r230 as L
用法：L.bytes_at(va,n) / L.dword(va) / L.u16(va) / L.u8(va) / L.cstr(va) / L.extent(entry) 返回 (首VA,末VA,条数,指令列表[(addr,size,mn,op)]) / L.cfg(entry) / L.insn_at(va) / L.fmt(inst) / L.e8_sites(lo,hi) 产出 (站点VA,目标VA) / L.TEXT_VA0 / L.TEXT_VSZ_END / L.IMAGEBASE / L.DATA_VA0 / L.DATA_VSZ_END / L.sec_of(va) / L.off_of(va) / L.in_image(va,n)。
注意：BSS 陷阱 —— 若 off_of(va) 返回 None 或越界，则该地址是 BSS（加载期清零），此时读到的 0 是空断言，必须显式声明 out_of_image，不得当成「静态值为 0」。

## 任务 T1　类别表 0x87c480 六行 stride 12 复核
逐行（i=0..6）打印 0x87c480+12*i 起的 3 个 dword：name 指针、值/记录指针、hook 函数指针。
对 name 指针做 L.cstr 解出字符串（latin1）。
对值/记录指针：打印它本身；若它落在镜像内，再打印该地址起前 4 个 dword。
报告：第 i=6 行是否已换表（name 指针是否仍解出可读字符串）、每行 val 指针是否都等于 0x87c370。

## 任务 T2　0x87c370 静态记录字段展开
0x87c370 是 LC_COLLATE/LC_CTYPE/LC_MONETARY/LC_NUMERIC/LC_TIME 五行共同指向的静态「C」locale 记录。
请以 0x87c370 为基址，按 dword 步进连续打印 64 个 dword（即 0x87c370..0x87c470），每个打印：偏移(+0x0 .. +0x100)、dword 值、是否落在 .rdata/.data 镜像内。
对每个落在镜像内的非零 dword 值，尝试当指针做 L.cstr（最多 40 字节，latin1），解出可打印字符串就标注 STR=<...>；解不出就标注 BIN。
必须统计并打印：镜像内非零 dword 的个数、能解出可打印 ASCII 串的个数、解出的串集合去重后有多少个互异串。
特别打印 +0x0/+0x4/+0x8 三个 dword 的值（预期含 0x43 = 'C'）。

## 任务 T3　LC_TIME 记录 0x87c1e8 与 0x87c370 的关系
已知 0x87c1e0 处 dword = 0x87c1e8，是 LC_TIME 静态结构。
请判定：0x87c370 与 0x87c1e8 是不是同一块内存的不同视图（即两者相差多少字节、0x87c1e8 是否在 0x87c370 之内），给出两个地址的差值（有符号十进制）。
再打印 0x87c1e8..0x87c1e8+0xb4 区间内与 0x87c370 区间内 dword 值逐位相同的个数与不同的个数。
结论要求：用一句话说 0x87c370 是不是「五个类别共用的同一个 C locale 记录基址」，并给出计数证据。

## 任务 T4　分配/释放三件套
分别 L.extent 打印下列三函数全部指令：
0x7c9430（已知 6 条）
0x7c93e8（已知 29 条）
0x7c9442（malloc impl，请自行取 extent）
判定：0x7c9430 是不是 0x7c9442 的薄包装（即 0x7c9430 体内是否恰 1 条 E8 且目标 0x7c9442）。
判定：0x7c93e8 是不是 free 包装（依据：是否调用 0x7cd9f5 加锁 / 0x7cda56 解锁 / 是否尾调 ff15 某 IAT）。
统计全 .text E8 调用 0x7c9430 / 0x7c93e8 / 0x7c9442 的站点数（三个数各自打印 + 前 5 个地址）。

## 任务 T5　锁号 9 与锁号 0x13 的宿主
已知 0x7cd9f5 是加锁例程、0x7cda56 是解锁例程。
统计全 .text 中以 push imm8/imm32 形式把锁号 9 与 0x13 传给 0x7cd9f5 的站点（打印每个站点的地址 + 紧邻的 push 指令文本）。
反控：再统计锁号 0x2a（十进制 42）的站点数（预期 0，若不为 0 请如实报）。

## 任务 T6　自校验（脚本末尾必打）
打印一行 CHECKS <OK数> OK <FAIL数> FAIL，其中必须含：
1 正控：0x87c370 前 4 字节等于 43 00 00 00。
2 正控：类别表第 2 行 name 指针解出的字符串等于 LC_CTYPE。
3 正控：0x87c480 第 0 行 name 指针解出的字符串等于 LC_ALL。
4 反控：0x87c4c8 起第 3 个 dword（hook）不等于 0xb782a0 之类数据槽（只打印实测值即可判定）。
5 反控：0x7c9430 体内 E8 条数等于 1（打印实测）。

## 交付
只写 /home/t628/projects/ra2-campaign-forge/_r230_r17/e2/out.txt（全部证据落这个文件）。
最后回复里只报告：T1 六行 name/val/hook 表；T2 的非零 dword 数与可解串集合大小 + +0/+4/+8 值；T3 两地址差值与相同/不同计数；T4 三判定与三个站点数；T5 两个锁号站点表 + 反控数；CHECKS 行原文。
