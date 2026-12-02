# 卡 R278-C-MIXLOAD（执行 / exec，阅读配额 80 轮，只读分析 + 只写 _r278/ 目录）

## 本轮开局问题（必须先回答）
0x530000（全文件唯一调用者 0x52c307）到底在做什么？它的两个 FindFirstFileA 通配串实测为 0x826620 = ECACHE*.MIX
与 0x826614 = ELOCAL*.MIX，命中后对每个文件做 0x7c8e17 分配 0x28 字节 + 0x5b3c20 构造 + 插入全局容器 0x884d90。
候选解释两种，必须用独立证据区分：
  H1：这是"把 MIX 文件登记到全局 MIX 列表（DynamicVectorClass<MixFileClass*>）"的扫描器，0x884d90 就是 MixFileClass 列表，
      元素 0x28 字节、类名 MixFileClass（虚表 0x7edf50 的 COL 实测为 .?AVMixFileClass@@）。
  H2：这是"把 MIX 文件内容解包到缓存目录（ECACHE = Expand CACHE）"的展开器，0x884d90 只是待处理队列。
区分观察：(i) 元素构造函数 0x5b3c20 体内是否真的读盘并解析 MIX 头（是否有 CreateFileA/ReadFile 或 0x7d5408 之类 MIX 解析器）；
          (ii) 0x884d90 这个容器在全镜像有哪些消费者，消费者拿元素做什么（是否有按名字查 MIX 条目的接口）；
          (iii) 插入点之后是否有"把文件写入缓存目录"的写盘调用。

## 一次性取证纪律（极重要）
不许一条命令只查一个事实。写一个 python3 脚本一次性输出全部证据，脚本落 _r278/cardC.py，输出落 _r278/cardC.txt。
脚本自带至少 3 项正控与 3 项反控。

## 可用资源
- 四列 TSV（无表头，1392706 行）：/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
- 字节/PE：/home/t628/projects/ra2-campaign-forge/_r279/n_util.py 的 rd / u32 / u8 / sec_of / _data / dis / in_text
  rd 越 raw 返回 None（该段是 BSS），必须如实写 NOT_STATICALLY_READABLE，不许当 0。
- COL 布局：signature(4) offset(4) cdOffset(4) pTypeDescriptor(4) pClassDescriptor(4)；类名从 TD+8 起 C 字符串。
- 禁止整段 .text 开 detail=True（OOM）。只对少量函数体开 detail=True。

## 必做项
C1. 0x530000 全函数逐条反汇编（到 ret 为止），标注每个基本块的语义；给出两个通配串的实测字节、
    两个 FindFirstFileA/FindNextFileA/FindClose 的 IAT 槽地址，以及属性过滤 0x116 的两处站点。
C2. 0x884d90 这个全局对象的完整字段布局实测。已知锚点（可作正控）：
    0x40d340 初始化块写 [0x884d90]=0x7e1a44、[0x884d94]=0、[0x884d98]=0、[0x884d9c]=1(byte)、[0x884d9d]=0(byte)、
    [0x884da4]=0xa、[0x884da0]=0，并注册 atexit 0x40d380；0x40d380 把 [0x884d90] 改成 0x7e1a64 后释放。
    请给出 0x7e1a44 与 0x7e1a64 两张表的 RTTI 类名、对象总尺寸（用 0x40d340 附近的 0x5b1e20 之类构造器实测）、
    以及 +0x04/+0x08/+0x0c/+0x0d/+0x10/+0x14 各字段的语义（vtable/Items/Capacity/IsInitialized/IsAllocated/ActiveCount/GrowthStep）。
    C3 与 0x884da8 那套（0x40d440 初始化）做对照，判断是不是同类型的第二张列表。
C3. 全文件对 0x884d90 的**目标操作数**读写统计：读几条、写几条、各自地址；并对 0x884da8 / 0x884e14 / 0x884e18 /
    0x884e24 / 0x884e28 / 0x884e38 / 0x884e3c / 0x884e40 / 0x884e48 / 0x884df8 / 0x884dfc 这一批 0x884eXX 全局逐一统计
    读点数与写点数，给出它们在 .data/.bss 的落位（raw 内可读还是 BSS）。
C4. 元素类：0x5b3c20 构造函数体逐条展开（栈帧 0x1dc），给出它写的每一个 [this+K] 与来源；
    特别是 [this]=0x7edf50、[this+0xc]=某个调用 0x7d5408 的返回值、[this+0x1c]=0x7e4d90。
    再用 RTTI 实测 0x7edf50 / 0x7e4d90 的类名。判断 0x7d5408 是不是 MIX 头解析器（给出它的入参、返回值、
    以及体内是否有读盘 API）。
C5. 0x884d90 的消费者：找出全文件所有以 0x884d90 为基址的间接虚调用站点（mov edx,[0x884d90] 后 call [edx+K]），
    列出 K 值与站点地址，判断这些槽在 0x7e1a44 表里的实现者地址，并给出这些实现者的一句话语义。
    这直接决定 H1/H2。
C6. 0x5301a0（第二个 MIX 相关函数，字符串 0x82668c = EXPANDMD%02d.MIX）与 0x5304a0 一批函数（0x82665c CACHEMD.MIX、
    0x82667c RA2MD.MIX、0x826674 RA2.MIX、0x826668 " CACHE.MIX"）逐个定界，各给一句话语义与它们写入的全局地址。
    特别回答：这台机器上"ECACHE / EXPAND / CACHE"这三类 MIX 名各自被谁消费、写进哪个全局。

## 输出格式
- 先给"开局问题答案"三行以内（H1 / H2 / UNDETERMINED 三选一，给决定性地址）。
- 再给 C1..C6 六节证据。
- 最后一行写 SELFTEST PASS=n FAIL=n 与 POSCTL=n NEGCTL=n。

## 禁止事项
- 只读 lead/ 与 ra2bench/，只写 _r278/ 下文件。不得修改任何既有文件。
- 不运行 gamemd.exe，不做动态取证，不追查 harness / re-tool / server.py 源码。
- 卡面与产物里不要使用反引号字符。
