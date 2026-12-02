# 卡 R278-D-AUDIT（跨家族只读审计 / audit，阅读 50 轮配额，不改任何文件）

## 任务
对本轮主会话与执行卡的下列 16 条结论做只读复核。每条给 CONFIRMED / REFUTED / UNRESOLVED 并附你自己的实测地址与值。
必须一次命令批量取证，禁止逐条慢慢磨。

## 可用工具
- 四列 TSV（无表头，地址 TAB 字节 TAB 助记符 TAB 操作数，1392706 行）：
  /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
- 字节/PE：/home/t628/projects/ra2-campaign-forge/_r279/n_util.py 的 rd / u32 / u8 / sec_of / SECS / _data / dis / in_text
  rd 越 raw 返回 None（.data raw 末端 VA = 0x87e000，其后是 BSS），必须如实标注，不许当 0。
- RTTI：COL = u32(vt-4)；COL 布局 = signature(4) offset(4) cdOffset(4) pTypeDescriptor(4) pClassDescriptor(4)；
  类名 = 从 u32(COL+0xc)+8 起的 C 字符串。CHD 布局 = signature(4) attributes(4) numBaseClasses(4) pBaseClassArray(4)；
  BCD 布局 = pTypeDescriptor(4) numContainedBases(4) mdisp(4) pdisp(4) vdisp(4) attributes(4)。
- IID / GUID 是 16 字节小端混排：前 4 字节小端、接着 2+2 小端、最后 8 字节原序。
- 禁止对整段 .text 开 detail=True 一次性 disasm（会 OOM）。

## 待复核结论
P1. 0x410800 是 CampaignClass 构造器（ecx=this，1 个栈参数），无条件写四个 vptr：
  [this]=0x7e2000 @0x410822、[this+4]=0x7e1fe4 @0x410829、[this+8]=0x7e1fdc @0x410830、[this+0xc]=0x7e1fd4 @0x410837；
  并在 0x410817 写 byte [this+0x24]=0、0x41081a 写 byte [this+0x3d]=0、0x41081e 写 byte [this+0x64]=0。
P2. 这四个 vtable 的 COL 分别位于 0x7fb210 / 0x7fb1a8 / 0x7fb190 / 0x7fb178，offset 字段依次为 0 / 4 / 8 / 12，
  pTypeDescriptor 全部为 0x817808（类名 .?AVAbstractTypeClass@@），pClassDescriptor 全部为 0x7fb200。
P3. CHD 0x7fb200 的 numBaseClasses = 9，pBaseClassArray = 0x7fb1d8；9 个 BCD 的 mdisp 集合恰为 {0,4,8,12}，
  其中 mdisp=8 的基类名为 .?AVINoticeSink@@（BCD 0x7fb038），mdisp=12 的基类名为 .?AVINoticeSource@@（BCD 0x7fb020）。
P4. 0x7e1fe4 的 slot0 = 0x4105e0，其函数体恰为 sub dword ptr [esp + 4], 4 后 jmp 0x410260（5+5 字节）；
  0x7e1fdc 的 slot0 = 0x410580（xor al,al; ret 8）；0x7e1fd4 的 slot0 = 0x410590（ret 4）。
P5. 0x410260 是 QueryInterface 实现（ret 0xc），依次用 repe cmpsd 4 次比较 16 字节 IID：
  0x7f7c90 = {00000000-0000-0000-C000-000000000046}、0x7f7c80 = {00000109-0000-0000-C000-000000000046}、
  0x7f7c70 = {0000010C-0000-0000-C000-000000000046}、0x7e9ae0 = {170DAC82-12E4-11D2-8175-006008055BB5}。
  前三个命中时把 arg1 原样写回出参，第四个命中时写 arg1+4（0x4102d8 lea ecx,[ebx + 4]），
  全不命中返回 0x80004002，出参为空返回 0x80004003。
P6. 因此 0x410800 的对象是"四视图对象"：+0/+4/+8/+0xc 各有一条独立 vptr 链，且第 4 视图的 IID 是 Westwood 私有 IID。
  注意：本条是解释，主会话只要求你判定 P5 的字节事实是否成立，不要求你认同这个解释。
P7. 0x410800 在 arg1 == 0 时用 0x817828 = 字符串 "%08X" 与 this 做格式化（0x7c8ef4，snprintf 风格，取 3 个栈参），
  在 arg1 != 0 时直接用 arg1 作源；两条路径都通过 0x7c91d0 把 0x18 字节拷进同一栈缓冲，
  再由 0x410882 mov ecx,6 / rep movsd + movsb（共 25 字节）写入 [this+0x24, this+0x3d)，随后 0x4108e2 mov ecx,0xc /
  rep movsd + movsb（共 49 字节）写入 [this+0x64, this+0x95)，并写 [this+0x60]=0x887734。
P8. 0x410800 尾部把 this 登记进容器 0xa8e968（vtable 初值 0x4e7b7d 写 0x7ea524，atexit 时 0x4e7ba8 改 0x7ea544），
  0x410c58 的删除型析构从该容器摘除。0x7ea524 的 RTTI 类名为 .?AV?$DynamicVectorClass@PAVAbstractTypeClass@@@@。
  注意：0xa8e968 本身在 BSS（rd 返回 None），只能从 0x4e7b7d 的立即数证明其 vptr。
P9. 0x410b90 是 INI 读取器：0x410bac push 0x817854 = "Name" 经 0x528660 读进 [this+0x64]，
  0x410bc2 push 0x81784c = "UIName" 读进 [this+0x3d]，后者被 0x410bbf 的 byte [this+0x3d] 非零门控。
P10. 0x410a60 是 INI 写回/装载器：0x410a94 push 0x31（49 字节缓冲 = [this+0x64]）、0x410aee push 0x20（32 字节 = [this+0x3d]）。
P11. 0x46ce10（CampaignClass 装载器）在 0x46ce97 push 0x3a0 分配对象，调 0x410800 后把 [this]=0x7e4a28、
  [this+4]=0x7e4a0c、[this+8]=0x7e4a04、[this+0xc]=0x7e49fc 四张派生虚表写进同一对象（0x46cec6..0x46ceda）；
  这四张表的 COL offset 同样是 0/4/8/12，RTTI 类名同为 .?AVCampaignClass@@，pCHD 同为 0x7fc910。
P12. 全文件 call 0x410800 与 jmp 0x410800 的站点总数为 17，地址为
  0x41e359 0x46cb68 0x46ceb5 0x5113fa 0x5f709c 0x6916b8 0x691a50 0x691c7c 0x6a4559 0x6ce5bb 0x6e5b6c 0x6e7e8a
  0x6f06ea 0x7216ca 0x726c89 0x75cecb 0x771c7a。
P13. 全镜像只存在 3 处"sub dword ptr [esp + 4], imm 后紧跟 jmp"形态的栈调整 thunk 落在这四个视图的前 3 个槽里：
  0x4105e0→0x410260、0x4105f0→0x410300、0x410600→0x410310，全部 sub 立即数为 4。
P14. 0x530000（唯一调用者 0x52c307）用 FindFirstFileA 依次匹配 0x826620 = "ECACHE*.MIX" 与 0x826614 = "ELOCAL*.MIX"，
  属性过滤用 test dword ptr [esp + 0x10], 0x116；命中后 0x53003b push 0x28 分配、0x530055 调 0x5b3c20 构造，
  再插入全局容器 0x884d90（字段 0x884d98 容量 / 0x884da0 计数 / 0x884d94 指针 / 0x884da4 增长步长 0xa / 0x884d9c 与 0x884d9d 两个标志字节）。
P15. 0x884d90 的初值由 0x40d340 写：[0x884d90]=0x7e1a44、[0x884d94]=0、[0x884d98]=0、[0x884d9c]=1、
  [0x884da4]=0xa、[0x884da0]=0，并注册 atexit 0x40d380；0x40d380 把 [0x884d90] 改成 0x7e1a64 后释放。
  两张表的 RTTI 类名分别为 .?AV?$DynamicVectorClass@PAVMixFileClass@@@@ 与 .?AV?$VectorClass@PAVMixFileClass@@@@。
P16. 0x5b3c20 是 MixFileClass 构造器（0x7edf50 的类名为 .?AVMixFileClass@@），体内把 [this+0x1c] 写 0x7e4d90
  （类名 .?AVFileStraw@@），并调用 0x7d5408 取文件名相关值存 [this+0xc]。

## 输出格式
逐条 P1..P16，每条一行判定加 1 到 3 行证据（地址 + 值）。末尾写 CONFIRMED=n REFUTED=n UNRESOLVED=n，
并单列"你认为主会话最可能错的 3 条"。

## 禁止事项
- 只读：不得修改 lead/ 下任何文件，不得写 _r278/，如需要落盘只写 /tmp 下文件。
- 不得运行 gamemd.exe，不做动态取证，不追查 harness / re-tool / server.py / re_guardian.py 源码。
- 卡面与产物中不要使用反引号字符。
