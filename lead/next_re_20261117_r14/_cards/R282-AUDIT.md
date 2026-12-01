# 卡 R282-AUDIT（跨家族只读审计 / audit，阅读 50 轮配额，不改任何文件）

## 任务
对本轮主会话与执行卡的下列 12 条结论做只读复核。每条给出 CONFIRMED / REFUTED / UNRESOLVED，并附你自己的实测地址与字节。禁止逐条慢慢磨，必须一次命令批量取证据。

## 可用工具
- 四列 TSV（无表头，地址 TAB 字节 TAB 助记符 TAB 操作数，1392706 行）：
  /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
- 读文件字节 / 解析 PE：/home/t628/projects/ra2-campaign-forge/_r279/n_util.py 里的 rd / u32 / sec_of / SECS / _data
- TypeDescriptor 名字解析：见 /home/t628/projects/ra2-campaign-forge/_r280_rtti.py 的 nm()（魔数 0x7f9594），类名 = Descriptor+8 起 C 字符串
- 如需 IAT 名称用 python3 -c 加 pefile：pe = pefile.PE('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe')，遍历 DIRECTORY_ENTRY_IMPORT
- 禁止对整段 .text 开 detail=True 一次性 disasm（会 OOM）。

## 待复核结论（逐条给判定）
P1. T1 分发表 0x52eb58 的第 10 项（idx9，入口 esi=8）值 = 0x52df05；第 11 项（idx10，入口 esi=9）值 = 0x52e0be。索引公式为 lea eax,[esi+1] / cmp eax,0x12 / ja 0x52e446 / jmp [eax*4+0x52eb58]。（请给出这 4 条指令地址与 19 个表项全值）
P2. 全局 0xa83cf8 是 DynamicVectorClass<CampaignClass*>：vtable 在 0xa83cf8 被写为 0x7e9fe4（构造）与 0x7ea004（析构），RTTI 类名分别为 .?AV?$DynamicVectorClass@PAVCampaignClass@@@@ 与 .?AV?$VectorClass@PAVCampaignClass@@@@。
P3. 该容器字段布局：+0 = vtable(0xa83cf8)、+4 = Items 指针(0xa83cfc)、+8 = Capacity(0xa83d00)、+0xc = IsInitialized 字节(0xa83d04)、+0xd = IsAllocated 字节(0xa83d05)、+0x10 = ActiveCount(0xa83d08)、+0x14 = GrowthStep(0xa83d0c)。依据写者 0x4e6ee0..0x4e6f16 与 0x4e7020..0x4e705a。
P4. 0xa83d08 的全文件"目标操作数"写入只有 5 条：0x46cbdc、0x46cc5f、0x46cf28、0x46d0df、0x4e6f11；0x46d0df 是减一（删除），0x4e6f11 是构造清零，其余三条为加一。请独立统计并给出与你不同的地方。
P5. 0x46ce10 是 CampaignClass 装载器：入口 0x46ce10；在 0x46ce97 用 0x3a0（928）字节分配对象；依次把 [esi]=0x7e4a28、[esi+4]=0x7e4a0c、[esi+8]=0x7e4a04、[esi+0xc]=0x7e49fc 四个 vtable 写进去；在 0x46cf28 递增 0xa83d08 并在 0x46cf34 把对象指针写进 [0xa83cfc + eax*4]。
P6. 0x52cb90（在 idx9 体里 0x52df25 与 idx10 体里 0x52e0c4 被调用）调用 0x46ce10 两次，地址分别是 0x52cc67 与 0x52cd2c。请给出全文件所有 call 0x46ce10 的地址列表并说明本卡这一条是否成立。
P7. 0x52cb90 用 KERNEL32!FindFirstFileA（IAT 槽 0x7e1208）匹配字符串 0x8261a8，该字符串为 BATTLEMD*.INI；同一函数内还有 FindNextFileA（0x7e120c）与 FindClose（0x7e1300）。
P8. idx9（0x52df05）末尾把结果写进 [0xa8b230]+0x34cc（0x52e092 读 0xa8b230、0x52e098 写 +0x34cc、0x52e0a3 与 ebp 比较、0x52e0a9 jne 0x52e527）。0xa8b230 是 ScenarioClass::Instance（此条只要求核 0x34cc 的读写与比较，不要求验证类名）。
P9. idx10（0x52e0be）在 0x52e0be 递增 0xa8e7ac、0x52e0d0 递减回原值（中间 0x52e0c9 与 0x52e0cf 只是取当前值再减一），净效果为零。全文件 0xa8e7ac 的 inc 指令只有 1 条（就是 0x52e0be），dec 指令有 4 条。
P10. idx10 的对话框确认判据：0x558740 在局部对象上写 vtable 0x7ed2e4（LoadOptionsClass 与 0x7ed30c DynamicVectorClass<FileEntryClass*>）；0x5587f0 写 [ecx+4]=1、[ecx+0xc]=0 后 jmp 0x558dd0；0x558dd0 在 0x5595e6 用 sete al 得到 al = ([esi+0x18]==0x40f)，0x5595ef ret 返回；0x52e0ea mov bl,al、0x52e0f1 test bl,bl、0x52e0f3 jne 0x52e5dc。
P11. 0x52e5e3 的 away 提示分支：cmp dword ptr [0xa8b238],4 / jne 0x52e60b，只有 GameMode==4 才用 0x8262f0 处的 TXT_AWAY_LOADING 配 0x825fb8 的 D:\ra2mdpost\Init.CPP 与 0xbb1(=2993) 调用 0x734e60。
P12. 0x558dd0 内没有任何文件 API（FindFirstFileA / CreateFileA / fopen 之类），只有 USER32 对话框 API；因此 idx10 的磁盘枚举由 0x52cb90 完成而不是由对话框函数完成。

## 输出格式
逐条 P1..P12，每条一行判定加 1 到 3 行证据（地址 + 值）。末尾写 CONFIRMED=n REFUTED=n UNRESOLVED=n，并单列"你认为主会话最可能错的 3 条"。

## 禁止事项
- 只读：不得修改 lead/ 下任何文件，不得写 _r282r/，如需要落盘只写 /tmp 下文件。
- 不得运行 gamemd.exe，不做动态取证，不追查 harness / re-tool / server.py / re_guardian.py 源码。
- 卡面与产物中不要使用反引号字符。
