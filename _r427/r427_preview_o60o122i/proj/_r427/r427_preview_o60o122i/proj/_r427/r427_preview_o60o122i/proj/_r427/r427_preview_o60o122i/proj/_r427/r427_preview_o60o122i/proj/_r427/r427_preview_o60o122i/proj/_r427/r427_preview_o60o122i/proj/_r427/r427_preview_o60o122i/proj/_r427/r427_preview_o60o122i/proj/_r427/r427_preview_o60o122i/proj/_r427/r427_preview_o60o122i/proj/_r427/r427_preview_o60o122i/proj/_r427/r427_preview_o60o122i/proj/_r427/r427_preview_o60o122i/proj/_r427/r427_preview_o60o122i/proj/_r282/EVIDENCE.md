# R282 证据摘要（gamemd.exe 静态）

来源 sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
指令表: _r281/insn2.tsv sha256 a1ad61377dd9715ced6b64a34d8e4025bdb6217773d61a4eaeb8bbb3e79d840b (1394186 行)

## 1 Init Game 真实体
- 入口 0x52ba60（前 0x52ba5a..0x52ba5f 六个 0x90），体 0x52ba60..0x52cb4c 共 1166 条。
- ret 9 处：52bab5 / 52baf9 / 52bb94 / 52c409 / 52c5be / 52c6bb / 52c734 / 52c9c3 / 52cb4c。
- 返回值：前三 or eax,-1；0x52c3fa mov eax,1（唯一 1）；0x52c5b2 / 52c6af / 52c728 / 52c9b7 mov eax,ebp（ebp=-1 于 0x52c3b0、0x52c4b6）；0x52cb40 xor eax,eax（0）。
- R281 上界 0x52c9c3 为截断：0x52c9c4 起 101 条同函数尾段（0x52c963 jne 0x52c9c4 体内跳转）。

## 2 日志桩
- 0x4068e0 / 0x4a4ac0 首字节 c3，前 16 字节 c3909090…；call 站点 1672 / 33；全镜像 call 68253。

## 3 0x406d40（40 条）= 音频资源释放器
- 七立即数 call：403730(edx=1) → 404e70 → 4081a0 → 752340 → 752b40 → 403fa0 → 407780。
- 四全局释放+清零：87e724→401580(0x406d7f)、87e734→虚(0x406d98)、87e738→虚(0x406dae)、87e728→4033c0(0x406dc0)；87e728 两读（0x406d40 / 0x406db6）。
- 尾 0x406dcb pop esi + 0x406dcc jmp 0x402990。调用者恰 0x6be0c6 / 0x6bec33。
- 创建侧：0x406c1a 87e728；0x406cab(AUDIOMD.MIX 0x816280)/0x406ccf(AUDIO.MIX 0x816274) 87e734；0x406ce8(键 audio) 87e724。

## 4 PKT 元素 0x1bc
- 0x699980 内 4 处 push 0x1bc：699a57 / 699ba8 / 699e38 / 69a101；前三处 call 0x69a3b0（699a77/699bc8/699e5c）。
- 构造器 0x69a3b0（420 条）：+0x188 写 0x7f12d4(TypeList<W4DiskID>)、+0x1a4 写 0x7f12b4(DynamicVectorClass<Wstring>)；偏移 0 仅 0x69a40e 66c7030000。
- 0x7f1294(VectorClass<Wstring>) 仅 0x69a215（析构器 0x69a1f0 内）写。默认 "No Digest"(0x83f3e4) → [ebx+0x15c]。
- MISSIONS.YRO(0x83f4f4) 于 0x699cb8 压栈、0x699cbe call 0x7c8d20（忽略大小写比较）筛名。

## 5 向量所有权
- 0x884da8 / 0x884de0 元素 = MixFileClass*；两表各 7 槽，差异槽 0/2/3/4/5。
- 关机体 0x6be176..0x6bec44 对 884da8/884de0/884db8/884df0 引用 0；atexit 0x40d49f / 0x40d51f 各一次 call 0x7c8b3d。
- 元素由 MIX 全局侧删除（0x6be8a2 段 0x884e6c、0x6be90d 段 0x884e64）⇒ 双登记单删除。
- 装载器 push_back 7 处：884d90×3(5300b3/53016f/530274)、884da8×2(5308ce/530a0d)、884de0×2(531028/531153)。

## 6 入口判据
- 反例：0x6be176（前条 ret 0x10 零填充）、0x48ccc0（前条 0x48ccb5 为跳转表中间字节 cb，真入口 0x48c8b0）、0x6bb99b（nop，真入口 0x6bb9a0）。
- ret imm 后紧跟非填充全镜像 8281 处。

## 复算脚本
- _r282/m01_verify.py 30 PASS / 0 FAIL（_r282/m01_verify.txt）
- _r282/m02_final.py 27 PASS / 0 FAIL（_r282/m02_final.txt）
