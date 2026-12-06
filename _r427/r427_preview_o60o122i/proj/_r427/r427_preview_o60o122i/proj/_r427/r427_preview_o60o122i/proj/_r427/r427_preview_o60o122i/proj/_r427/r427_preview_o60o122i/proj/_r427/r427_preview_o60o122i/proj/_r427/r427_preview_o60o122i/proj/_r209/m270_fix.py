# -*- coding: utf-8 -*-
"""R209S18 m270：按审计 #672 复算结果订正 V619→V620 与四件套（GUID 文本 4 / 根因 skipdata / 第4分支 [ebx+4]）"""
import os,re,hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead','next_re_20261117_r14')
BAS=os.path.join(ROOT,'lead','R17_LEAD_BASELINE')
def bak(path,tag):
    b=os.path.join(BAS,'%s.before_r209_s18_%s_20261129.bak'%(os.path.basename(path),tag))
    with open(b,'xb') as f: f.write(open(path,'rb').read())
def w(path,s,tag):
    bak(path,tag)
    with open(path,'w',encoding='utf-8',newline='') as f: f.write(s)
    assert open(path,encoding='utf-8',newline='').read()==s
# ---------- 1 四件套文本订正 ----------
FIX=[
 ("全镜像 GUID 文本 ascii **0** / utf16 **0**；CLSID 字面量 ascii **8** 个。",
  "全镜像 **带花括号** GUID 文本 ascii **0** / utf16 **0**，但**裸 GUID 文本 ascii 4 个**（.data 0x81f3e0 {48BC11BD-C4D7-466b-8A31-C6ABBAD47B3E}、0x81f498 {D6E7FC97-64F9-4d28-B52C-754EDF721C6F}、0x840eb0 {01AF9993-3492-11d3-8F6F-0060089C05B1}、0x840f14 {29e3bb2a-2f36-11d3-a72c-0090272fa661}）⇒ R209S18 首版报的「GUID 文本 0」**是错的（漏了无花括号口径）**；CLSID 字面量 ascii **8** 个。"),
 ("全镜像 GUID 文本 ascii/utf16 均 **0**，CLSID 字面量 ascii **8**",
  "全镜像花括号 GUID 文本 ascii/utf16 均 0、但**裸 GUID 文本 ascii 4 个**（首版报 0 是漏口径），CLSID 字面量 ascii **8**"),
 ("全镜像 GUID 文本 0、CLSID 8", "花括号 GUID 文本 0 / **裸 GUID 文本 4**、CLSID 8"),
 ("假阴性根因已定位并可复现：capstone disasm_lite 在块内遇到不可解码字节即**整块静默放弃**，不重同步。",
  "假阴性根因已定位并可复现：**`skipdata=False`** 时 capstone 在块内遇到不可解码字节即**整块静默放弃**、不重同步（与用 `disasm_lite` 还是 `disasm` **无关**——同块同 skipdata=False 下两者都给 7002 条、同停 0x7c5d91；开 skipdata=True 后 `disasm` 同一块解 23361 条、末条 0x7d0ffa）。"),
 ("capstone `disasm_lite` 在块内遇到不可解码字节即**整块静默放弃**，不重同步。",
  "**`skipdata=False`** 时 capstone 在块内遇到不可解码字节即**整块静默放弃**、不重同步（`disasm_lite` 与 `disasm` 行为一致；同块 skipdata=True 的 `disasm` 解 23361 条）。"),
 ("capstone `disasm_lite` 遇不可解码字节即**整块静默放弃**、不重同步。",
  "**`skipdata=False`** 时 capstone 遇不可解码字节即**整块静默放弃**、不重同步（两种 API 同行为）。"),
 ("并以 `mov ecx,4 + mov edi,imm32 + repe cmpsd` 依次比较 **0x7f7c90 → 0x7f7c80 → 0x7f7c70 → 0x7e9ae0**，另有 3 宿主",
  "并以 `mov ecx,4 + mov edi,imm32 + repe cmpsd` 依次比较 **0x7f7c90 → 0x7f7c80 → 0x7f7c70 → 0x7e9ae0**（前 3 分支写回 `mov [eax],ebx`，**第 4 分支写回 `lea ecx,[ebx+4]` 后 `mov [eax],ecx`** —— 首版写「统一 mov [eax],ebx」只 3/4 成立），另有 3 宿主"),
 ("以 `mov ecx,4 + mov edi,imm32 + repe cmpsd` 依次比较 **0x7f7c90 → 0x7f7c80 → 0x7f7c70 → 0x7e9ae0**，另有 3 宿主",
  "以 `mov ecx,4 + mov edi,imm32 + repe cmpsd` 依次比较 **0x7f7c90 → 0x7f7c80 → 0x7f7c70 → 0x7e9ae0**（第 4 分支写回 `[ebx+4]` 而非 `ebx`），另有 3 宿主"),
]
TARGETS=[os.path.join(TIER,'R14_COMMON.md'),os.path.join(ROOT,'lead','GOAL_THREE_TARGETS_20261018.md'),
         os.path.join(ROOT,'lead','LEAD_LOCK'),os.path.join(TIER,'STATUS_BOARD.md')]
for p in TARGETS:
    s=open(p,encoding='utf-8',newline='').read()
    n=0
    for a,b in FIX:
        if a in s: s=s.replace(a,b); n+=1
    w(p,s,'fix_'+os.path.basename(p).split('.')[0])
    print('%-28s 命中 %d 条订正'%(os.path.basename(p),n))
