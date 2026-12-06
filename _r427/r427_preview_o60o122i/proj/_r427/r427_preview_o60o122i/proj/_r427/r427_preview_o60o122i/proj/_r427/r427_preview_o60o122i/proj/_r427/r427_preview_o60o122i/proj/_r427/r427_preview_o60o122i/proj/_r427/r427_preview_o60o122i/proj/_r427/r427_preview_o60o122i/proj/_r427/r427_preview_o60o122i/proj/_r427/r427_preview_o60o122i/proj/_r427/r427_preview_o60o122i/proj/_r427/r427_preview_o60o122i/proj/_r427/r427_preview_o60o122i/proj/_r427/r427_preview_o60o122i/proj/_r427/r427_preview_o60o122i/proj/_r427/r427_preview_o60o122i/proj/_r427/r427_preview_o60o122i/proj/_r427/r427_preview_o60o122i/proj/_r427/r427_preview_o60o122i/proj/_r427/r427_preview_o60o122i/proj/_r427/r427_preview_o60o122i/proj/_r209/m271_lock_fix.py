# -*- coding: utf-8 -*-
"""R209S18 m271：LEAD_LOCK QZX 段内补订正（审计 #672 三条）"""
import os
ROOT='/home/t628/projects/ra2-campaign-forge'
LP=os.path.join(ROOT,'lead','LEAD_LOCK')
BAS=os.path.join(ROOT,'lead','R17_LEAD_BASELINE')
with open(os.path.join(BAS,'LEAD_LOCK.before_r209_s18_lockfix_20261129.bak'),'xb') as f:
    f.write(open(LP,'rb').read())
s=open(LP,encoding='utf-8',newline='').read()
assert s.count('\r')==137
a="**QZX2. 负结论.** .rsrc **113 叶 / RT_STRING(6)=0 / 全镜像 GUID 文本 0 / CLSID 字面量 8** ⇒ 「用资源串表给 78 个 CLSID 命名」这条路关死。"
b=("**QZX2. 负结论（含本轮两处订正）.** .rsrc **113 叶 / RT_STRING(6)=0 / CLSID 字面量 8**；GUID 文本口径须分开写："
   "**带花括号 ascii 0 / utf16 0，但裸 GUID 文本 ascii 4 个**（.data 0x81f3e0 {48BC11BD-C4D7-466b-8A31-C6ABBAD47B3E}、0x81f498 {D6E7FC97-64F9-4d28-B52C-754EDF721C6F}、"
   "0x840eb0 {01AF9993-3492-11d3-8F6F-0060089C05B1}、0x840f14 {29e3bb2a-2f36-11d3-a72c-0090272fa661}）——首版报「GUID 文本 0」是**漏了无花括号口径**（审计 #672 指出，m269 复算成立）。"
   "⇒ 「用资源串表给 78 个 CLSID 命名」这条路仍关死（RT_STRING=0 是硬约束）。")
assert a in s; s=s.replace(a,b,1)
a2="**QZX3. 自错.** ① 「首终止指令即停」第三次咬人"
b2=("**QZX3. 自错.** ⓪ **根因表述订正**：假阴性根因是 **`skipdata=False`**，不是「用了 `disasm_lite`」——同块同 skipdata=False 下 `disasm_lite` 与 `disasm` 都给 7002 条、同停 0x7c5d91，"
     "开 skipdata=True 后 `disasm` 同块解 23361 条（末条 0x7d0ffa）；另我方复算「64 KB 块提前停住」为 **25/62**，与审计报的 51/61 不同（口径差异：我按「末条未覆盖块尾 16 B」判，如实并列两数）。"
     "① 「首终止指令即停」第三次咬人")
assert a2 in s; s=s.replace(a2,b2,1)
a3="\\u2463 0x410260 第 4 分支写回"
# 追加一条第5自错
a4="④ m234 首版把 BSS 地址当可读地址。"
b4=("④ m234 首版把 BSS 地址当可读地址。⑤ **「统一 mov [eax],ebx」只 3/4 成立**：0x410260 的第 4 分支（0x7e9ae0）写回是 `lea ecx,[ebx+4]` → `mov [eax],ecx`（审计 #672 指出，m269 复算成立）。")
assert a4 in s; s=s.replace(a4,b4,1)
assert s.count('\r')==137
with open(LP,'w',encoding='utf-8',newline='') as f: f.write(s)
assert open(LP,encoding='utf-8',newline='').read()==s
print('LEAD_LOCK 已补 3 条订正，CR=137，bytes=%d'%len(s.encode()))
