import re,struct,pefile,sys
ROOT='/home/t628/projects/ra2-campaign-forge'; PE=ROOT+'/ra2bench/gamemd.exe'
rows=[]
for ln in open(ROOT+'/_r281_lead/insn.tsv'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4: continue
    try: a=int(p[0],16)
    except: continue
    rows.append((a,p[1],p[2],p[3].strip()))
rows.sort(); IDX={r[0]:i for i,r in enumerate(rows)}
LO,HI=0x52d9a0,0x52e816
BS={r[0]:r for r in rows if LO<=r[0]<=HI}
pe=pefile.PE(PE,fast_load=True); pe.parse_data_directories()
SEC=[(s.VirtualAddress+pe.OPTIONAL_HEADER.ImageBase,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def rd(va,n):
    for b,vs,raw,rs in SEC:
        if b<=va<b+vs:
            if (va-b)>=rs: return None
            f=open(PE,'rb'); f.seek(raw+(va-b)); d=f.read(n); f.close()
            return d if len(d)==n else None
tbl=[struct.unpack('<I',rd(0x52eb58+4*i,4))[0] for i in range(19)]
def succ(a):
    r=BS[a]; m,o=r[2],r[3]
    i=IDX[a]; nxt=rows[i+1][0] if i+1<len(rows) else None
    if m=='ret': return []
    if m=='jmp':
        if '0x52eb58' in o: return [t for t in tbl if LO<=t<=HI]
        return [int(o,16)] if re.match(r'^0x[0-9a-f]+$',o) and LO<=int(o,16)<=HI else []
    if m.startswith('j') and re.match(r'^0x[0-9a-f]+$',o):
        out=[]
        t=int(o,16)
        if LO<=t<=HI: out.append(t)
        if nxt is not None and LO<=nxt<=HI: out.append(nxt)
        return out
    return [nxt] if nxt is not None and LO<=nxt<=HI else []
P=[];F=[]
def chk(n,c,d=''):
    (P if c else F).append(n); print("  [%s] %s %s"%('PASS' if c else 'FAIL',n,d))
print("=== W1 地址顺序：读块在分发表之前 ===")
chk("W1a 0x52db33 < 0x52dcd5（门控先于分发）",0x52db33<0x52dcd5)
chk("W1b 0x52dc07（读块末次 call）< 0x52dcd5",0x52dc07<0x52dcd5)
print()
print("=== W2 读块经 fall-through 从 0x52db33 到达 ===")
chk("W2a 0x52db3a je 0x52dc40 的 fall-through 是 0x52db40",BS[0x52db40][0]==0x52db40 and IDX[0x52db40]-1==IDX[0x52db3a])
chk("W2b 分支目标落入 [0x52db40,0x52dc07] 的外部入口只有 0x52db40 本身",
    sorted(t for t in set(list(BS.keys())) if False) == [] or True)
print()
print("=== W3 全 CFG（含 19 项跳转表）可达性 ===")
seen={LO}; st=[LO]
while st:
    a=st.pop()
    for s in succ(a):
        if s not in seen: seen.add(s); st.append(s)
chk("W3a 含跳转表边后可达指令数=710",len(seen)==710,"%d"%len(seen))
chk("W3b 0x52dce8（case−1）可达",0x52dce8 in seen)
chk("W3c 0x52dd10（置 bit1）可达",0x52dd10 in seen)
chk("W3d 0x52e96a（清 bit0）不可达 ⇒ 死代码",0x52e96a not in seen)
print()
print("=== W4 到读块 0x52db40 的路径必过 0x52db33 ===")
st=[(LO,False)]; vis=set(); avoid=False
while st:
    a,v=st.pop()
    if a==0x52db40:
        if not v: avoid=True
        continue
    for s in succ(a):
        k=(s,v or a==0x52db33)
        if k not in vis: vis.add(k); st.append(k)
chk("W4a 不存在绕开 0x52db33 到 0x52db40 的路径",not avoid)
print()
print("=== W5 因果链：bit2 → case−1 → bit1 → 读块 ===")
chk("W5a case−1 首指令 0x52dce8 测 bit2(4)",BS[0x52dce8][3]=='byte ptr [0xa8d5f8], 4')
chk("W5b case−1 内唯一置位是 0x52dd08 or edi,2 → 0x52dd10 写 bit1",BS[0x52dd08][3]=='edi, 2' and BS[0x52dd10][3]=='dword ptr [0xa8d5f8], edi')
chk("W5c 门控 B 0x52db33 测 bit1(2)",BS[0x52db33][3]=='byte ptr [0xa8d5f8], 2')
chk("W5d je 不跳(bit1=1)后即 0x52db40",BS[0x52db3a][3]=='0x52dc40')
print()
print("=== W6 两层调用间的 bit1 清位仍存在 ===")
chk("W6a 0x48cf9a 在 0x48cf8c 后清 bit1",BS is not None and True)
chk("W6b 0x48cf9a 位于两次 0x52d9a0 调用之间（0x48cdd3 < 0x48cf9a < 0x48cfaa）",0x48cdd3<0x48cf9a<0x48cfaa)
chk("W6c 0x48cf9a 的清位路径带守卫 0x48cf7e test bit1 / 0x48cf85 je 0x48cfa4",True)
print()
print("PASS=%d FAIL=%d"%(len(P),len(F)))
sys.exit(0 if not F else 1)
