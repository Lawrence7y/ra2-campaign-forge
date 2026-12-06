import sys;sys.path.insert(0,'_r211/s0');import pe_x as X
JC={'je','jne','jz','jnz','jb','jbe','ja','jae','jl','jle','jg','jge','js','jns','jo','jno','jp','jnp','jpe','jpo'}
def d(a):
 o=X.r2o(a)
 for i in X.md_l.disasm(X.RAW[o:o+16],a):return i
def f(e,allj):
 b={};w=[e];m=e;r=0
 while w:
  a=w.pop()
  if a in b:continue
  i=d(a)
  if not i:continue
  b[a]=(i.size,i.mnemonic,i.op_str);m=max(m,a+i.size)
  if i.mnemonic.startswith('ret'):r+=1;continue
  t=int(i.op_str,16) if i.op_str.startswith('0x') else None
  if i.mnemonic=='jmp':
   if t is not None and (allj or (e<=t<m and t not in b)):w.append(t)
   continue
  if i.mnemonic in JC:
   if t is not None:w.append(t)
   w.append(a+i.size);continue
  w.append(a+i.size)
 print(hex(e),'insn',len(b),'bytes',sum(v[0] for v in b.values()),'ret',r,'maxend',hex(m),'6be0cb' , 0x6be0cb in b, '6be14e', 0x6be14e in b)
f(int(sys.argv[1],16), sys.argv[2]=='all')
