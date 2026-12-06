# -*- coding: utf-8 -*-
"""R209S18 m262：check_disc.py C16 新增第 255 节 + 重钉 C16_FLOORS_SHA256"""
import os,hashlib,re
ROOT='/home/t628/projects/ra2-campaign-forge'
CD=os.path.join(ROOT,'lead','next_re_20261117_r14','check_disc.py')
BK=os.path.join(ROOT,'lead','R17_LEAD_BASELINE','check_disc.py.before_r209_s18_20261129.bak')
src=open(CD,encoding='utf-8',newline='').read()
olds=open(BK,'xb')
olds.write(src.encode()); olds.close()
m=re.search(r"C16_FLOORS = \{(.*?)\n\}",src,re.S)
body=m.group(1)
pairs=re.findall(r"(\d+): (\d+),",body)
assert len(pairs)==246 and max(int(k) for k,_ in pairs)==254, (len(pairs),max(int(k) for k,_ in pairs))
newid=255; newfloor=5404
body2=body.replace("    254: 9685,", "    254: 9685,\n    255: %d,"%newfloor)
assert body2!=body
src2=src.replace(body,body2,1)
assert src2!=src
# 重算 C16_FLOORS_SHA256
pairs2=re.findall(r"(\d+): (\d+),",body2)
assert len(pairs2)==247
norm='\n'.join('%d:%d'%(int(k),int(v)) for k,v in sorted(((int(a),int(b)) for a,b in pairs2)))
newsha=hashlib.sha256(norm.encode()).hexdigest()
oldsha='19317338bcad2b057df388b9fec2845c02c15c0e3ccae8a92346a0d25c10a0c3'
# 先验证旧表算出的 sha 与钉值一致（证明重算口径正确）
pairs_old=re.findall(r"(\d+): (\d+),",body)
norm_old='\n'.join('%d:%d'%(int(k),int(v)) for k,v in sorted(((int(a),int(b)) for a,b in pairs_old)))
assert hashlib.sha256(norm_old.encode()).hexdigest()==oldsha, 'old sha mismatch'
src2=src2.replace(oldsha,newsha,1)
assert newsha!=oldsha
with open(CD,'w',encoding='utf-8',newline='') as f: f.write(src2)
chk=open(CD,encoding='utf-8',newline='').read()
assert chk==src2
print('C16 节数 246 -> 247，新增 255: %d'%newfloor)
print('C16_FLOORS_SHA256 %s -> %s'%(oldsha[:16],newsha[:16]))
print('check_disc bytes %d -> %d'%(len(src.encode()),len(src2.encode())))
