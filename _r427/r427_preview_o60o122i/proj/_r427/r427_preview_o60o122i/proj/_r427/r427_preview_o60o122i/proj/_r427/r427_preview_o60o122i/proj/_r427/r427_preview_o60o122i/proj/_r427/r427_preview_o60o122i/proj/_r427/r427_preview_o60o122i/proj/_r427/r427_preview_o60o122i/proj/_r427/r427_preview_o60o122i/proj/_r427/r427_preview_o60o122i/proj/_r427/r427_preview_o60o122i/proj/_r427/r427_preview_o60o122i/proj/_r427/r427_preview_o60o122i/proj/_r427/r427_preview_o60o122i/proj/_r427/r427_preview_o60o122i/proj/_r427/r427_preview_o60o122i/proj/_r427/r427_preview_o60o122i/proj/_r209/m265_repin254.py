# -*- coding: utf-8 -*-
"""R209S18 m265：C16 254 节 floor 9685->9684（末节变非末节的换行边界效应，显式重钉）"""
import os,hashlib,re
ROOT='/home/t628/projects/ra2-campaign-forge'
CD=os.path.join(ROOT,'lead','next_re_20261117_r14','check_disc.py')
BK=os.path.join(ROOT,'lead','R17_LEAD_BASELINE','check_disc.py.before_r209_s18_c16c.bak')
src=open(CD,encoding='utf-8',newline='').read()
with open(BK,'xb') as f: f.write(src.encode())
oldsha=re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]{64})'",src).group(1)
assert oldsha=='3cc0b5e8ca7539d8'+oldsha[16:], oldsha
src2=src.replace('    254: 9685,','    254: 9684,',1)
pairs=re.findall(r"(\d+): (\d+),",re.search(r"C16_FLOORS = \{(.*?)\n\}",src2,re.S).group(1))
assert len(pairs)==247
norm='\n'.join('%d:%d'%(int(a),int(b)) for a,b in sorted(((int(a),int(b)) for a,b in pairs)))
newsha=hashlib.sha256(norm.encode()).hexdigest()
src2=src2.replace(oldsha,newsha,1)
open(CD,'w',encoding='utf-8',newline='').write(src2)
assert open(CD,encoding='utf-8',newline='').read()==src2
print('254 floor 9685 -> 9684；C16_FLOORS_SHA256 %s -> %s'%(oldsha[:16],newsha[:16]))
