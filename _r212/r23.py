# -*- coding: utf-8 -*-
"""符号库 + vs6class 域切片：辅助语义定名（不作为唯一证据）"""
import json,sys
d=json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))
print('source',d.get('source'),'ib',hex(d.get('image_base',0)),'text_sha',d.get('text_sha256','')[:16])
cl=d['classes']; print('classes type',type(cl),'n',len(cl))
ks=list(cl)[:3] if isinstance(cl,dict) else None
print('sample keys',ks)
