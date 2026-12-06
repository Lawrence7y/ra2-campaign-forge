import json,re,collections
d=json.load(open('_r264/m28.json'))
for nm in ('tan','atan'):
    ents=d[nm+'_ents']
    print('===',nm,len(ents))
    # split by shape length signature
    byshape=collections.Counter(e['shape'] for e in ents)
    for sh,c in byshape.most_common(3):
        print(' shape x%d : %s'%(c,sh[:150]))
    # for dominant shape take globals list
    main=[e for e in ents if byshape[e['shape']]==max(byshape.values())]
    print(' main n=',len(main))
    for e in main[:5]:
        print('   ',e['f'],e['globals'],'W',e['writes'])
    # deltas
    A=[int(e['globals'][0],16) for e in main]
    print('   first globals sorted?',A[:5],'deltas',[A[i+1]-A[i] for i in range(min(8,len(A)-1))])
    W=[int(e['writes'][0],16) for e in main if e['writes']]
    print('   write n',len(W),'min %08x max %08x'%(min(W),max(W)))
    Ws=sorted(W); print('   write deltas',[Ws[i+1]-Ws[i] for i in range(min(10,len(Ws)-1))])
