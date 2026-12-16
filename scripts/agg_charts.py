import pandas as pd, numpy as np, json
out={}
CELL_HA=(111320/12000)*(110574/12000)/1e4  # approx at equator, ha per grid cell
q=np.linspace(0,1,41)
R={}
for s in ['ro','to','es','synth']:
    d=pd.read_csv(f'rq1_{s}.csv'); r={}
    lat={'ro':-10.47,'to':-12.47,'es':-20.47,'synth':-11}[s]; ch=CELL_HA*np.cos(np.radians(lat))
    for c in ['ha','v','rows','cells','words','max_runs','max_cross','sum_r']:
        r['q_'+c]=[float(x) for x in d[c].quantile(q)]
    fl=d[d.k>0]; ok=d[d.k==0]
    r['frac_q']=[float(x) for x in (fl.k/fl.cells).quantile(q)]
    r['kha_q']=[float(x) for x in (fl.k*ch).quantile(q)]
    # misses
    vm=fl[fl.vertex_k==0]; cm=fl[fl.centroid_k==0]; bf=ok[ok.bbox_k>0]
    r['miss_ha']={'vertex':float((vm.k*ch).sum()),'centroid':float((cm.k*ch).sum()),'flagged':float((fl.k*ch).sum())}
    r['vm_kha_q']=[float(x) for x in (vm.k*ch).quantile(q)] if len(vm) else []
    r['cm_kha_q']=[float(x) for x in (cm.k*ch).quantile(q)] if len(cm) else []
    # loss policy
    fl2=d[d.kL>0]; ok2=d[d.kL==0]
    r['loss']={'n':int(len(fl2)),'vertex':int((fl2.vertex_kL==0).sum()),'centroid':int((fl2.centroid_kL==0).sum()),'bbox':int((ok2.bbox_kL>0).sum()),'nok':int(len(ok2))}
    # by area bin (quintiles of ha over all plots)
    bins=[0,1,5,20,100,1e9]; lab=['<1','1-5','5-20','20-100','>100']
    d['bin']=pd.cut(d.ha,bins,labels=lab)
    bb={}
    for b in lab:
        x=d[d.bin==b]; f=x[x.k>0]; o=x[x.k==0]
        bb[b]={'n':int(len(x)),'flag':int(len(f)),'vm':float((f.vertex_k==0).mean()) if len(f) else None,
               'cm':float((f.centroid_k==0).mean()) if len(f) else None,'bf':float((o.bbox_k>0).mean()) if len(o) else None}
    r['bins']=bb
    # per class medians
    cc={}
    for c,x in d.groupby('class'):
        cc[int(c)]={'n':int(len(x)),'cells':float(x.cells.median()),'words':float(x.words.median()),'rows':float(x.rows.median())}
    r['cls']=cc
    R[s]=r
out['rq1']=R
# RQ2
a=pd.read_csv('rq2_es.csv'); b=pd.read_csv('rq2_es_gml.csv')
a=a[a.device=='D1']; d=pd.concat([a,b])
d['cl']=d['class'].map(lambda s:int(s[5:]) if s.startswith('class') else {16:0,32:1,64:2,128:3,256:4}.get(int(s.split('-')[0][1:]),-1))
P={}
for (dev,bk,cl),x in d[d.stage=='prove'].groupby(['device','backend','cl']):
    x=x.drop_duplicates('plot',keep='last')
    t=x.ms/1000
    P[f'{dev}|{bk}|{cl}']={'n':int(len(x)),'min':float(t.min()),'q1':float(t.quantile(.25)),'med':float(t.median()),'q3':float(t.quantile(.75)),'max':float(t.max()),
       'rss':float(x.peak_rss_mb.median()/1000),'rssmax':float(x.peak_rss_mb.max()/1000),'pass':int((x['pass']==1).sum()),'N':int(x.constraints.iloc[0])}
L={}
for (dev,bk,cl),x in d[d.stage=='load'].groupby(['device','backend','cl']):
    L[f'{dev}|{bk}|{cl}']={'s':float(x.ms.iloc[-1]/1000),'rss':float(x.peak_rss_mb.iloc[-1]/1000)}
out['rq2']={'prove':P,'load':L}
# RQ4 latency
l=pd.read_csv('rq4_latency_r5.csv'); l=l.drop_duplicates()
t0=l.submit_ms.min()
LT={}
for k,x in l.groupby('kind'):
    LT[k]={'end_q':[float(v) for v in x.endorse_ms.quantile(q)],'com_q':[float(v) for v in x.commit_ms.quantile(q)]}
l['t']=((l.submit_ms-t0)/1000//10).astype(int)
ts=[]
for t,x in l.groupby('t'):
    ts.append({'t':int(t)*10,'n':int(len(x)),'h':int((x.kind=='harvest').sum()),'lot':int((x.kind=='lot').sum()),'com_med':float(x.commit_ms.median()),'com_p95':float(x.commit_ms.quantile(.95))})
blk=l.groupby('block').size()
out['rq4']={'lat':LT,'ts':ts,'blk_q':[float(v) for v in blk.quantile(q)],'nblk':int(len(blk))}
e=pd.read_csv('rq4_epochs_r5.csv')
out['rq4']['leaf']=[{'ms':float(r.ms),'rss':float(r.peak_rss_mb)} for r in e[e.stage=='batch-leaf'].itertuples()]
ep=[]; cur=None
for r in e.itertuples():
    if r.stage=='replay': cur={'rec':int(r.extra.split()[0].split('=')[1]),'fl':int(r.extra.split()[1].split('=')[1])}; ep.append(cur)
    elif r.stage in('batch-all','aggregate','wrap'): cur[r.stage]=float(r.ms/1000); cur[r.stage+'_rss']=float(r.peak_rss_mb/1000)
out['rq4']['epochs']=ep
par={}
for f in ['P1_m1','P1_m2','P1_m4','P2_m1','P2_m2']:
    x=pd.read_csv(f'rq4par/{f}.csv'); y={}
    for st in ['batch-leaf','aggregate','wrap']:
        z=x[x.stage==st]; y[st]={'med':float(z.ms.median()/1000),'rss':float(z.peak_rss_mb.max()/1000)}
    par[f]=y
out['rq4']['par']=par
json.dump(out,open('charts2.json','w'))
print(json.dumps(out)[:1500])
