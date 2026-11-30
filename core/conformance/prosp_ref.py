"""RELAY v1.0.1 PROSP reference (subset) used only to verify prosp-bytes.json.
Not a RELAY implementation: it covers CONST/AND/OR/NOT/THRESHOLD/BLOCK, comparisons,
PRESENT, FRESH, AUTH_SOURCE and COVERED (no coverage attestations in the vector)."""
import hashlib
from fractions import Fraction
S=lambda b:hashlib.sha256(b).digest()
F,T,U,C,ST,UN,IV=0,1,2,3,4,5,6
def _head(m,n):
    if n<24:return bytes([(m<<5)|n])
    for ai,sz in((24,1),(25,2),(26,4),(27,8)):
        if n<256**sz:return bytes([(m<<5)|ai])+n.to_bytes(sz,'big')
def enc(v):
    if v is None:return b'\xf6'
    if v is True:return b'\xf5'
    if v is False:return b'\xf4'
    if isinstance(v,int):return _head(0,v) if v>=0 else _head(1,-1-v)
    if isinstance(v,bytes):return _head(2,len(v))+v
    if isinstance(v,str):b=v.encode();return _head(3,len(b))+b
    if isinstance(v,list):return _head(4,len(v))+b''.join(map(enc,v))
    if isinstance(v,dict):
        it=sorted((enc(k),enc(x)) for k,x in v.items());return _head(5,len(it))+b''.join(a+b for a,b in it)
    raise TypeError(v)
def dec(b):
    def rd(i,d=0):
        if d>24:raise ValueError('depth')
        ib=b[i];m=ib>>5;ai=ib&31;i+=1
        if ai<24:n=ai
        elif ai<28:
            sz=1<<(ai-24);n=int.from_bytes(b[i:i+sz],'big');i+=sz
            if n<{24:24,25:256,26:65536,27:2**32}[ai]:raise ValueError('non-shortest')
        else:raise ValueError('indef')
        if m==0:return n,i
        if m==1:return -1-n,i
        if m==2:x=b[i:i+n];return x,i+n
        if m==3:return b[i:i+n].decode(),i+n
        if m==4:
            a=[]
            for _ in range(n):v,i=rd(i,d+1);a.append(v)
            return a,i
        if m==5:
            o={}
            for _ in range(n):
                k,i=rd(i,d+1);v,i=rd(i,d+1)
                if k in o:raise ValueError('dup')
                o[k]=v
            return o,i
        if m==7 and ai in(20,21,22):return {20:False,21:True,22:None}[ai],i
        raise ValueError('type')
    v,i=rd(0)
    if i!=len(b) or enc(v)!=b:raise ValueError('not canonical')
    return v
def node_id(op,args):return S(enc([op]+list(args)))[:16]
def mk(op,*args):return [op,node_id(op,args)]+list(args)
def const(v):return mk(0,v)
OBLIGATION={4,5,6,7,8,9,11,12,13,14}
def combine(vals,order):
    for o in order:
        if o in vals:return o
AND=lambda v:combine(v,[IV,C,UN,F,ST,U,T]);OR=lambda v:combine(v,[IV,C,UN,T,ST,U,F])
def val_num(t):return Fraction(t[1][0])*Fraction(10)**t[1][1] if t[0]==2 else t[1]
class Ctx:
    def __init__(s,scope,eval_epoch,time_conf,source_rules,roles,atoms,invalidated=(),known=()):
        s.scope=scope;s.ee=eval_epoch;s.tc=time_conf;s.rules=source_rules;s.roles=roles
        s.atoms=atoms;s.inv=set(invalidated);s.known=set(known)
    def admissible(s,aid):
        a=s.atoms[aid]
        if aid in s.inv:return False
        ents=s.scope[1]
        if ents and a['entity'] not in ents:return False
        if a['unit']>255:return False
        ok=False
        for pred,role in s.rules:
            if pred==a['pred'] and s.roles.get(a['source'],0)&role==role:ok=True
        if not ok:return False
        for d in list(a['deps'])+[a['authctx']]:
            if d in s.inv or (d not in s.known and d not in s.atoms):return False
        return True
    def resolve(s,sel):
        best={}
        for aid in sorted(s.atoms):
            a=s.atoms[aid]
            if a['entity']!=sel[0] or a['pred']!=sel[1] or not s.admissible(aid):continue
            cur=best.get(a['source'])
            if cur is None or a['seq']>s.atoms[cur]['seq']:best[a['source']]=aid
            elif a['seq']==s.atoms[cur]['seq'] and aid!=cur:return 'CONFLICT',[]
        if not best:return 'NONE',[]
        vals={enc([s.atoms[x]['value'],s.atoms[x]['unit']]) for x in best.values()}
        if len(vals)>1:return 'CONFLICT',list(best.values())
        return 'OK',[best[k] for k in sorted(best)]
def selector(m):return (m[0],m[1])
def term(ctx,t):
    if len(t)==1:
        st,ids=ctx.resolve(selector(t[0]))
        if st!='OK':return st,None
        a=ctx.atoms[ids[0]];return 'OK',(a['value'],a['unit'])
    return 'OK',(t[0],t[1])
def ev(ctx,e):
    """returns (value, residual_expr, satisfied_ids)"""
    op,nid=e[0],e[1];args=e[2:]
    if op==0:return args[0],e,[]
    if op in(1,2,10,3,15):
        kids=args[1:] if op==10 else args
        rs=[ev(ctx,k) for k in kids];vals=[r[0] for r in rs]
        if op==1:v=AND(vals)
        elif op==2:v=OR(vals)
        elif op==3:v={T:F,F:T}.get(vals[0],vals[0])
        elif op==15:v={T:F,F:T}.get(vals[0],vals[0])
        else:
            k=args[0];n=len(vals)
            v=next((x for x in(IV,C,UN) if x in vals),None)
            if v is None:
                v=IV if not 1<=k<=n else T if vals.count(T)>=k else F if vals.count(F)>n-k else ST if ST in vals else U
        res=[op,nid]+([args[0]] if op==10 else [])+[r[1] for r in rs]
        return v,res,[x for r in rs for x in r[2]]
    # obligations
    if op in(4,5,6,7,8,9):
        ls,l=term(ctx,args[0]);rs_,r=term(ctx,args[1])
        if ls=='OK' and rs_=='OK':
            if l[0][0]!=r[0][0] or l[1]!=r[1]:v=IV
            else:
                a,b=val_num(l[0]),val_num(r[0])
                v=T if {4:a==b,5:a!=b,6:a<b,7:a<=b,8:a>b,9:a>=b}[op] else F
        elif 'CONFLICT' in(ls,rs_):v=C
        else:v=U
    elif op==11:
        st,ids=ctx.resolve(selector(args[0]));v={'OK':T,'CONFLICT':C,'NONE':U}[st]
    elif op==12:
        st,ids=ctx.resolve(selector(args[0]))
        if st!='OK':v={'CONFLICT':C,'NONE':U}[st]
        else:
            maxage,kind,minc=args[1],args[2],args[3]
            obs=max((ctx.atoms[i]['obs'] for i in ids),key=lambda o:o[1])
            if obs[0]!=kind or ctx.ee[0]!=kind or ctx.tc<minc:v=U
            else:
                amin=(ctx.ee[1]-ctx.ee[2])-(obs[1]+obs[2]);amax=(ctx.ee[1]+ctx.ee[2])-(obs[1]-obs[2])
                v=IV if amax<0 else U if amin<0 else T if amax<=maxage else ST if amin>maxage else U
    elif op==13:
        st,ids=ctx.resolve(selector(args[0]))
        if st=='NONE':v=U
        else:v=T if all(ctx.roles.get(ctx.atoms[i]['source'],0)&args[1]==args[1] for i in ids) else F
    elif op==14:v=U
    if v in(T,F):return v,const(v),([nid] if v==T else [])
    return v,e,[]
def non_const_ids(e):
    out=[]
    if e[0]!=0:
        out.append(e[1])
        kids=e[3:] if e[0]==10 else e[2:]
        if e[0] in(1,2,3,10,15):
            for k in kids:out+=non_const_ids(k)
    return out
def find(e,nid):
    if e[1]==nid:return e
    if e[0] in(1,2,3,10,15):
        for k in (e[3:] if e[0]==10 else e[2:]):
            r=find(k,nid)
            if r:return r
def replace_outer(resid,nid,new):
    if resid[1]==nid:return new,True
    if resid[0] in(1,2,3,10,15):
        pre=resid[:3] if resid[0]==10 else resid[:2];kids=resid[3:] if resid[0]==10 else resid[2:]
        out=[];done=False
        for k in kids:
            nk,d=replace_outer(k,nid,new);out.append(nk);done|=d
        return pre+out,done
    return resid,False
def verify_reduction(contract_expr,parent_resid,named,ctx):
    r=parent_resid
    for nid in named:
        sub=find(contract_expr,nid)
        if sub is None or sub[0]==0:raise ValueError('bad node')
        v,_,_=ev(ctx,sub)
        if v not in(T,F):raise ValueError('not decided')
        r,done=replace_outer(r,nid,const(v))
        if not done:raise ValueError('absent')
    return r
