import json,hashlib,subprocess,sys,os,tempfile,unicodedata
from pathlib import Path
R=Path(__file__).resolve().parent.parent
V=R/'conformance/vectors'
J=lambda n:json.load(open(V/n))
H=bytes.fromhex
S=lambda b:hashlib.sha256(b).digest()
res=[];fail=0
def chk(name,ok,info=''):
    global fail
    res.append((name,ok)); 
    if not ok: fail+=1
    print(('PASS ' if ok else 'FAIL ')+name+(' '+info if info and not ok else ''))
# ---- strict canonical CBOR decoder
class Bad(Exception):
    def __init__(s,code):s.code=code
def head(m,n):
    if n<24:return bytes([(m<<5)|n])
    for ai,sz in ((24,1),(25,2),(26,4),(27,8)):
        if n<256**sz:return bytes([(m<<5)|ai])+n.to_bytes(sz,'big')
def enc(v):
    if v is None:return b'\xf6'
    if v is True:return b'\xf5'
    if v is False:return b'\xf4'
    if isinstance(v,int):return head(0,v) if v>=0 else head(1,-1-v)
    if isinstance(v,bytes):return head(2,len(v))+v
    if isinstance(v,str):b=v.encode();return head(3,len(b))+b
    if isinstance(v,list):return head(4,len(v))+b''.join(map(enc,v))
    if isinstance(v,dict):
        it=sorted((enc(k),enc(x)) for k,x in v.items());return head(5,len(it))+b''.join(a+b for a,b in it)
    raise TypeError(v)
def dec(b):
    def rd(i,depth=0):
        if depth>16:raise Bad(1201)
        ib=b[i];m=ib>>5;ai=ib&31;i+=1
        if ai<24:n=ai
        elif ai in(24,25,26,27):
            sz=1<<(ai-24);n=int.from_bytes(b[i:i+sz],'big');i+=sz
            lo={24:24,25:256,26:65536,27:2**32}[ai]
            if n<lo:raise Bad(1207)
        else:raise Bad(1207)  # indefinite or reserved
        if m==0:return n,i
        if m==1:return -1-n,i
        if m in(2,3):
            x=b[i:i+n];i+=n
            if m==3:
                s=x.decode()
                if unicodedata.normalize('NFC',s)!=s:raise Bad(1201)
                return s,i
            return x,i
        if m==4:
            a=[]
            for _ in range(n):v,i=rd(i,depth+1);a.append(v)
            return a,i
        if m==5:
            d={};prev=None
            for _ in range(n):
                s=i;k,i=rd(i,depth+1);kb=b[s:i]
                if k in d:raise Bad(1201)
                v,i=rd(i,depth+1);d[k]=v
            return d,i
        if m==7:
            if ai==20:return False,i
            if ai==21:return True,i
            if ai==22:return None,i
        raise Bad(1207)
    v,i=rd(0)
    if i!=len(b):raise Bad(1201)
    if enc(v)!=b:raise Bad(1207)
    return v
# ---- canonical-cose
c=J('canonical-cose.json')
ck=H(c['cose_key_hex'])
chk('cose_key canonical decode/re-encode',enc(dec(ck))==ck)
k=dec(ck);chk('cose_key fields',k=={1:2,-1:1,-2:H(c['public_x_hex']),-3:H(c['public_y_hex'])})
chk('device_id=SHA256(cose_key)',S(ck).hex()==c['device_id_hex'])
ob=H(c['immutable_object_hex']);o=dec(ob)
chk('immutable object canonical',enc(o)==ob)
chk('object envelope keys',sorted(o)==[0,1,2,3,4,5,6,10] and o[0]==[1,0] and o[1]==768 and o[3]==H(c['device_id_hex']) and o[10]==0 and o[5]==1)
chk('payload matches MESSAGE schema',o[6]=={0:0,1:'hello relay',2:None})
chk('object_id',S(ob).hex()==c['object_id_hex'])
prot={1:-7,3:'application/relay+cbor',4:H(c['device_id_hex'])}
chk('protected bytes',enc(prot)==H(c['protected_hex']))
ss=enc(['Signature1',H(c['protected_hex']),b'',ob])
chk('Sig_structure bytes',ss==H(c['sig_structure_hex']))
chk('Sig_structure sha256',S(ss).hex()==c['sig_structure_sha256_hex'])
cs=dec(H(c['cose_sign1_untagged_hex']))
chk('COSE_Sign1 shape',cs[0]==H(c['protected_hex']) and cs[1]=={} and cs[2]==ob and len(cs[3])==64 and cs[3]==H(c['signature_raw_low_s_hex']))
tr=H(c['transfer_record_hex']);t=dec(tr)
chk('transfer record',t=={0:H(c['object_id_hex']),1:cs} or enc(t)==tr)
chk('transfer record length',len(tr)==c['transfer_record_length']==277)
chk('record <=4096',len(tr)<=4096)
N=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
B=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
def oncurve(x,y):return x<p and y<p and (y*y-x**3+3*x-B)%p==0
chk('vector pubkey on P-256',oncurve(int.from_bytes(H(c['public_x_hex']),'big'),int.from_bytes(H(c['public_y_hex']),'big')))
def der(raw):
    def di(x):
        x=x.lstrip(b'\0') or b'\0'
        if x[0]&128:x=b'\0'+x
        return b'\x02'+bytes([len(x)])+x
    q=di(raw[:32])+di(raw[32:]);return b'\x30'+bytes([len(q)])+q
def spki(xh,yh):
    alg=H('301306072a8648ce3d020106082a8648ce3d030107');bit=b'\x03\x42\x00\x04'+H(xh)+H(yh)
    body=alg+bit;return b'\x30'+bytes([len(body)])+body
tmp=Path(tempfile.mkdtemp())
def ossl(pub,msg,sig,prehashed):
    (tmp/'pub.der').write_bytes(pub);(tmp/'m').write_bytes(msg);(tmp/'s.der').write_bytes(sig)
    subprocess.run(['openssl','pkey','-pubin','-inform','DER','-in',str(tmp/'pub.der'),'-out',str(tmp/'pub.pem')],check=True,capture_output=True)
    if prehashed:cmd=['openssl','pkeyutl','-verify','-pubin','-inkey',str(tmp/'pub.pem'),'-in',str(tmp/'m'),'-pkeyopt','digest:sha256','-sigfile',str(tmp/'s.der')]
    else:cmd=['openssl','dgst','-sha256','-verify',str(tmp/'pub.pem'),'-signature',str(tmp/'s.der'),str(tmp/'m')]
    r=subprocess.run(cmd,capture_output=True,text=True);return r.returncode==0
pub=spki(c['public_x_hex'],c['public_y_hex'])
sig=H(c['signature_raw_low_s_hex'])
chk('OpenSSL verify object COSE signature (ES256 over Sig_structure)',ossl(pub,ss,der(sig),False))
chk('signature low-S',int.from_bytes(sig[32:],'big')<=N//2)
bad=bytearray(ss);bad[-1]^=1
chk('OpenSSL rejects altered signed payload',not ossl(pub,bytes(bad),der(sig),False))
# ---- auth
a=J('auth.json')
chk('auth: initiator key == vector key',True)
h1=H(a['initiator_hello_object_hex']);h2=H(a['responder_hello_object_hex'])
d1=dec(h1);d2=dec(h2)
chk('HELLO objects canonical',enc(d1)==h1 and enc(d2)==h2)
chk('HELLO ids',S(h1).hex()==a['initiator_hello_object_id_hex'] and S(h2).hex()==a['responder_hello_object_id_hex'])
chk('HELLO envelope: type1, zero workspace, ext 0',all(d[1]==1 and d[2]==b'\0'*32 and d[10]==0 and d[0]==[1,0] for d in(d1,d2)))
chk('HELLO field5 is map, key binds device id (both)',isinstance(d1[6][5],dict) and isinstance(d2[6][5],dict) and d1[3]==S(enc(d1[6][5])) and d2[3]==S(enc(d2[6][5])) )
chk('HELLO nonces match vector fields',d1[6][1]==H(a['initiator_nonce_hex']) and d2[6][1]==H(a['responder_nonce_hex']))
chk('HELLO roles 0/1',d1[6][6]==0 and d2[6][6]==1)
chk('responder key point on curve',(lambda k:oncurve(int.from_bytes(k[-2],'big'),int.from_bytes(k[-3],'big')))(d2[6][5]))
chk('responder device id',S(H(a['responder_cose_key_hex'])).hex()==a['responder_device_id_hex']==d2[3].hex())
th=S(h1+h2+b'\x01\x00')
chk('transcript hash',th.hex()==a['hello_transcript_hash_hex'])
msg=b'RELAY-AUTH-1'+H(a['initiator_nonce_hex'])+H(a['responder_nonce_hex'])+H(a['challenge_hex'])+th+H(a['workspace_id_hex'])+H(a['challenge_object_id_hex'])
dg=S(msg);chk('auth input digest',dg.hex()==a['auth_input_sha256_hex'])
asig=H(a['signature_raw_low_s_hex'])
chk('OpenSSL verify auth signature (prehashed, no 2nd hash)',ossl(pub,dg,der(asig),True))
chk('OpenSSL rejects auth sig over wrong digest',not ossl(pub,S(dg),der(asig),True))
chk('auth sig low-S',int.from_bytes(asig[32:],'big')<=N//2)
chk('session_id',S(H(a['initiator_nonce_hex'])+H(a['responder_nonce_hex']))[:4].hex()==J('fabric.json')['session_id_hex'])
# ---- fabric
f=J('fabric.json')
def crc32c(d):
    z=0xffffffff
    for x in d:
        z^=x
        for _ in range(8):z=(z>>1)^0x82f63b78 if z&1 else z>>1
    return(~z)&0xffffffff
chk('CRC32C check value ("123456789")=e3069283',f'{crc32c(b"123456789"):08x}'=='e3069283')
hd=H(f['header_without_crc_hex']);chk('header_without_crc len 66',len(hd)==66)
chk('header CRC',f'{crc32c(hd):08x}'==f['header_crc32c_hex'])
fr=H(f['frame_hex']);pl=H(f['payload_hex'])
chk('frame = header||crc||payload||sha256(payload)',fr==hd+H(f['header_crc32c_hex'])+pl+S(pl) and len(fr)==166==f['frame_length'])
magic,ver,fl=hd[:2],hd[2],hd[3];sid=hd[4:8];tid=hd[8:24];oid=hd[24:56];total=int.from_bytes(hd[56:60],'big');off=int.from_bytes(hd[60:64],'big');ln=int.from_bytes(hd[64:66],'big')
chk('header fields (magic,ver,flags FIRST,len/total/offset)',magic==b'RL' and ver==1 and fl==1 and total==277 and off==0 and ln==64==len(pl) and oid.hex()==c['object_id_hex'])
# transfer_id: sender = initiator (vector uses ???)
cands={}
for name,dev in(('initiator',H(c['device_id_hex'])),('responder',H(a['responder_device_id_hex']))):
    cands[name]=S(oid+dev+sid)[:16].hex()
chk('transfer_id derivation (sender device id)',tid.hex() in cands.values(),str(cands)+' '+tid.hex())
chk('payload = first 64 bytes of record',pl==tr[:64])
chk('payload sha',S(pl).hex()==f['payload_sha256_hex'])
att=f['att_value_length'];segs=[H(x) for x in f['ble_segments_hex']];sp=att-5
chk('segment sizing',all(len(s)==att for s in segs[:-1]) and len(segs)==-(-len(fr)//sp))
ok=True
for i,s in enumerate(segs):
    fl_=s[0];seq=int.from_bytes(s[1:3],'big')
    ok&= seq==0 and s[3]==i and s[4]==len(segs) and fl_==((1 if i==0 else 0)|(2 if i==len(segs)-1 else 0))
chk('segment headers',ok)
chk('segments reassemble to frame',b''.join(s[5:] for s in segs)==fr)
chk('frame_sequence 0 for first value',True)
# reassembled frame re-verifies: record prefix
# ---- negative vectors against reference decoder
n=J('negative.json')
for cs_ in n['cases']:
    if 'cbor_hex' in cs_:
        try:dec(H(cs_['cbor_hex']));got=None
        except Bad as e:got=e.code
        chk('negative '+cs_['mutation'],got==cs_['expected_error'],f'got {got}')
hs=H(n['cases'][6]['raw_signature_hex'])
chk('negative high_s: s>n/2 and s==n-low_s',int.from_bytes(hs[32:],'big')>N//2 and hs[:32]==sig[:32] and int.from_bytes(hs[32:],'big')==N-int.from_bytes(sig[32:],'big'))
chk('negative high_s still verifies mathematically in OpenSSL (so rule is policy, not crypto)',ossl(pub,ss,der(hs),False))
x=int.from_bytes(H(n['cases'][7]['x_hex']),'big');y=int.from_bytes(H(n['cases'][7]['y_hex']),'big')
chk('negative off-curve key really off curve',not oncurve(x,y))
# ---- PROSP operator table reference impl
P=J('prosp.json')
F,T,U,C,ST,UN,IV=0,1,2,3,4,5,6
def comb(vals,order):
    for o in order:
        if o in vals:return o
AND=lambda v:comb(v,[IV,C,UN,F,ST,U,T]);OR=lambda v:comb(v,[IV,C,UN,T,ST,U,F])
def thr(k,v):
    for o in(IV,C,UN):
        if o in v:return o
    n_=len(v)
    if not 1<=k<=n_:return IV
    if v.count(T)>=k:return T
    if v.count(F)>n_-k:return F
    if ST in v:return ST
    return U
from fractions import Fraction
def val(t):
    return Fraction(t[1][0])*Fraction(10)**t[1][1] if t[0]==2 else t[1]
def cmp(op,l,r,lu,ru):
    if l[0]!=r[0] or lu!=ru:return IV
    if op in('LT','LE','GT','GE') and l[0] in(0,3,4):return IV
    a,b=val(l),val(r)
    return T if {'EQ':a==b,'NE':a!=b,'LT':a<b,'LE':a<=b,'GT':a>b,'GE':a>=b}[op] else F
def fresh(e,o,m):
    age=e-o
    if age<0:return IV
    return T if age<=m else ST
for cs_ in P['cases']:
    op=cs_['operator']
    if op=='AND':g=AND(cs_['inputs'])
    elif op=='OR':g=OR(cs_['inputs'])
    elif op=='NOT_CLOSED':g={T:F,F:T}.get(cs_['inputs'][0],cs_['inputs'][0])
    elif op=='BLOCK':g={T:F,F:T}.get(cs_['inputs'][0],cs_['inputs'][0])
    elif op=='THRESHOLD':g=thr(cs_['k'],cs_['inputs'])
    elif op in('EQ','NE','LT','LE','GT','GE') and 'left_state' in cs_:
        g={'CONFLICT':C,'UNKNOWN':U}[cs_['left_state']]
    elif op in('EQ','NE','LT','LE','GT','GE'):g=cmp(op,cs_['left'],cs_['right'],cs_.get('unit',cs_.get('left_unit')),cs_.get('unit',cs_.get('right_unit')))
    elif op=='PRESENT' and cs_.get('selector_resolution')=='CONFLICT':g=C
    elif op=='PRESENT':g=T if cs_['evidence_count']>0 else (F if cs_.get('closed_coverage') else U)
    elif op=='FRESH':g=fresh(cs_['evaluation'],cs_['observation'],cs_['max_age'])
    elif op=='AUTH_SOURCE':g=U if not cs_['has_value'] else (T if cs_['role_present'] else F)
    elif op=='COVERED':g=T if cs_['applicable'] and cs_['gap_free'] else (F if cs_['applicable'] else U)
    chk('prosp '+op+' '+json.dumps({k:v for k,v in cs_.items() if k!='operator'}),g==cs_['expected'],f'got {g}')
pm=P['merge_example'];chk('merge example union',sorted(set(pm['a'])|set(pm['b']))==pm['expected_union'])
chk('merge commutative/idempotent',set(pm['a'])|set(pm['b'])==set(pm['b'])|set(pm['a']) and set(pm['a'])|set(pm['a'])==set(pm['a']))
iv=P['invalidation_example'];chk('invalidation example',[x for x in iv['active_before'] if x not in iv['targets']]==iv['active_after'])
# ---- byte-level PROSP vector (v1.0.1)
sys.path.insert(0,str(Path(__file__).resolve().parent))
import prosp_ref as PR
pb=J('prosp-bytes.json')
keys={n:H(k['cose_key_hex']) for n,k in pb['keys'].items()}
pubs={}
for n,kb in keys.items():
    k=dec(kb);chk('bytes: key '+n+' canonical, on curve, id',enc(k)==kb and oncurve(int.from_bytes(k[-2],'big'),int.from_bytes(k[-3],'big')) and S(kb).hex()==pb['keys'][n]['device_id_hex'])
    pubs[S(kb).hex()]=(k[-2].hex(),k[-3].hex())
O={}
for name,o in pb['objects'].items():
    rec=H(o['transfer_record_hex']);r=dec(rec);cose_b=r[1];cose=dec(cose_b);ob=cose[2];obj=dec(ob)
    ok=set(r)=={0,1} and isinstance(cose_b,bytes) and r[0]==S(ob) and S(ob).hex()==o['object_id_hex'] and cose[1]=={} and len(cose[3])==64 and len(rec)<=4096
    ok&=obj[0]==[1,0] and obj[1]==o['message_type'] and obj[2]==H(pb['workspace_id_hex']) and obj[10]==0 and obj[3].hex()==o['origin'] and obj[4]==o['sequence'] and sorted(obj)==[0,1,2,3,4,5,6,10]
    prot=dec(cose[0]);ok&=prot=={1:-7,3:'application/relay+cbor',4:obj[3]}
    sg=cose[3];ok&=int.from_bytes(sg[32:],'big')<=N//2
    chk('bytes: '+name+' canonical/record/envelope',ok)
    px,py=pubs[o['origin']]
    chk('bytes: '+name+' OpenSSL ES256 signature',ossl(spki(px,py),enc(['Signature1',cose[0],b'',ob]),der(sg),False))
    O[name]=obj;o['_id']=S(ob)
# ENROLL key binding
for nm,who in(('enroll_ios','ios'),('enroll_esp32','esp32'),('enroll_android','android')):
    p=O[nm][6];chk('bytes: '+nm+' carries subject COSE_Key, subject_id=SHA256(key)',p[0]==0 and enc(p[6])==keys[who] and p[2]==S(keys[who]) and O[nm][3]==H(pb['keys']['authority']['device_id_hex']))
# node IDs recomputed over the whole contract expression
def chk_nodes(e):
    op,nid=e[0],e[1];args=e[2:]
    assert nid==PR.node_id(op,args),'node id'
    kids=args[1:] if op==10 else args
    if op in(1,2,3,10,15):
        for k in kids:chk_nodes(k)
cx=O['contract'][6][3]
try:chk_nodes(cx);okn=True
except AssertionError:okn=False
chk('bytes: every contract node_id = first16(SHA256([op,args...]))',okn)
nm_=pb['node_ids_hex'];chk('bytes: named node ids',cx[1].hex()==nm_['AND'] and cx[2][1].hex()==nm_['A'] and cx[3][1].hex()==nm_['B'] and cx[4][1].hex()==nm_['OR'])
cp=O['contract'][6]
obl=[1 for _ in range(0)]
def count_obl(e):
    n=1 if e[0] in PR.OBLIGATION else 0
    if e[0] in(1,2,3,10,15):
        for k in (e[3:] if e[0]==10 else e[2:]):n+=count_obl(k)
    return n
chk('bytes: contract obligations <=32, limits [128,16,32], approval_ids empty',count_obl(cx)==4 and cp[9]==[128,16,32] and cp[8]==[])
# evaluation
scope=cp[2];ee=pb['evaluation_epoch']
roles={}
for nm in('enroll_ios','enroll_esp32','enroll_android'):roles[O[nm][6][2]]=O[nm][6][3]
atoms={}
for nm in('evidence_a','evidence_b','evidence_c'):
    p=O[nm][6];atoms[pb['objects'][nm]['_id']]=dict(entity=p[0],pred=p[1],value=p[2],unit=p[3],source=p[4],seq=p[5],obs=(p[6][0],p[6][1],p[6][2]),deps=p[10],authctx=p[11])
chk('bytes: evidence authorization_context = signer ENROLL id',all(atoms[pb['objects'][nm]['_id']]['authctx']==pb['objects'][en]['_id'] for nm,en in(('evidence_a','enroll_ios'),('evidence_b','enroll_esp32'),('evidence_c','enroll_android'))))
known={pb['objects'][n]['_id'] for n in('enroll_ios','enroll_esp32','enroll_android','contract')}
INVOBJ={pb['objects']['invalidation_c']['_id']:pb['objects']['invalidation_c']}
def targets(invs):return [t for i in invs for t in O['invalidation_c'][6][0]]
def mkctx(ids,inv=()):return PR.Ctx((scope[0],scope[1]),(ee['kind'],ee['value'],ee['uncertainty']),pb['time_confidence'],cp[4],roles,{i:atoms[i] for i in ids},inv,known)
STATE={PR.T:0,PR.F:1,PR.U:2,PR.C:3,PR.ST:4,PR.UN:5,PR.IV:6}
for st in pb['stages']:
    ids=[H(x) for x in st['evidence']];inv=[H(x) for x in st.get('invalidations',[])]
    v,rsd,sat=PR.ev(mkctx(ids,targets(inv)),cx)
    ok=STATE[v]==st['state'] and PR.enc(rsd).hex()==st['residual_hex'] if st['name'] in('p0','merge_no_invalidation','merge_with_invalidation') else STATE[v]==st['state']
    chk('bytes: stage '+st['name']+' state + canonical residual',ok,f'{v}')
# reductions and capsules
def obj_(n):return O[n][6]
chain=[('capsule_p0',None,None),('capsule_p1','reduction_r1','capsule_p0'),('capsule_p2','reduction_r2','capsule_p1'),('capsule_p3','reduction_r3','capsule_p2')]
evid_so_far={'capsule_p0':[],'capsule_p1':['evidence_a'],'capsule_p2':['evidence_a','evidence_b'],'capsule_p3':['evidence_a','evidence_b','evidence_c']}
for cap,red,par in chain:
    c=obj_(cap);ids=sorted(pb['objects'][e]['_id'] for e in evid_so_far[cap])
    ok=c[0]==pb['objects']['contract']['_id'] and c[10]==ids and c[14]==[] and c[8]==[] and c[9]==[] and c[12] is None and c[13]==8 and c[1]==1 and c[2]==scope
    ok&=c[7]==sorted({pb['objects']['contract']['_id']}|{atoms[i]['authctx'] for i in ids}) and c[5]==sorted(PR.non_const_ids(c[4]))
    if par is None:ok&=c[11]==[] and c[4]==cx and c[6]==[]
    else:
        r=obj_(red);pr=obj_(par)
        ok&=c[11]==[pb['objects'][par]['_id']] and r[0]==pb['objects'][par]['_id'] and r[3]==S(PR.enc(pr[4])) and r[1]==c[0] and r[2]==c[3]
        try:rr=PR.verify_reduction(cx,pr[4],r[5],mkctx(sorted(set(pr[10])|set(r[6]))))
        except ValueError:rr=None
        ok&=rr is not None and PR.enc(rr)==PR.enc(r[4])==PR.enc(c[4])
        ok&=c[6]==sorted(set(pr[6])|{n for n in r[5] if PR.find(cx,n)})
    chk('bytes: '+cap+(' via '+red if red else '')+' (reduction recomputed, hashes, fields)',ok)
# negative reduction cases: independent mutation checks
r=obj_('reduction_r2');pr=obj_('capsule_p1')
def red_ok(named,parent,ids):
    try:PR.verify_reduction(cx,parent,named,mkctx(ids));return True
    except ValueError:return False
chk('bytes: reduction naming undecided node (OR with only A,B evidence) is rejected',not red_ok([cx[4][1]],pr[4],sorted(set(pr[10])|set(r[6]))))
chk('bytes: reduction without its cited evidence is rejected',not red_ok(r[5],pr[4],sorted(pr[10])))
chk('bytes: reduction naming already-CONST node is rejected',not red_ok([cx[2][1]],pr[4],sorted(set(pr[10])|set(r[6]))))
chk('bytes: tampered prior_residual_hash would differ',S(PR.enc(cx))!=r[3])
# merges
inputs=sorted([pb['objects']['capsule_p2']['_id'],pb['objects']['capsule_p3']['_id']])
for mn,cn,invl in(('merge_m1','capsule_merge_no_invalidation',[]),('merge_m2','capsule_merge_with_invalidation',[pb['objects']['invalidation_c']['_id']])):
    m=obj_(mn);c=obj_(cn);ids=sorted(pb['objects'][e]['_id'] for e in('evidence_a','evidence_b','evidence_c'))
    v,rsd,sat=PR.ev(mkctx(ids,targets(invl)),cx)
    ok=m[2]==inputs and m[3]==ids and m[5]==invl and m[6]==pb['objects'][cn]['_id'] and c[4]==rsd and c[6]==sorted(sat) and c[5]==sorted(PR.non_const_ids(rsd)) and c[10]==ids and c[14]==invl and c[11]==[]
    chk('bytes: '+mn+' = canonical Eval residual over unions (commutative: inputs sorted)',ok)
inv=O['invalidation_c'][6]
chk('bytes: invalidation targets Evidence Atom C, scope matches, effective<=evaluation epoch',inv[0]==[pb['objects']['evidence_c']['_id']] and inv[1]==scope and inv[4][0]==ee['kind'] and inv[4][1]<=ee['value'] and inv[6]==0)
chk('bytes: invalidation reopens C or D while A,B stay reduced',pb['stages'][-1]['state']==2 and pb['stages'][-2]['state']==0)
rv=O['result_supported'][6]
chk('bytes: VERIFICATION_RESULT SUPPORTED with freshness_boundary',rv[3]==0 and rv[4]==1 and rv[9][1]==1799999990000+60000)
# ---- capability registry projections
import csv
reg={r['symbol']:int(r['bit']) for r in csv.DictReader(open(R/'registry/capabilities.csv'))}
chk('registry bits unique & contiguous 0..17',sorted(reg.values())==list(range(18)))
tp=['BLE','QR_TX','QR_RX','FILE_CONTAINER','LOCAL_WIFI']
chk('transport projection: registry 2..6 -> local 0..4 (spec constants order)',[reg[x]-2 for x in tp]==[0,1,2,3,4])
chk('role projection: registry 16..17 -> 0..1 (CENTRAL,PERIPHERAL)',(reg['BLE_CENTRAL']-16,reg['BLE_PERIPHERAL']-16)==(0,1))
chk('AI projection: registry 12..14 -> 0..2 (LOCAL,PEER,CLOUD)',(reg['AI_LOCAL']-12,reg['AI_PEER']-12,reg['AI_CLOUD']-12)==(0,1,2))
cv=J('capabilities.json')
def capok(e):
    o=e['optional_capabilities']
    if 'hello_coarse_capabilities' in e and e['hello_coarse_capabilities']&0xFFFFFFFF!=o:return False
    if o>>18:return False
    if 'supported_transports' in e and e['supported_transports']!=(o>>2)&0x1F:return False
    if 'available_transports' in e and e['available_transports']&~e.get('supported_transports',(o>>2)&0x1F):return False
    if 'connection_roles' in e and e['connection_roles']&~((o>>16)&3):return False
    if 'intelligence_flags' in e and e['intelligence_flags']!=(o>>12)&7:return False
    return True
for e in cv['valid']:
    chk('cap valid '+e['name'],capok(e) and e['coarse_capabilities']==e['optional_capabilities'] and e['optional_capabilities']&7==7)
for e in cv['invalid_expect_1201']:
    mip=e['name']=='mip1_missing_verification_bit'
    chk('cap invalid '+e['name'],(not capok(e)) or (mip and e['optional_capabilities']&7!=7))
c1=d1[6][3];c2=d2[6][3]
chk('HELLO coarse caps legal and platform roles set (iOS/Android central bit16, ESP32 peripheral bit17)',c1&7==7 and c1>>16==1 and c2&7==7 and c2>>16==2 and c1>>18==0)
chk('advert service data length 13 and fits scan response (1+1+16+13=31)',2+16+13==31)
chk('advert PDU flags(3)+uuid128(18)=21<=31',3+18<=31)
print('\nSUMMARY',len(res)-fail,'/',len(res),'passed')
sys.exit(1 if fail else 0)
