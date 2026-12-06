package org.relay.witness.mip

import org.relay.witness.*
import java.math.BigInteger
import java.math.BigDecimal

val obligations=setOf(4,5,6,7,8,9,11,12,13,14)
data class Expr(val op:Int,val id:String,val args:List<Any?>) {
    val children:List<Expr> get()=if(op in setOf(1,2,3,10,15))(if(op==10)args.drop(1) else args).map {parse(it)} else emptyList()
    fun encoded():List<Any?> = listOf(op,id.unhex())+args
    fun selectors():List<Map<Int,Any?>> = when(op){in 4..9->args.mapNotNull {it.arr().let {a->if(a.size==1)a[0].map() else null}};11,12,13,14->listOf(args[0].map());else->emptyList()}
    fun flatten():List<Expr> {
        val result=mutableListOf<Expr>();val pending=java.util.ArrayDeque<Pair<Expr,Boolean>>();pending.add(this to false)
        while(pending.isNotEmpty()) {val (e,visited)=pending.removeLast();if(visited)result.add(e) else {pending.add(e to true);e.children.reversed().forEach {pending.add(it to false)}}};return result
    }
    companion object {
        fun parse(v:Any?):Expr {val a=v.arr();ensure(a.size>=3);return Expr(a[0].int(),a[1].bytes(16).hex(),a.drop(2))}
        fun make(op:Int,vararg args:Any?):Expr=Expr(op,sha(Cbor.encode(listOf(op)+args.toList())).copyOf(16).hex(),args.toList())
        fun constant(v:Int)=make(0,v)
        fun validate(v:Any?,original:Boolean=true):Expr {
            val root=parse(v);val pending=java.util.ArrayDeque<Pair<Expr,Int>>();pending.add(root to 1);var count=0;val leaves=mutableSetOf<String>()
            while(pending.isNotEmpty()) {
                val(e,d)=pending.removeLast();ensure(++count<=128&&d<=16,1206,"Expression bounds")
                ensure(e.op in 0..15,1003,"Unknown expression operator")
                if(original)ensure(e.id==sha(Cbor.encode(listOf(e.op)+e.args)).copyOf(16).hex(),1201,"Expression node ID mismatch")
                fun arity(n:Int)=ensure(e.args.size==n)
                when(e.op) {
                    0->{arity(1);Schema.u(6)(e.args[0])}
                    1,2->ensure(e.args.size in 2..32)
                    3,15->arity(1)
                    in 4..9->{arity(2);e.args.forEach {term->val a=term.arr();if(a.size==1)Schema.selector(a[0]) else {ensure(a.size==2);Schema.typed(a[0]);Schema.u(65535)(a[1])}}}
                    10->{ensure(e.args.size in 2..33);ensure(e.args[0].int() in 1..e.args.size-1)}
                    11->{arity(1);Schema.selector(e.args[0])}
                    12->{arity(4);Schema.selector(e.args[0]);Schema.uint()(e.args[1]);Schema.u(2)(e.args[2]);Schema.u(2)(e.args[3])}
                    13->{arity(2);Schema.selector(e.args[0]);Schema.uint(MAX32)(e.args[1])}
                    14->{arity(2);Schema.selector(e.args[0]);Schema.b32(e.args[1])}
                }
                if(e.op in obligations)leaves.add(e.id)
                ensure(leaves.size<=32,1206,"Obligation bound")
                e.children.forEach {pending.add(it to d+1)}
            }
            return root
        }
    }
}
data class Contract(val record:Record) {
    val p=record.payload
    val expression=Expr.validate(p[3])
    val scope=p[2].map()
    init {
        ensure(record.type==256)
        val source=p[4].arr().map {it.arr()[0].num()}.toSet()
        for(e in expression.flatten()) {
            ensure(e.selectors().all {it[1].num() in source},1201,"Predicate has no source rule")
            if(e.op==3) {val c=e.children.single();ensure(c.op==11||c.op in 4..9);ensure(c.selectors().all {sel->p[6].arr().any {v->val r=v.arr();r[0].num()==sel[1].num()&&r[2].bool()}},1201,"NOT needs closed-world coverage")}
        }
        val nodes=expression.flatten().associateBy {it.id}
        ensure(p[10].arr().all {nodes[it.bytes(16).hex()]?.op==15},1201,"Invalid global blocker")
        val limits=p[9].arr();ensure(limits[0].int() in 1..128&&limits[1].int() in 1..16&&limits[2].int() in 1..32,1206)
        ensure(expression.flatten().size<=limits[0].int()&&expression.flatten().filter {it.op in obligations}.distinctBy {it.id}.size<=limits[2].int(),1206)
        fun depth(e:Expr):Int=1+(e.children.maxOfOrNull {depth(it)}?:0)
        ensure(depth(expression)<=limits[1].int(),1206)
        ensure(p[7].bytes(32).contentEquals(trustPolicy),1002,"Unsupported trust policy")
    }
}
data class ProofEvaluation(val value:Int,val residual:Expr,val values:Map<String,Int>,val evidence:List<String>,val coverage:List<String>,val invalidations:List<String>,val conflicts:List<String>,val required:List<String>,val satisfied:List<String>,val remaining:List<String>,val boundary:BigInteger,val rejected:Map<String,String> = emptyMap()) {
    val state:Int get()=listOf(1,0,2,3,4,5,6)[value]
}
object Prosp {
    fun and(v:List<Int>)=listOf(6,3,5,0,4,2,1).first {it in v}
    fun or(v:List<Int>)=listOf(6,3,5,1,4,2,0).first {it in v}
    fun swap(v:Int)=if(v==0)1 else if(v==1)0 else v
    fun defaultContext(c:Contract,t:Trust)=mapOf(0 to c.scope,1 to mapOf(0 to 2,1 to t.epoch,2 to 0),2 to 0,3 to t.epoch,4 to trustPolicy)
    fun evaluate(c:Contract,objects:Map<String,Record>,trust:Trust,ctx:Map<Int,Any?>):ProofEvaluation {
        Schema.context(ctx);ensure(same(c.scope,ctx[0])&&same(c.p[7],ctx[4])&&same(ctx[4],trustPolicy),1201,"Evaluation context scope/policy mismatch")
        if(trust.policyConflicted)return ProofEvaluation(6,c.expression,c.expression.flatten().associate {it.id to 6},emptyList(),emptyList(),emptyList(),emptyList(),listOf(c.record.id),emptyList(),c.expression.flatten().filter {it.op!=0}.map {it.id}.distinct().sorted(),ctx[1].map()[1].num())
        val ep=ctx[1].map();val scope=c.scope;val all=objects.values.filter {it.workspace==trust.workspace&&trust.validity(it)==0}.sortedBy {it.id}
        val targets=all.filter {it.type in listOf(259,260)}.associateBy {it.id};val inactive=mutableSetOf<String>();val invUsed=mutableListOf<String>()
        for(o in all.filter {it.type==263}) {
            val p=o.payload;val effective=p[4].map()
            if(!same(p[1].map()[0],scope[0]) || effective[0].int()!=ep[0].int() || effective[1].num()>ep[1].num())continue
            val ids=p[0].ids()
            if(ids.all {id->val target=targets[id];(objects[id]==null||target!=null)&&(target?.origin==o.origin||trust.has(o.origin,0x10)||trust.has(o.origin,4))}&&(trust.active(o.origin)||trust.isAuthority(o.origin))) {inactive.addAll(ids);invUsed.add(o.id)}
        }
        val admitted=mutableListOf<Record>();val rejected=mutableMapOf<String,String>()
        for(a in all.filter {it.type==259}) {
            val p=a.payload;val auth=objects[p[11].bytes(32).hex()];val deps=p[10].ids()+p[11].bytes(32).hex()
            val reason=when {
                a.id in inactive->"Invalidated"
                p[4].bytes(32).hex()!=a.origin->"Source differs from origin"
                scope[1].ids().isNotEmpty()&&p[0].bytes(32).hex() !in scope[1].ids()->"Outside scope"
                p[8].int() !in listOf(1,2)->"Candidate evidence"
                p[3].int()>255->"Reserved unit"
                deps.any {it !in objects||it in inactive}->"Missing or invalidated dependency"
                auth?.type!=770||auth.payload[2].bytes(32).hex()!=a.origin||!trust.isAuthority(auth.origin)->"Invalid authorization context"
                !c.p[4].arr().any {r->val rule=r.arr();rule[0].num()==p[1].num()&&trust.has(a.origin,rule[1].long())}->"Source is not authorized"
                else->null
            }
            if(reason==null)admitted.add(a) else rejected[a.id]=reason
        }
        val coverages=all.filter {o->o.type==260&&o.id !in inactive&&o.origin==o.payload[0].bytes(32).hex()&&trust.active(o.origin)&&same(o.payload[1].map()[0],scope[0])}
        val used=mutableSetOf<String>();val covUsed=mutableSetOf<String>();val conflicts=mutableSetOf<String>();var boundary:BigInteger?=null
        data class Resolution(val state:Int,val selected:List<Record>,val all:List<Record>)
        fun resolve(sel:Map<Int,Any?>):Resolution {
            val relevant=admitted.filter {same(it.payload[0],sel[0])&&same(it.payload[1],sel[1])};used.addAll(relevant.map {it.id})
            val selected=relevant.groupBy {it.origin}.toSortedMap().flatMap {(_,group)->val top=group.maxOf {it.payload[5].num()};group.filter {it.payload[5].num()==top}}
            val conflict=selected.groupBy {it.origin}.any {it.value.size>1} || selected.map {Cbor.encode(listOf(it.payload[2],it.payload[3])).hex()}.distinct().size>1
            if(conflict)conflicts.addAll(relevant.map {it.id})
            return Resolution(if(conflict)3 else if(selected.isEmpty())2 else 1,selected,relevant)
        }
        fun coverage(sel:Map<Int,Any?>,source:String):Pair<Boolean,Boolean> {
            val applicable=coverages.filter {o->val p=o.payload;val s=p[1].map();val start=p[4].map();val end=p[5].map();o.origin==source&&(s[1].ids().isEmpty()||sel[0].bytes(32).hex() in s[1].ids())&&start[0].int()==ep[0].int()&&end[0].int()==ep[0].int()&&start[1].num()<=ep[1].num()&&end[1].num()>=ep[1].num()}
            covUsed.addAll(applicable.map {it.id});return (applicable.any {it.payload[7].arr().isEmpty()}) to applicable.any {it.payload[7].arr().isNotEmpty()}
        }
        fun closed(sel:Map<Int,Any?>):Boolean {val rules=c.p[6].arr().map {it.arr()}.filter {same(it[0],sel[1])&&it[2].bool()};return rules.isNotEmpty()&&rules.all {coverage(sel,it[1].bytes(32).hex()).first}}
        data class Term(val state:Int,val typed:List<Any?>?=null,val unit:Int?=null)
        fun term(v:Any?):Term {val a=v.arr();if(a.size==2)return Term(1,a[0].arr(),a[1].int());val r=resolve(a[0].map());return if(r.state!=1)Term(r.state) else Term(1,r.selected.first().payload[2].arr(),r.selected.first().payload[3].int())}
        val values=linkedMapOf<String,Int>();val residuals=mutableMapOf<String,Expr>();val satisfied=mutableSetOf<String>()
        for(e in c.expression.flatten()) {
            val kids=e.children.map {values.getValue(it.id)};val args=e.args
            val value=when(e.op) {
                0->args[0].int();1->and(kids);2->or(kids);3,15->swap(kids.single())
                10->{val k=args[0].int();listOf(6,3,5).firstOrNull {it in kids}?:if(k !in 1..kids.size)6 else if(kids.count {it==1}>=k)1 else if(kids.count {it==0}>kids.size-k)0 else if(4 in kids)4 else 2}
                in 4..9->{val l=term(args[0]);val r=term(args[1]);val lt=l.typed?.get(0)?.int();val rt=r.typed?.get(0)?.int()
                    if((lt!=null&&rt!=null&&(lt!=rt||l.unit!=r.unit)) || e.op>=6 && listOfNotNull(lt,rt).any {it !in listOf(1,2)})6
                    else if(l.state==3||r.state==3)3 else if(l.state!=1||r.state!=1)2 else {
                        fun decimal(a:List<Any?>)=if(a[0].int()==1)BigDecimal(a[1].num()) else a[1].arr().let {BigDecimal(it[0].num()).scaleByPowerOfTen(it[1].int())}
                        val cmp=if(lt in listOf(1,2))decimal(l.typed!!).compareTo(decimal(r.typed!!)) else Cbor.compareBytes(Cbor.encode(l.typed!![1]),Cbor.encode(r.typed!![1]))
                        if(when(e.op){4->same(l.typed,r.typed);5->!same(l.typed,r.typed);6->cmp<0;7->cmp<=0;8->cmp>0;else->cmp>=0})1 else 0
                    }}
                11->{val sel=args[0].map();val r=resolve(sel);if(r.state==2&&closed(sel))0 else r.state}
                12->{val r=resolve(args[0].map());if(r.state!=1)r.state else {
                    val newest=r.selected.sortedWith(compareByDescending<Record> {it.payload[6].map()[1].num()}.thenBy {it.id}).first();val obs=newest.payload[6].map()
                    if(obs[0].int()!=args[2].int()||ep[0].int()!=args[2].int()||ctx[2].int()<args[3].int())2 else {
                        val min=(ep[1].num()-ep[2].num())-(obs[1].num()+obs[2].num());val max=(ep[1].num()+ep[2].num())-(obs[1].num()-obs[2].num());val age=args[1].num()
                        val v=if(max<ZERO)6 else if(min<ZERO)2 else if(max<=age)1 else if(min>age)4 else 2
                        if(v==1) {val b=obs[1].num()+age;ensure(b<=MAX64,1201,"Freshness boundary overflow");boundary=boundary?.min(b)?:b};v
                    }}}
                13->{val r=resolve(args[0].map());if(r.selected.isEmpty())2 else if(r.selected.all {trust.has(it.origin,args[1].long())})1 else 0}
                14->{val covered=coverage(args[0].map(),args[1].bytes(32).hex());if(covered.first)1 else if(covered.second)0 else 2}
                else->5
            }
            values[e.id]=value
            residuals[e.id]=if(e.op in obligations&&value in listOf(0,1)) {if(value==1)satisfied.add(e.id);Expr.constant(value)} else {
                val replaced=if(e.op in setOf(1,2,3,15))e.children.map {residuals.getValue(it.id).encoded()} else if(e.op==10)listOf(args[0])+e.children.map {residuals.getValue(it.id).encoded()} else args
                Expr(e.op,e.id,replaced)
            }
        }
        val root=and(listOf(values.getValue(c.expression.id))+c.p[10].arr().map {values.getValue(it.bytes(16).hex())})
        val residual=residuals.getValue(c.expression.id)
        return ProofEvaluation(root,residual,values,used.sorted(),covUsed.sorted(),invUsed.sorted(),conflicts.sorted(),(listOf(c.record.id)+used.map {objects.getValue(it).payload[11].bytes(32).hex()}).distinct().sorted(),satisfied.sorted(),residual.flatten().filter {it.op!=0}.map {it.id}.distinct().sorted(),boundary?:ep[1].num(),rejected)
    }
}
