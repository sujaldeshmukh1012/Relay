package org.relay.witness.mip

import org.relay.witness.*
import java.math.BigInteger
import java.security.SecureRandom

interface Repository {
    fun records():List<Pair<ByteArray,String>>
    fun put(record:Record,status:String,claimSequence:Boolean=true,hops:Int=0)
    fun status(id:String,status:String)
    fun metadata(key:String):ByteArray?
    fun metadata(key:String,value:ByteArray)
    fun partial(workspace:String,id:String):Pair<Int,ByteArray>?
    fun checkpoint(workspace:String,id:String,total:Int,prefix:ByteArray)
    fun discard(workspace:String,id:String)
    fun receipt(workspace:String,id:String,peer:String,state:Int,ack:ByteArray?=null)
    fun receipts(workspace:String):List<Receipt>
    fun forwarded(id:String)
    fun hops(id:String):Int
    fun <T> atomic(block:()->T):T
}
data class Receipt(val id:String,val peer:String,val state:Int,val ack:ByteArray?)
open class MemoryRepository:Repository {
    private data class Row(val record:Record,var status:String,val hops:Int)
    private var rows=linkedMapOf<String,Row>();private var meta=mutableMapOf<String,ByteArray>();private var parts=mutableMapOf<String,Pair<Int,ByteArray>>();private var received=mutableMapOf<String,Receipt>()
    var failAt:String?=null
    override fun records()=rows.values.map {it.record.encoded to it.status}
    override fun put(record:Record,status:String,claimSequence:Boolean,hops:Int) {
        if(claimSequence)ensure(rows.values.none {it.status in listOf("complete","incomplete")&&it.record.origin==record.origin&&it.record.workspace==record.workspace&&it.record.sequence==record.sequence&&it.record.id!=record.id},1105,"Durable sequence equivocation")
        ensure(rows.values.sumOf {it.record.encoded.size}.toLong()-(rows[record.id]?.record?.encoded?.size?:0)+record.encoded.size<=64L*1024*1024,1204,"Store capacity")
        if(record.id !in rows||rows[record.id]!!.status in listOf("unverified","quarantined"))rows[record.id]=Row(record,status,hops) else rows[record.id]!!.status=status
    }
    override fun status(id:String,status:String) {rows[id]?.status=status}
    override fun metadata(key:String)=meta[key]?.clone()
    override fun metadata(key:String,value:ByteArray) {meta[key]=value.clone()}
    override fun partial(workspace:String,id:String)=parts["$workspace/$id"]
    override fun checkpoint(workspace:String,id:String,total:Int,prefix:ByteArray) {ensure(total in 1..4096&&prefix.size<=total,1206);parts["$workspace/$id"]=total to prefix.clone()}
    override fun discard(workspace:String,id:String) {parts.remove("$workspace/$id")}
    override fun receipt(workspace:String,id:String,peer:String,state:Int,ack:ByteArray?) {val key="$workspace/$id/$peer";val old=received[key]?.state;if(old==7&&state!=7||old==5&&state !in listOf(5,7))return;received[key]=Receipt(id,peer,state,ack)}
    override fun receipts(workspace:String)=received.filterKeys {it.startsWith("$workspace/")}.values.toList()
    override fun forwarded(id:String) {rows[id]?.let {rows[id]=it.copy(hops=minOf(8,it.hops+1))}}
    override fun hops(id:String)=rows[id]?.hops?:0
    @Synchronized override fun <T> atomic(block:()->T):T {
        val oldRows=LinkedHashMap(rows.mapValues {(_,r)->r.copy()});val oldMeta=meta.toMutableMap();val oldParts=parts.toMutableMap();val oldReceived=received.toMutableMap()
        try {if(failAt=="before")throw MipError(1204,"Injected storage fault");val result=block();if(failAt=="beforeCommit")throw MipError(1204,"Injected precommit fault");return result} catch(e:Exception){rows=oldRows;meta=oldMeta;parts=oldParts;received=oldReceived;throw e}
    }
}
data class Acceptance(val objectId:String,val missing:List<String>,val applied:Boolean,val duplicate:Boolean=false)
class Node(val signer:Signer,val repository:Repository) {
    val id get()=signer.id
    var workspace:String?=repository.metadata("activeWorkspace")?.toString(Charsets.US_ASCII);private set
    var changed:(()->Unit)?=null
    private val cache=mutableMapOf<String,Record>()
    var version=0L;private set
    private var cachedTrust:Trust?=null
    private var cachedAll:Map<String,Record>?=null
    private fun invalidateSnapshot(){version++;cachedTrust=null;cachedAll=null}
    init {reload()}
    @Synchronized fun reload() {invalidateSnapshot();cache.clear();val raw=repository.records();val todo=raw.toMutableList();var progress=true
        while(progress) {progress=false;val iter=todo.iterator();while(iter.hasNext()) {val (bytes,status)=iter.next();if(status=="quarantined"||status=="unverified")continue;val parsed=runCatching {Record.parse(bytes,{key(it)})}.getOrNull();if(parsed!=null){cache[parsed.id]=parsed;iter.remove();progress=true}}}
    }
    @Synchronized fun authorities(ws:String=workspace?:""):Map<String,java.security.interfaces.ECPublicKey> = repository.metadata("pins/$ws")?.let {Canonical.decode(it).arr().map {Keys.parse(it)}.associateBy {Keys.id(it)}}?:emptyMap()
    @Synchronized fun key(id:String):java.security.interfaces.ECPublicKey? {
        if(id==this.id)return signer.publicKey
        val pins=authorities();pins[id]?.let {return it}
        for(o in cache.values.filter {it.type==770&&it.origin in pins})if(o.payload[6]!=null) {val k=Keys.parse(o.payload[6]);if(Keys.id(k)==id)return k}
        return null
    }
    @Synchronized fun trust():Trust {cachedTrust?.let {return it};val ws=workspace?:throw MipError(1103,"Enroll in a workspace first");val complete=completeIds();return Trust(ws,authorities(ws),cache.values.filter {it.id in complete}).also {cachedTrust=it}}
    @Synchronized fun all():Map<String,Record> {cachedAll?.let {return it};val t=trust();val complete=completeIds();return cache.filterValues {it.workspace==t.workspace&&it.id in complete&&it.addressed(id)&&t.validity(it)==0}.also {cachedAll=it}}
    @Synchronized fun record(id:String)=cache[id]
    @Synchronized fun stored(id:String)=repository.records().any {(b,status)->status!="quarantined"&&runCatching {Canonical.decode(b).map()[0].bytes(32).hex()==id}.getOrDefault(false)}
    @Synchronized fun credential():Record=repository.metadata("credential/${workspace}")?.toString(Charsets.US_ASCII)?.let {cache[it]}?:throw MipError(1103,"Own enrollment credential missing")
    @Synchronized fun provision(blob:ByteArray) {
        val b=Canonical.decode(blob).map();ensure(b.keys==setOf(0,1,2,3,4));val ws=b[0].bytes(32).hex();ensure(ws.unhex().any {it!=0.toByte()},1103)
        val authority=Keys.parse(b[1]);val pin=mapOf(Keys.id(authority) to authority)
        val credential=Record.parse(Record.wrap(b[2].bytes()),{pin[it]})
        ensure(credential.type==770&&credential.workspace==ws&&credential.payload[0].int()==0&&credential.payload[2].bytes(32).hex()==id,1104,"Invitation is not for this device")
        ensure(credential.payload[1].num()==b[3].num(),1104,"Invitation policy mismatch")
        val t=Trust(ws,pin,listOf(credential));t.credential(credential.cose,id,credential.payload[1].num())
        repository.atomic {repository.metadata("pins/$ws",Cbor.encode(listOf(b[1])));repository.put(credential,"complete");repository.metadata("credential/$ws",credential.id.toByteArray());repository.metadata("activeWorkspace",ws.toByteArray())}
        workspace=ws;reload();reconcile();changed?.invoke()
    }
    /** Select only a previously pinned workspace; this never establishes a new trust root. */
    @Synchronized fun selectWorkspace(ws:String) {
        ensure(authorities(ws).isNotEmpty()&&repository.metadata("credential/$ws")!=null,1103,"Previously trusted workspace required")
        repository.atomic {repository.metadata("activeWorkspace",ws.toByteArray(Charsets.US_ASCII))}
        workspace=ws;reload();reconcile();changed?.invoke()
    }
    @Synchronized fun createWorkspace():String {
        val ws=ByteArray(32).also {SecureRandom().nextBytes(it)}.hex()
        val cred=Record.create(signer,ws,770,ONE,mapOf(0 to 0,1 to 1,2 to id.unhex(),3 to 0x1f,4 to epoch(1),5 to null,6 to signer.key,7 to 0))
        repository.atomic {
            repository.metadata("pins/$ws",Cbor.encode(listOf(signer.key)));repository.metadata("activeWorkspace",ws.toByteArray())
            repository.put(cred,"complete");repository.metadata("credential/$ws",cred.id.toByteArray());repository.metadata("sequence/$ws/$id",ONE.toByteArray())
        };workspace=ws;cache[cred.id]=cred;invalidateSnapshot();changed?.invoke();return ws
    }
    @Synchronized fun enroll(peerKey:Map<Int,Any?>,roles:Long=0x1b):ByteArray {
        val t=trust();ensure(t.isAuthority(id)&&t.has(id,4),1102,"This device is not a workspace authority")
        val peer=Keys.parse(peerKey);val nextEpoch=if(t.updates.any {it.payload[2].bytes(32).hex()==Keys.id(peer)})t.epoch+ONE else t.epoch;val p=mapOf(0 to 0,1 to nextEpoch,2 to Keys.id(peer).unhex(),3 to roles,4 to mapOf(0 to 2,1 to nextEpoch,2 to 0),5 to null,6 to peerKey,7 to 0)
        val o=create(770,p)
        return Cbor.encode(mapOf(0 to t.workspace.unhex(),1 to signer.key,2 to o.cose,3 to nextEpoch,4 to nextEpoch))
    }
    @Synchronized fun create(type:Int,payload:Map<Int,Any?>,audience:List<String>?=null):Record {
        val t=trust();ensure(!t.policyConflicted||type==768,1102,"Workspace policy is conflicted; obtain a higher authority epoch");var created:Record?=null
        repository.atomic {
            val seq=(repository.metadata("sequence/${t.workspace}/$id")?.let {BigInteger(it)}?:ZERO)+ONE
            ensure(seq<=MAX64,1105,"Durable sequence exhausted")
            val o=Record.create(signer,t.workspace,type,seq,payload,audience);authorize(o,t);ensure(missing(o).isEmpty(),1202,"Local object dependencies are incomplete");validateRelations(o,cache+mapOf(o.id to o),t)
            repository.put(o,"complete");repository.metadata("sequence/${t.workspace}/$id",seq.toByteArray());created=o
        }
        cache[created!!.id]=created!!;invalidateSnapshot();reconcile();changed?.invoke();return created!!
    }
    @Synchronized fun accept(bytes:ByteArray,expected:String?=null):Acceptance {
        val t=trust();val o=try {Record.parse(bytes,{key(it)})} catch(e:MipError) {
            if(e.code!=1202)throw e
            val raw=Record.parse(bytes,{null},false);ensure(raw.type==259&&raw.workspace==t.workspace,1202,"Unknown signer has no retrievable authorization context")
            ensure(raw.origin==raw.payload[4].bytes(32).hex(),1102)
            val auth=raw.payload[11].bytes(32).hex();ensure(!stored(auth),1102,"Held credential does not establish the signer")
            ensure(expected==null||expected==raw.id);repository.atomic {repository.put(raw,"unverified",false)}
            return Acceptance(raw.id,listOf(auth),false)
        }
        ensure(o.type>=256&&o.workspace==t.workspace,1103,"Durable object workspace")
        ensure(expected==null||expected==o.id,1201,"Transferred object ID mismatch")
        val prospective=if(o.type==770)Trust(t.workspace,t.authorities,t.updates+o) else t;ensure(prospective.validity(o)!=2,1203,"Object expired")
        if(cache[o.id]!=null&&repository.records().any {(b,status)->status in listOf("complete","incomplete")&&Canonical.decode(b).map()[0].bytes(32).hex()==o.id})return Acceptance(o.id,missing(o),all()[o.id]?.addressed(id)==true,true)
        authorize(o,t)
        val deps=dependencies(o);ensure(deps.size<=64,1206,"Dependency limit");val missing=missing(o)
        val validity=prospective.validity(o)
        if(missing.isEmpty()&&validity==0)validateRelations(o,cache+mapOf(o.id to o),t)
        repository.atomic {repository.put(o,if(missing.isEmpty()&&validity==0)"complete" else "incomplete");if(o.origin==id){val key="sequence/${t.workspace}/$id";val previous=repository.metadata(key)?.let {BigInteger(it)}?:ZERO;if(o.sequence>previous)repository.metadata(key,o.sequence.toByteArray())}}
        cache[o.id]=o;invalidateSnapshot();repository.metadata("received/${o.id}",System.currentTimeMillis().toString().toByteArray());reconcile();changed?.invoke()
        return Acceptance(o.id,missing,all()[o.id]?.addressed(id)==true)
    }
    private fun authorize(o:Record,t:Trust) {
        fun need(role:Long)=ensure(t.has(o.origin,role),1102,"Origin lacks role $role")
        when(o.type) {
            770->ensure(t.isAuthority(o.origin),1102,"Workspace update is not authority-signed")
            256->need(8)
            257,258,261,262,264->need(2)
            259->{ensure(t.active(o.origin),1102);ensure(o.payload[4].bytes(32).hex()==o.origin,1102)}
            260->{ensure(t.active(o.origin)&&o.payload[0].bytes(32).hex()==o.origin,1102)}
            263,768->ensure(t.active(o.origin),1102,"Origin is not an active member")
            else->throw MipError(1002,"Durable type unavailable")
        }
        if(o.type==256)Contract(o)
        if(o.type==263)for(target in o.payload[0].ids()) {val known=cache[target];ensure(known==null||known.type in listOf(259,260),1201,"Invalidation target type");if(known!=null)ensure(known.origin==o.origin||t.has(o.origin,0x10)||t.has(o.origin,4),1102,"Invalidation authority")}
    }
    fun dependencies(o:Record):List<String> = when(o.type) {
        259->o.payload[10].ids()+o.payload[11].bytes(32).hex()
        257->listOf(o.payload[0].bytes(32).hex())+listOf(7,8,9,10,11,14).flatMap {o.payload[it].ids()}
        258->listOf(o.payload[0].bytes(32).hex())
        261->listOf(0,1).map {o.payload[it].bytes(32).hex()}+listOf(6,7,8).flatMap {o.payload[it].ids()}
        262->listOf(o.payload[0].bytes(32).hex(),o.payload[6].bytes(32).hex())+listOf(2,3,4,5).flatMap {o.payload[it].ids()}
        264->listOf(o.payload[0].bytes(32).hex())+listOf(5,6,7).flatMap {o.payload[it].ids()}+listOfNotNull(o.payload[8]?.bytes(32)?.hex())
        263->o.payload[5].ids()
        else->emptyList()
    }.distinct()
    private fun completeIds():Set<String> = repository.records().filter {it.second=="complete"}.map {Canonical.decode(it.first).map()[0].bytes(32).hex()}.toSet()
    private fun missing(o:Record)=dependencies(o).filter {it !in completeIds()}
    private fun validateRelations(o:Record,objects:Map<String,Record>,t:Trust) {
        when(o.type) {
            259->{val auth=objects[o.payload[11].bytes(32).hex()]?:throw MipError(1202,"Evidence credential missing");ensure(auth.type==770&&t.isAuthority(auth.origin)&&auth.payload[2].bytes(32).hex()==o.origin,1102,"Evidence authorization context")}
            257->Capsules.verifyCapsule(o,objects,t)
            261->{val p=o.payload;val parent=objects[p[0].bytes(32).hex()]?:throw MipError(1202,"Parent missing");ensure(parent.type==257,1501);val c=objects[p[1].bytes(32).hex()]?.let {Contract(it)}?:throw MipError(1202,"Contract missing");Capsules.verifyReduction(o,parent,c,objects,t)}
            262->Capsules.verifyMerge(o,objects,t)
        }
    }
    @Synchronized fun reconcile() {
        var changed=true;var rounds=0
        while(changed&&rounds++<128) {
            changed=false
            for((bytes,status) in repository.records()) {
                val t=trust()
                if(status !in listOf("incomplete","unverified"))continue
                try {
                    val o=Record.parse(bytes,{key(it)});val prospective=if(o.type==770)Trust(t.workspace,t.authorities,t.updates+o) else t;if(o.workspace!=t.workspace||missing(o).isNotEmpty()||prospective.validity(o)!=0)continue
                    authorize(o,t);validateRelations(o,cache+mapOf(o.id to o),t)
                    repository.atomic {repository.put(o,"complete")};cache[o.id]=o;invalidateSnapshot();changed=true
                } catch(e:MipError) {if(e.code!=1202){val raw=Record.parse(bytes,{null},false);repository.status(raw.id,"quarantined");cache.remove(raw.id);invalidateSnapshot()}}
            }
        }
    }
    @Synchronized fun inventory():List<Record> {val t=trust();return cache.values.filter {o->o.workspace==t.workspace&&t.validity(o)==0&&repository.hops(o.id)<minOf(8,if(o.type==257)o.payload[13].int() else 8)}.sortedBy {it.id}}
    @Synchronized fun evaluation(contract:String,context:Map<Int,Any?>?=null,ids:Set<String>?=null):ProofEvaluation {
        val objects=all();val c=objects[contract]?.let {Contract(it)}?:throw MipError(1202,"Contract unavailable")
        return Prosp.evaluate(c,if(ids==null)objects else objects.filterKeys {it in ids||objects[it]?.type==770},trust(),context?:Prosp.defaultContext(c,trust()))
    }
    @Synchronized fun capsule(contract:String,context:Map<Int,Any?>?=null):Record {
        val c=Contract(all()[contract]?:throw MipError(1202,"Contract unavailable"));val ctx=context?:Prosp.defaultContext(c,trust());return create(257,Capsules.payload(c,ctx,evaluation(contract,ctx)))
    }
    @Synchronized fun reduce(parent:String):Pair<Record,Record> {
        val o=all()[parent]?:throw MipError(1202,"Parent capsule unavailable");ensure(o.type==257)
        val c=Contract(all().getValue(o.payload[0].bytes(32).hex()));val e=evaluation(c.record.id,o.payload[3].map())
        val red=create(261,Capsules.reductionPayload(o,c,e));val prior=Expr.parse(o.payload[4]);val names=red.payload[5].arr().map {it.bytes(16).hex()}
        val residual=Capsules.replace(prior,names.associateWith {e.values.getValue(it)})
        val p=Capsules.payload(c,o.payload[3].map(),e,listOf(o.id)).toMutableMap();p[4]=residual.encoded();p[5]=residual.flatten().filter {it.op!=0}.map {it.id}.distinct().sorted().map {it.unhex()};p[10]=sortedIds(o.payload[10].ids()+e.evidence);p[9]=sortedIds(o.payload[9].ids()+e.coverage);p[14]=sortedIds(o.payload[14].ids()+e.invalidations);p[6]=(o.payload[6].arr().map {it.bytes(16).hex()}+names.filter {e.values[it]==1}).distinct().sorted().map {it.unhex()}
        return red to create(257,p)
    }
    @Synchronized fun merge(inputs:List<String>):Pair<Record,Record> {
        ensure(inputs.distinct().size in 2..16)
        val caps=inputs.distinct().sorted().map {all()[it]?:throw MipError(1202,"Merge input missing")};ensure(caps.all {it.type==257},1502)
        val p=caps.first().payload;val contract=p[0].bytes(32).hex();ensure(caps.all {same(it.payload[0],p[0])},1502);ensure(caps.all {same(it.payload[3],p[3])},1504)
        val ev=caps.flatMap {it.payload[10].ids()}.distinct().sorted();val cv=caps.flatMap {it.payload[9].ids()}.distinct().sorted();val inv=caps.flatMap {it.payload[14].ids()}.distinct().sorted()
        val c=Contract(all().getValue(contract));val e=evaluation(contract,p[3].map(),(ev+cv+inv+caps.flatMap {it.payload[7].ids()}+contract).toSet())
        val resultPayload=Capsules.payload(c,p[3].map(),e,inputs).toMutableMap();resultPayload[10]=sortedIds(ev);resultPayload[9]=sortedIds(cv);resultPayload[14]=sortedIds(inv);val result=create(257,resultPayload)
        val merge=create(262,mapOf(0 to contract.unhex(),1 to p[3],2 to sortedIds(inputs),3 to sortedIds(ev),4 to sortedIds(cv),5 to sortedIds(inv),6 to result.id.unhex()))
        return merge to result
    }
    @Synchronized fun sendMessage(body:String,recipient:String):Record {ensure(trust().active(recipient),1102,"Choose an enrolled recipient");return create(768,mapOf(0 to 0,1 to body,2 to null),listOf(recipient))}
    @Synchronized fun obligationOrder(contractId:String,context:Map<Int,Any?>?=null):List<String> {
        val c=Contract(all()[contractId]?:throw MipError(1202,"Contract unavailable"));val e=evaluation(contractId,context)
        val optional=mutableMapOf<String,Boolean>()
        fun visit(n:Expr,alternative:Boolean) {optional[n.id]=(optional[n.id]?:true)&&alternative;n.children.forEach {visit(it,alternative||(n.op in listOf(2,10)&&e.values[n.id]==1))}}
        visit(c.expression,false)
        return c.expression.flatten().filter {it.op in obligations&&e.values[it.id] !in listOf(0,1)}.sortedWith(compareBy<Expr> {n->
            val base=when {optional[n.id]==true->5;e.values[n.id]==3->1;e.rejected.values.any {it.startsWith("Missing")}->2;e.values[n.id]==4->3;else->4}
            val key="witnessWait/${trust().workspace}/$contractId/${n.id}";val wait=repository.metadata(key)?.toString(Charsets.US_ASCII)?.toLongOrNull()?:0
            maxOf(1,base-(wait/3600000).coerceAtMost(5).toInt())
        }.thenBy {Cbor.encode(it.encoded()).size}.thenBy {it.id}).map {it.id}
    }
    @Synchronized fun witnesses(contractId:String):List<Record> {
        val c=Contract(all()[contractId]?:throw MipError(1202,"Contract unavailable"));val ctx=Prosp.defaultContext(c,trust());val e=evaluation(contractId,ctx)
        val order=obligationOrder(contractId,ctx);val unresolved=order.map {id->c.expression.flatten().first {it.id==id}}
        if(unresolved.isEmpty())return emptyList()
        val cap=capsule(contractId,ctx);val t=trust()
        return unresolved.mapNotNull {n->val selector=n.selectors().firstOrNull()?:return@mapNotNull null;val predicate=selector[1].num()
            val sources=t.keys.keys.filter {source->c.p[4].arr().any {rule->val a=rule.arr();a[0].num()==predicate&&t.has(source,a[1].long())}}.sorted()
            val fresh=c.p[5].arr().firstOrNull {it.arr()[0].num()==predicate}
            val coverage=c.p[6].arr().firstOrNull {it.arr()[0].num()==predicate}
            val expiration=mapOf(0 to 2,1 to minOf(MAX64,t.epoch+ONE),2 to 0)
            create(258,mapOf(0 to cap.id.unhex(),1 to listOf(n.id.unhex()),2 to listOf(predicate),3 to sources.take(32).map {it.unhex()},4 to fresh,5 to coverage,6 to 4096,7 to expiration))
        }
    }

    @Synchronized fun result(contractId:String,context:Map<Int,Any?>?=null):Record {
        val c=Contract(all()[contractId]?:throw MipError(1202,"Contract unavailable"));val ctx=context?:Prosp.defaultContext(c,trust());val e=evaluation(contractId,ctx);val capsule=create(257,Capsules.payload(c,ctx,e))
        return create(264,mapOf(0 to contractId.unhex(),1 to c.scope,2 to ctx,3 to e.state,4 to e.value,5 to sortedIds(e.evidence),6 to sortedIds(e.coverage),7 to sortedIds(e.conflicts),8 to capsule.id.unhex(),9 to mapOf(0 to ctx[1].map()[0],1 to e.boundary,2 to 0)))
    }

}
