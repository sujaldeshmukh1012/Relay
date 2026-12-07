package org.relay.witness.mip

import org.relay.witness.*
import java.math.BigInteger
import java.security.SecureRandom
import java.security.interfaces.ECPublicKey

interface Transport {
    var receive:((Int,ByteArray)->Unit)?
    var disconnected:(()->Unit)?
    fun send(channel:Int,bytes:ByteArray)
    fun disconnect()
}
/** Every method is called on one transport executor; no UI state participates in correctness. */
class Session(val node:Node,private val transport:Transport,val role:Int=0,val now:()->Long={System.nanoTime()/1_000_000},private val random:(Int)->ByteArray={n->ByteArray(n).also {SecureRandom().nextBytes(it)}}) {
    var state=0;private set
    var error:MipError?=null;private set
    var peer:String?=null;private set
    var bytesSent=0L;private set
    var bytesReceived=0L;private set
    var onEvent:((String)->Unit)?=null
    private val workspace=node.trust().workspace
    private var seq=ZERO;private var expected=ZERO
    private var myHello:Record?=null;private var peerHello:Record?=null;private var peerKey:ECPublicKey?=null
    private var a=byteArrayOf();private var b=byteArrayOf();private var transcript=byteArrayOf();private var session=0
    private var myChallenge:Record?=null;private var peerProved=false;private var responded=false;private var sentCaps=false;private var peerCaps:Map<Int,Any?>?=null
    private val coarse=if(role==0)Capabilities.CENTRAL else Capabilities.PERIPHERAL
    private val seen=mutableSetOf<String>();private var started=0L;private var lastStatus=0L
    private var sentInventory=false;private var inventoryVersion=-1L;private var processedInventory=false;private var invPage=0;private var invDone=false;private val inventory=linkedMapOf<String,List<Any?>>()
    private val offered=mutableSetOf<String>();private val wanted=linkedSetOf<String>();private val requested=mutableSetOf<String>();private val complete=mutableSetOf<String>();private val acks=mutableMapOf<String,List<ByteArray>>()
    private var inbound:Inbound?=null;private var received=ZERO;private var granted=ZERO;private var credit=ZERO;private var spent=ZERO
    private data class Out(val record:Record,val transfer:String,var offset:Int,var confirmed:Int,var lastSent:Long=0,var attempts:Int=0)
    private val outbound=mutableListOf<Out>()
    private var violations=0
    private var lastAge=now()
    init {transport.receive={ch,bytes->receive(ch,bytes)};transport.disconnected={if(state!=12){state=12;onEvent?.invoke("Disconnected; durable progress retained")}}}
    private fun transition(s:Int) {state=s;onEvent?.invoke("Session state $s")}
    fun start() {ensure(state==0);started=now();transition(1);if(role==0)guard {hello()}}
    fun close() {if(state>=11)return;guard {if(peerKey!=null)control(10,mapOf(0 to 0,1 to maxOf(ZERO,expected-ONE)))};transition(11);transition(12);transport.disconnect()}
    private fun guard(block:()->Unit) {try {block()}catch(e:Exception) {val m=if(e is MipError)e else MipError(1201,e.message?:"Session failure");error=m;onEvent?.invoke("${m.code}: ${m.message}");if(state<11){try {if(peerKey!=null)control(9,mapOf(0 to m.code,1 to null,2 to false,3 to 0))}catch(_:Exception){};transition(12);transport.disconnect()}}}
    private fun send(ch:Int,data:ByteArray) {transport.send(ch,data);bytesSent+=data.size}
    private fun control(type:Int,payload:Map<Int,Any?>):Record {
        val o=Record.create(node.signer,if(type==1)"00".repeat(32) else workspace,type,seq,payload);seq+=ONE
        if(type==1)myHello=o;if(type==3)myChallenge=o
        send(0,o.encoded);return o
    }
    private fun hello() {
        val nonce=random(32);if(role==0)a=nonce else b=nonce
        // Device-local rotating temporary identity, no workspace hints in HELLO.
        val secret=node.repository.metadata("discoverySecret")?:random(32).also {node.repository.metadata("discoverySecret",it)}
        val temp=Fabric.temporary(secret,bootNonce,now()/1000)
        control(1,mapOf(0 to listOf(listOf(1,0,0)),1 to nonce,2 to temp,3 to coarse,4 to 64,5 to node.signer.key,6 to role))
    }
    private val bootNonce=ProcessDiscovery.nonce
    private fun digest(challenge:Record)=Fabric.authDigest(a,b,challenge.payload[0].bytes(32),transcript,workspace,challenge.id)
    fun receive(channel:Int,data:ByteArray) {
        if(state>=11)return
        bytesReceived+=data.size
        guard {when(channel){0->handleControl(data);1->handleFrame(data);2->handleStatus(data);else->throw MipError(1201,"Unknown channel")}}
    }
    private fun handleControl(data:ByteArray) {
        val hash=sha(data).hex();if(hash in seen)return
        val o=Record.parse(data,{id->if(id==peer)peerKey else node.key(id)})
        ensure(o.type in listOf(1,2,3,4,5,6,8,9,10),1201,"Durable object on Control")
        ensure(o.sequence==expected,1105,"Session sequence gap/reuse")
        if(o.type!=1)ensure(o.origin==peer&&o.workspace==workspace,1103,"Control origin/workspace mismatch")
        if(o.type !in listOf(1,3,4,9,10)) {ensure(state>=6,1104,"Private control before authorization");ensure(node.trust().has(peer!!,3)&&node.trust().has(node.id,3),1102,"Session membership no longer permits exchange")}
        seen.add(hash);expected+=ONE
        val p=o.payload
        when(o.type) {
            1->{ensure(state==1&&peerHello==null,1104,"Unexpected HELLO");ensure(p[6].int()==1-role&&o.origin!=node.id,1104,"HELLO role/identity")
                ensure(p[0].arr().any {v->val a=v.arr();a[0].int()==1&&a[1].int()==0},1001,"No common protocol")
                peer=o.origin;peerKey=Keys.parse(p[5]);peerHello=o;if(role==0)b=p[1].bytes(32) else a=p[1].bytes(32)
                if(role==1)hello()
                session=Fabric.sessionID(a,b);transcript=Fabric.transcript(if(role==0)myHello!!.payloadBytes else o.payloadBytes,if(role==0)o.payloadBytes else myHello!!.payloadBytes)
                transition(2);transition(3)
                if(role==0) {transition(4);challenge()}
            }
            3->{ensure(state in 3..4&&!responded&&(role==1||peerProved),1104,"Challenge order")
                ensure(p[1].bytes(32).contentEquals(transcript)&&p[2].bytes(32).hex()==workspace,1104,"Challenge transcript/workspace mismatch")
                val credential=node.credential();responded=true;transition(4)
                control(4,mapOf(0 to o.id.unhex(),1 to node.signer.sign(digest(o),true),2 to credential.cose,3 to credential.payload[1]))
                if(role==1)challenge();authenticated()
            }
            4->{ensure(state==4&&!peerProved&&myChallenge!=null,1104,"Unexpected response");ensure(p[0].bytes(32).hex()==myChallenge!!.id,1104,"Challenge ID mismatch")
                try {Keys.verify(peerKey!!,digest(myChallenge!!),p[1].bytes(64),true)}catch(e:MipError){throw MipError(1104,"Authentication signature invalid")}
                val credential=node.trust().credential(p[2].bytes(),peer!!,p[3].num());ensure(Keys.id(Keys.parse(credential.payload[6]))==peer,1104)
                node.accept(credential.encoded);peerProved=true;authenticated()
            }
            2->{ensure(state>=6&&peerCaps==null,1104,"Capabilities order");ensure(p[0].bytes(32).hex()==peer);Capabilities.negotiate(p,peerHello!!.payload[3].long(),role);peerCaps=p;transition(7);limits()}
            5->{ensure(state>=8,1201,"Inventory too early");if(p[0].int()==0){inventory.clear();invPage=0;invDone=false;processedInventory=false};ensure(!invDone&&p[0].int()==invPage,1201,"Inventory page order");val entries=p[2].arr().map {it.arr()}
                if(inventory.isNotEmpty()&&entries.isNotEmpty())ensure(inventory.keys.last()<entries.first()[0].bytes(32).hex(),1201,"Inventory global ordering")
                ensure(inventory.size+entries.size<=16384,1206,"Session inventory budget")
                entries.forEach {inventory[it[0].bytes(32).hex()]=it};invPage++;invDone=p[1].bool();inventoryReady()
            }
            6->{ensure(state>=8&&sentInventory,1201,"Request before inventory");val eligible=node.inventory().map {it.id}.toSet();for(id in p[0].ids())if(id in offered&&id in eligible&&outbound.none {it.record.id==id}) {
                    val record=node.record(id)?:continue;val resume=p[1].arr().map {it.arr()}.find {it[0].bytes(32).hex()==id}?.get(1)?.int()?:0
                    ensure(resume in 0..record.encoded.size,1201,"Resume outside record")
                    val next=Out(record,Fabric.transferID(id,node.id,session),resume,resume);outbound.add(next);if(resume==record.encoded.size){val offset=((resume-1)/64)*64;frame(next,offset,resume-offset,true)};node.repository.receipt(workspace,id,peer!!,2)
                };val head=outbound.firstOrNull()?.takeIf {it.offset>it.confirmed};if(head!=null)outbound.remove(head);outbound.sortWith(compareBy<Out> {priority(it.record.type,it.record.id)}.thenBy {it.record.id});if(head!=null)outbound.add(0,head);if(outbound.isNotEmpty())transition(10);pump()
            }
            8->handleAck(o)
            9->{onEvent?.invoke("Peer error ${p[0].int()}");if(p[0].int() in listOf(1001,1103,1104)){transition(12);transport.disconnect()}}
            10->{transition(12);transport.disconnect()}
        }
    }
    private fun challenge() {control(3,mapOf(0 to random(32),1 to transcript,2 to workspace.unhex(),3 to node.credential().id.unhex()))}
    private fun authenticated() {
        if(!peerProved||!responded||state!=4)return
        transition(5);transition(6);onEvent?.invoke("Authenticated ${peer!!.take(12)} at policy ${node.trust().epoch}")
        sentCaps=true;control(2,Capabilities.payload(node.id,coarse));limits()
    }
    private fun limits() {if(!sentCaps||peerCaps==null||sentInventory)return;transition(8);publishInventory();inventoryReady()}
    private fun publishInventory() {
        val entries=node.inventory().map {o->offered.add(o.id);listOf(o.id.unhex(),o.type,o.encoded.size,priority(o.type,o.id),o.envelope[9])}
        val pages=entries.chunked(32).ifEmpty {listOf(emptyList())};sentInventory=true;inventoryVersion=node.version
        pages.forEachIndexed {i,page->control(5,mapOf(0 to i,1 to (i==pages.lastIndex),2 to page))}
    }
    private fun priority(type:Int,id:String?=null):Int {
        val base=when(type){770->0;263->1;256,259,260->2;257,258,261,262,264->3;else->4}
        val waited=id?.let {node.repository.metadata("eligibleWait/$workspace/$it")?.toString(Charsets.US_ASCII)?.toLongOrNull()}?:0L
        return maxOf(if(base==0)0 else 1,base-(waited/3600000).coerceAtMost(4).toInt())
    }
    private fun inventoryReady() {if(!sentInventory||!invDone||processedInventory||state<8)return;processedInventory=true;if(state==8)transition(9)
        val desired=inventory.values.filter {it[2].long()<=4096&&!node.stored(it[0].bytes(32).hex())}.sortedWith(compareBy<List<Any?>> {priority(it[1].int(),it[0].bytes(32).hex())}.thenBy {it[0].bytes(32).hex()})
        desired.forEach {wanted.add(it[0].bytes(32).hex())}
        requestNext()
        if(wanted.isNotEmpty())transition(10);grant()
    }
    private fun requestNext() {
        inventory.values.filter {it[2].long()<=4096&&!node.stored(it[0].bytes(32).hex())}.sortedWith(compareBy<List<Any?>> {priority(it[1].int(),it[0].bytes(32).hex())}.thenBy {it[0].bytes(32).hex()}).forEach {wanted.add(it[0].bytes(32).hex())}
        if(requested.any {it !in complete})return
        val pending=wanted.filter {it !in complete}.sortedWith(compareBy<String> {priority(inventory.getValue(it)[1].int(),it)}.thenBy {id->inventory.getValue(id)[4]?.map()?.takeIf {it[0].int()==2}?.get(1)?.num()?:MAX64+ONE}.thenBy {inventory.getValue(it)[2].long()}.thenBy {it});if(pending.isEmpty())return
        val first=priority(inventory.getValue(pending.first())[1].int(),pending.first())
        val ids=pending.filter {priority(inventory.getValue(it)[1].int(),it)==first}.take(16).sorted()
        requested.addAll(ids)
        val resume=ids.mapNotNull {id->node.repository.partial(workspace,id)?.let {listOf(id.unhex(),it.second.size)}}
        control(6,mapOf(0 to ids.map {it.unhex()},1 to resume))
    }
    private fun grant(tail:Boolean=false) {
        if(state<9)return
        val remaining=wanted.filter {it !in complete}.sumOf {id->inventory[id]?.get(2)?.int()?:0}
        val target=received+BigInteger.valueOf(minOf(256,remaining).toLong());if(target>granted)granted=target
        val current=inbound;val acknowledgments=if(current==null)emptyList() else {
            val missing=current.gaps().toMutableList();if(tail&&current.contiguous<current.total) {missing.clear();missing.add(listOf(current.contiguous,current.total))}
            listOf(listOf(current.transfer.unhex(),current.contiguous,missing))
        }
        send(2,Cbor.encode(mapOf(0 to (session.toLong() and 0xffffffffL),1 to granted,2 to 1,3 to acknowledgments)));lastStatus=now()
    }
    private fun handleStatus(data:ByteArray) {
        ensure(state>=9,1304,"Credit before authorized inventory")
        val p=Canonical.decode(data).map();ensure(p.keys==setOf(0,1,2,3));ensure(p[0].long()==session.toLong() and 0xffffffffL);Schema.uint()(p[1]);ensure(p[2].int()==1);val grant=p[1].num();if(grant>credit)credit=grant
        val entries=p[3].arr();ensure(entries.size<=32)
        for(v in entries) {val a=v.arr();ensure(a.size==3);val tid=a[0].bytes(16).hex();val out=outbound.find {it.transfer==tid}?:continue;val contiguous=a[1].int();ensure(contiguous in out.confirmed..out.offset,1304,"Invalid durable transfer offset");if(contiguous>out.confirmed){out.confirmed=contiguous;out.attempts=0}
            val ranges=a[2].arr();ensure(ranges.size<=32);var end=0;for(r in ranges){val range=r.arr();ensure(range.size==2);val from=range[0].int();val to=range[1].int();ensure(from>=end&&to>from&&to<=out.record.encoded.size,1304,"Invalid missing range");end=to;resend(out,from,minOf(to,out.offset))}
        };pump()
    }
    private fun pump() {
        while(outbound.isNotEmpty()&&node.trust().validity(outbound.first().record)!=0) {val expired=outbound.removeAt(0);node.repository.receipt(workspace,expired.record.id,peer!!,8)}
        val out=outbound.firstOrNull()?:return
        while(out.offset<out.record.encoded.size) {val size=minOf(64,out.record.encoded.size-out.offset);if(spent+BigInteger.valueOf(size.toLong())>credit)return
            spent+=BigInteger.valueOf(size.toLong());frame(out,out.offset,size,false);out.offset+=size
        }
    }
    private fun frame(out:Out,offset:Int,size:Int,retransmit:Boolean) {
        val total=out.record.encoded.size;val flags=(if(offset==0)1 else 0) or (if(offset+size==total)2 else 0) or (if(retransmit)4 else 0)
        send(1,Frame(flags,session,out.transfer,out.record.id,total,offset,out.record.encoded.copyOfRange(offset,offset+size)).encode());out.lastSent=now()
        node.repository.receipt(workspace,out.record.id,peer!!,3)
    }
    private fun resend(out:Out,from:Int,to:Int) {var at=from;while(at<to){val n=minOf(64,to-at);frame(out,at,n,true);at+=n}}
    private fun handleFrame(data:ByteArray) {
        ensure(state>=9,1304,"Data before inventory")
        val f=try {Frame.parse(data)}catch(e:MipError){if(e.code in listOf(1303,1205,1206)){onEvent?.invoke("Dropped frame: ${e.message}");grant(true);return}else throw e}
        ensure(f.session==session&&f.transfer==Fabric.transferID(f.id,peer!!,session)&&f.id in wanted,1201,"Unsolicited/mis-keyed transfer")
        if(f.id in complete){acks[f.id]?.forEach {send(0,it)};return}
        ensure(inbound==null||inbound!!.id==f.id,1304,"Multiple inbound transfers")
        if(inbound==null) {val restored=node.repository.partial(workspace,f.id);val prefix=if(restored?.first==f.total)restored.second else byteArrayOf();inbound=Inbound(f.id,f.transfer,f.total,prefix)}
        val cur=inbound!!
        // The complete first transmission was within granted credit; duplicate bytes do not consume credit.
        val previous=cur.prefix;val new=cur.accept(f)
        if(received+BigInteger.valueOf(new.toLong())>granted) {inbound=null;violations++;ensure(violations<3,1304,"Repeated credit violations");throw MipError(1304,"Receive credit exceeded")}
        received+=BigInteger.valueOf(new.toLong())
        if(!cur.complete&&cur.contiguous>previous.size)node.repository.atomic {node.repository.checkpoint(workspace,cur.id,cur.total,cur.prefix)}
        onEvent?.invoke("Transfer ${cur.id.take(8)}: ${cur.contiguous}/${cur.total} bytes")
        if(cur.complete) {
            val signed=mutableListOf<ByteArray>()
            try {
                val accepted=node.accept(cur.prefix,cur.id)
                val durable=control(8,mapOf(0 to cur.id.unhex(),1 to 1,2 to true,3 to mapOf(0 to 2,1 to node.trust().epoch,2 to 0),4 to null));signed.add(durable.encoded)
                if(accepted.applied&&node.record(cur.id)?.audience?.contains(node.id)==true) signed.add(control(8,mapOf(0 to cur.id.unhex(),1 to 3,2 to false,3 to mapOf(0 to 2,1 to node.trust().epoch,2 to 0),4 to node.id.unhex())).encoded)
            }catch(e:MipError){signed.add(control(8,mapOf(0 to cur.id.unhex(),1 to 2,2 to true,3 to mapOf(0 to 2,1 to node.trust().epoch,2 to 0),4 to null)).encoded);control(9,mapOf(0 to e.code,1 to cur.id.unhex(),2 to (e.code==1204),3 to 0));onEvent?.invoke("Object rejected ${e.code}")}
            acks[cur.id]=signed;complete.add(cur.id);node.repository.discard(workspace,cur.id);inbound=null;requestNext()
        };grant()
    }
    private fun handleAck(o:Record) {
        ensure(state>=9,1201,"ACK before inventory");val p=o.payload;val id=p[0].bytes(32).hex();val status=p[1].int();val out=outbound.find {it.record.id==id};val record=node.record(id)
        if(status==3) {ensure(id in offered&&record?.audience?.contains(peer)==true&&p[2]==false&&p[4].bytes(32).hex()==peer,1102,"Invalid destination receipt");node.repository.atomic {node.repository.receipt(workspace,id,peer!!,7,o.encoded)};onEvent?.invoke("Delivered ${id.take(12)}");return}
        if(out==null)return
        when(status) {1->{ensure(p[2]==true&&p[4]==null,1201,"Invalid relay receipt");node.repository.atomic {if(node.repository.receipts(workspace).none {it.id==id&&it.peer==peer&&it.state in listOf(5,7)})node.repository.forwarded(id);node.repository.receipt(workspace,id,peer!!,5,o.encoded)};outbound.remove(out);onEvent?.invoke("Received by relay ${id.take(12)}")};2->{node.repository.receipt(workspace,id,peer!!,9,o.encoded);outbound.remove(out)}};pump()
    }
    fun tick() {if(state>=11||state==0)return;guard {
        val currentTime=now();val elapsed=(currentTime-lastAge).coerceAtLeast(0);lastAge=currentTime
        if(state>=9&&elapsed>0)for(id in ((wanted-complete)+outbound.map {it.record.id}).toSet()) {val key="eligibleWait/$workspace/$id";val waited=node.repository.metadata(key)?.toString(Charsets.US_ASCII)?.toLongOrNull()?:0L;node.repository.metadata(key,(waited+elapsed).coerceAtMost(24*3600000L).toString().toByteArray());val record=node.record(id);if(record?.type==258){val cap=node.record(record.payload[0].bytes(32).hex());if(cap!=null){val contract=cap.payload[0].bytes(32).hex();for(n in record.payload[1].arr()){val witnessKey="witnessWait/$workspace/$contract/${n.bytes(16).hex()}";val prior=node.repository.metadata(witnessKey)?.toString(Charsets.US_ASCII)?.toLongOrNull()?:0L;node.repository.metadata(witnessKey,(prior+elapsed).coerceAtMost(24*3600000L).toString().toByteArray())}}}}
        if(state<9&&now()-started>30000)throw MipError(1302,"Authentication timeout")
        if(state>=9&&wanted.any {it !in complete}&&now()-lastStatus>=1000)grant(true)
        if(state>=9&&outbound.isEmpty()&&inbound==null&&wanted.all {it in complete}&&inventoryVersion!=node.version)publishInventory()
        val out=outbound.firstOrNull();if(out!=null&&out.offset>out.confirmed&&now()-out.lastSent>=Fabric.retry(out.attempts,out.record.id,peer!!)){resend(out,out.confirmed,out.offset);out.attempts=minOf(255,out.attempts+1)}
    }}
    val idle get()=state>=9&&state<11&&outbound.isEmpty()&&wanted.all {it in complete}
}

private object ProcessDiscovery {val nonce=ByteArray(16).also {SecureRandom().nextBytes(it)}}
