package org.relay.witness

import org.relay.witness.mip.*
import org.junit.Test
import org.junit.Assert.*
import java.math.BigInteger

/** Attribute-level simulation, explicitly not a physical Bluetooth test. */
class MipExchangeTest {
    private class PairLink(val clock:()->Long) {
        data class Packet(val from:Int,val channel:Int,val bytes:ByteArray)
        val packets=java.util.ArrayDeque<Packet>();val log=mutableListOf<Pair<Int,ByteArray>>()
        var dropDataOnce=false;var duplicateData=false;var count=0
        inner class End(val side:Int):Transport {
            override var receive:((Int,ByteArray)->Unit)?=null
            override var disconnected:(()->Unit)?=null
            private val senders=mutableMapOf<Int,Segmenter>();private val assemblers=mutableMapOf<Int,Reassembler>()
            override fun send(channel:Int,bytes:ByteArray) {
                if(channel==0)log.add(side to bytes)
                for(seg in senders.getOrPut(channel){Segmenter()}.encode(bytes,20)) {
                    if(channel==1&&dropDataOnce){dropDataOnce=false;continue}
                    packets.add(Packet(side,channel,seg));if(channel==1&&duplicateData)packets.add(Packet(side,channel,seg))
                }
            }
            fun deliver(channel:Int,bytes:ByteArray) {assemblers.getOrPut(channel){Reassembler()}.accept(bytes)?.let {receive?.invoke(channel,it)}}
            override fun disconnect(){disconnected?.invoke()}
        }
        val a=End(0);val b=End(1)
        fun pump(limit:Int=100000) {var n=0;while(packets.isNotEmpty()){ensure(++n<=limit,1206,"Simulation exceeded budget");val p=packets.removeFirst();(if(p.from==0)b else a).deliver(p.channel,p.bytes);count++}}
    }
    private data class World(val a:Node,val b:Node,val c:Node)
    private fun world():World {
        val a=Node(JavaSigner.generate(),MemoryRepository());a.createWorkspace()
        val b=Node(JavaSigner.generate(),MemoryRepository());val c=Node(JavaSigner.generate(),MemoryRepository())
        b.provision(a.enroll(b.signer.key,0x13));c.provision(a.enroll(c.signer.key,0x13));return World(a,b,c)
    }
    private fun exchange(a:Node,b:Node,drop:Boolean=false):Pair<Session,Session> {
        var clock=0L;val pair=PairLink {clock};pair.dropDataOnce=drop
        val left=Session(a,pair.a,0,{clock});val right=Session(b,pair.b,1,{clock});right.start();left.start();pair.pump()
        repeat(30){if(!left.idle||!right.idle){clock+=1000;left.tick();right.tick();pair.pump()}}
        assertNull(left.error?.let {"Left ${it.code}: ${it.message}"},left.error);assertNull(right.error?.let {"Right ${it.code}: ${it.message}"},right.error)
        assertTrue("left state ${left.state}",left.idle);assertTrue("right state ${right.state}",right.idle)
        assertTrue(pair.count>0);return left to right
    }
    @Test fun threeDeviceStoreCarryForwardCapsuleAndRemoteMessage() {
        val w=world();val entity=hash("entity");val scope=mapOf(0 to hash("scope"),1 to listOf(entity))
        val contract=w.a.create(256,mapOf(0 to 1,1 to "Shelter resource exercise",2 to scope,3 to exerciseExpression(entity),4 to (1..4).map {listOf(it,0x10)},5 to emptyList<Any>(),6 to emptyList<Any>(),7 to trustPolicy,8 to emptyList<Any>(),9 to listOf(128,16,32),10 to emptyList<Any>()))
        val p0=w.a.capsule(contract.id)
        fun evidence(pred:Int,type:Int,value:Any,unit:Int) {w.a.create(259,mapOf(0 to entity,1 to pred,2 to listOf(type,value),3 to unit,4 to w.a.id.unhex(),5 to pred,6 to mapOf(0 to 2,1 to w.a.trust().epoch,2 to 0),7 to null,8 to 1,9 to hash("observation/$pred"),10 to emptyList<Any>(),11 to w.a.credential().id.unhex()))}
        evidence(1,1,60,2);evidence(2,0,true,1);evidence(3,0,true,1)
        val reduction=w.a.reduce(p0.id);assertEquals(0,w.a.evaluation(contract.id).state)
        val message=w.a.sendMessage("Supplies observed at North shelter.",w.c.id)
        exchange(w.a,w.b,true)
        assertEquals(0,w.b.evaluation(contract.id).state)
        assertTrue(w.b.stored(message.id));assertFalse(message.id in w.b.all())
        assertTrue(w.a.repository.receipts(w.a.trust().workspace).any {it.id==message.id&&it.state==5})
        assertTrue(w.a.repository.receipts(w.a.trust().workspace).none {it.id==message.id&&it.state==7})
        val bRestart=Node(w.b.signer,w.b.repository)
        exchange(w.c,bRestart)
        assertEquals(message.payload[1],w.c.all().getValue(message.id).payload[1])
        assertEquals(0,w.c.evaluation(contract.id).state)
        assertTrue(reduction.second.id in w.c.all())
        assertTrue(bRestart.repository.receipts(bRestart.trust().workspace).any {it.id==message.id&&it.state==7})
    }
    @Test fun noInventoryBeforeMutualAuthenticationAndWrongWorkspaceRejected() {
        val w=world();val stranger=Node(JavaSigner.generate(),MemoryRepository());stranger.createWorkspace();val pair=PairLink {0}
        val left=Session(w.a,pair.a);val right=Session(stranger,pair.b,1);right.start();left.start();pair.pump()
        assertTrue(left.state==12||right.state==12)
        val types=pair.log.map {Record.parse(it.second,{id->listOf(w.a,stranger).firstOrNull {n->n.id==id}?.signer?.publicKey}).type}
        assertFalse(types.any {it in listOf(2,5,6,8)})
    }
    @Test fun durableSequenceEquivocationAtomicRollbackAndOutOfOrderAcceptance() {
        val w=world();exchange(w.a,w.b)
        val p=mapOf(0 to 0,1 to "one",2 to null)
        val first=Record.create(w.a.signer,w.a.trust().workspace,768,BigInteger.valueOf(200),p,listOf(w.b.id))
        w.b.accept(first.encoded)
        val older=Record.create(w.a.signer,w.a.trust().workspace,768,BigInteger.valueOf(150),p,listOf(w.b.id));w.b.accept(older.encoded)
        val equivocation=Record.create(w.a.signer,w.a.trust().workspace,768,BigInteger.valueOf(200),mapOf(0 to 0,1 to "different",2 to null),listOf(w.b.id))
        try {w.b.accept(equivocation.encoded);fail()}catch(e:MipError){assertEquals(1105,e.code)}
        val repo=w.a.repository as MemoryRepository;val count=repo.records().size;repo.failAt="beforeCommit"
        try {w.a.sendMessage("atomic",w.b.id);fail()}catch(e:MipError){assertEquals(1204,e.code)}
        assertEquals(count,repo.records().size);repo.failAt=null
        val saved=w.a.sendMessage("atomic",w.b.id);assertTrue(w.a.stored(saved.id))
    }
    @Test fun partialJournalReopensAtDurableOffsetAndOverlapIntegrity() {
        val w=world();val bytes=ByteArray(200){it.toByte()};val id=hash("test").hex();val tid=hash("tid").copyOf(16).hex();val inbound=Inbound(id,tid,200)
        inbound.accept(Frame(1,1,tid,id,200,0,bytes.copyOf(64)))
        w.b.repository.atomic {w.b.repository.checkpoint(w.b.trust().workspace,id,200,inbound.prefix)}
        val restart=Node(w.b.signer,w.b.repository);val p=restart.repository.partial(restart.trust().workspace,id)!!
        assertEquals(64,p.second.size)
        val resumed=Inbound(id,tid,200,p.second);assertEquals(0,resumed.accept(Frame(5,1,tid,id,200,0,bytes.copyOf(64))))
        try {resumed.accept(Frame(5,1,tid,id,200,0,ByteArray(64)));fail()}catch(e:MipError){assertEquals(1303,e.code)}
    }
    @Test fun unverifiedForgeryDoesNotPoisonObjectIdOrSequenceAfterCredentialArrives() {
        val w=world();val o=w.c.create(259,mapOf(0 to hash("entity"),1 to 1,2 to listOf(0,true),3 to 1,4 to w.c.id.unhex(),5 to 1,6 to mapOf(0 to 2,1 to w.c.trust().epoch,2 to 0),7 to null,8 to 1,9 to hash("observation"),10 to emptyList<Any>(),11 to w.c.credential().id.unhex()))
        val altered=o.encoded.clone();altered[altered.lastIndex]=(altered.last().toInt() xor 1).toByte()
        val pending=w.b.accept(altered);assertEquals(listOf(w.c.credential().id),pending.missing);assertFalse(pending.applied)
        w.b.accept(w.c.credential().encoded)
        assertFalse(w.b.stored(o.id))
        w.b.accept(o.encoded)
        assertTrue(w.b.stored(o.id));assertTrue(o.id in w.b.all())
    }

    @Test fun refreshedInventoryDeliversNewMessageWithoutReconnect() {
        val w=world();var clock=0L;val link=PairLink {clock};val a=Session(w.a,link.a,0,{clock});val b=Session(w.b,link.b,1,{clock});b.start();a.start();link.pump()
        assertTrue(a.idle&&b.idle)
        val message=w.a.sendMessage("Created during the active session",w.b.id)
        repeat(5){clock+=1000;a.tick();b.tick();link.pump()}
        assertNull(a.error?.message,a.error);assertNull(b.error?.message,b.error)
        assertEquals(message.payload[1],w.b.all().getValue(message.id).payload[1])
        assertTrue(w.a.repository.receipts(w.a.trust().workspace).any {it.id==message.id&&it.state==7})
    }

}
