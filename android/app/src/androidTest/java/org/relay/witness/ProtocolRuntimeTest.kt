package org.relay.witness

import android.database.sqlite.SQLiteDatabase
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Test
import org.junit.Assert.*
import org.junit.runner.RunWith
import org.relay.witness.mip.*
import java.security.KeyStore
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class ProtocolRuntimeTest {
    @Test fun androidKeystorePrehashedAuthenticationUsesExactlyOneDigest() {
        val alias="relay-test-${UUID.randomUUID()}"
        try {
            val signer=AndroidSigner(alias);val digest=hash("prehashed authentication input")
            Keys.verify(signer.publicKey,digest,signer.sign(digest,true),true)
            val signed=signer.sign(digest,true)
            try {Keys.verify(signer.publicKey,sha(digest),signed,true);fail()}catch(e:MipError){assertEquals(1101,e.code)}
            val ks=KeyStore.getInstance("AndroidKeyStore").apply {load(null)}
            assertNull(ks.getKey(alias,null).encoded)
        }finally {KeyStore.getInstance("AndroidKeyStore").apply {load(null);deleteEntry(alias)}}
    }
    @Test fun sqliteCommitFaultSequenceRollbackAndPartialRecovery() {
        val context=InstrumentationRegistry.getInstrumentation().targetContext
        val file=java.io.File(context.cacheDir,"mip-fault-${UUID.randomUUID()}.db")
        val signer=JavaSigner.generate();var db=SQLiteDatabase.openOrCreateDatabase(file,null)
        try {
            val repo=SqlRepository(db);val node=Node(signer,repo);node.createWorkspace()
            val count=repo.records().size;repo.failBeforeCommit=true
            try {node.create(768,mapOf(0 to 0,1 to "must roll back",2 to null));fail()}catch(e:MipError){assertEquals(1204,e.code)}
            assertEquals(count,repo.records().size);repo.failBeforeCommit=false
            val saved=node.create(768,mapOf(0 to 0,1 to "durable",2 to null));val id=hash("partial").hex()
            repo.atomic {repo.checkpoint(node.trust().workspace,id,200,ByteArray(64){it.toByte()})}
            val workspace=node.trust().workspace;db.close();db=SQLiteDatabase.openOrCreateDatabase(file,null)
            val reopened=SqlRepository(db);val recovered=Node(signer,reopened)
            assertTrue(recovered.stored(saved.id));assertEquals(64,reopened.partial(workspace,id)!!.second.size)
            assertEquals("durable",recovered.all().getValue(saved.id).payload[1])
        }finally {db.close();SQLiteDatabase.deleteDatabase(file)}
    }
    @Test fun androidIdentityCompletesMutualAuthenticationAndSignedDestinationReceipt() {
        val alias="relay-test-${UUID.randomUUID()}";val context=InstrumentationRegistry.getInstrumentation().targetContext
        val file=java.io.File(context.cacheDir,"mip-exchange-${UUID.randomUUID()}.db");val db=SQLiteDatabase.openOrCreateDatabase(file,null)
        try {
            val a=Node(AndroidSigner(alias),SqlRepository(db));a.createWorkspace()
            val b=Node(JavaSigner.generate(),MemoryRepository());b.provision(a.enroll(b.signer.key,3))
            val message=a.sendMessage("Android runtime delivery test",b.id)
            val pending=java.util.ArrayDeque<Triple<Int,Int,ByteArray>>()
            class End(val side:Int):Transport {
                override var receive:((Int,ByteArray)->Unit)?=null
                override var disconnected:(()->Unit)?=null
                val encoders=mutableMapOf<Int,Segmenter>();val decoders=mutableMapOf<Int,Reassembler>()
                override fun send(channel:Int,bytes:ByteArray) {encoders.getOrPut(channel){Segmenter()}.encode(bytes,20).forEach {pending.add(Triple(side,channel,it))}}
                override fun disconnect() {disconnected?.invoke()}
            }
            val left=End(0);val right=End(1);var clock=0L
            val first=Session(a,left,0,{clock});val second=Session(b,right,1,{clock});second.start();first.start()
            fun pump() {var steps=0;while(pending.isNotEmpty()){assertTrue(++steps<100000);val (from,ch,bytes)=pending.removeFirst();val to=if(from==0)right else left;to.decoders.getOrPut(ch){Reassembler()}.accept(bytes)?.let {to.receive?.invoke(ch,it)}}}
            pump();repeat(10){if(!first.idle||!second.idle){clock+=1000;first.tick();second.tick();pump()}}
            assertNull(first.error?.message,first.error);assertNull(second.error?.message,second.error)
            assertTrue(first.idle&&second.idle)
            assertEquals(message.payload[1],b.all().getValue(message.id).payload[1])
            val receipt=a.repository.receipts(a.trust().workspace).single {it.id==message.id&&it.peer==b.id}
            assertEquals(7,receipt.state);assertNotNull(receipt.ack)
            val signedReceipt=Record.parse(receipt.ack!!,{a.key(it)})
            assertEquals(b.id,signedReceipt.origin);assertEquals(3,signedReceipt.payload[1].int())
        }finally {db.close();SQLiteDatabase.deleteDatabase(file);KeyStore.getInstance("AndroidKeyStore").apply {load(null);deleteEntry(alias)}}
    }
}
