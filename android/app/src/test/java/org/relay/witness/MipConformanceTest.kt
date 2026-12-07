package org.relay.witness

import org.relay.witness.mip.*
import com.google.gson.*
import org.junit.Test
import org.junit.Assert.*
import java.math.BigInteger
import java.security.interfaces.ECPublicKey

class MipConformanceTest {
    private fun json(name:String)=JsonParser.parseReader(javaClass.getResourceAsStream("/vectors/$name.json")!!.reader()).asJsonObject
    private fun JsonObject.hex(k:String)=get(k).asString.unhex()
    private fun JsonElement.value():Any?=when {isJsonNull->null;isJsonArray->asJsonArray.map {it.value()};isJsonObject->asJsonObject.entrySet().associate {it.key.toInt() to it.value.value()};asJsonPrimitive.isBoolean->asBoolean;asJsonPrimitive.isNumber->BigInteger(asString);else->asString}
    private fun fails(code:Int,block:()->Unit) {try {block();fail("Expected error $code")}catch(e:MipError){assertEquals(code,e.code)}}
    @Test fun wireCoseAuthAndFabricFrozenVectors() {
        val v=json("canonical-cose");val key=Keys.parse(Canonical.decode(v.hex("cose_key_hex")))
        val record=Record.parse(v.hex("transfer_record_hex"),{key});assertEquals(v["object_id_hex"].asString,record.id)
        val tagged=Cbor.encode(Tagged(18,Canonical.decode(record.cose)))
        assertEquals(record.id,Record.parse(Record.wrap(tagged),{key}).id)
        val auth=json("auth");val transcript=Fabric.transcript(auth.hex("initiator_hello_object_hex"),auth.hex("responder_hello_object_hex"))
        assertArrayEquals(auth.hex("hello_transcript_hash_hex"),transcript)
        val digest=Fabric.authDigest(auth.hex("initiator_nonce_hex"),auth.hex("responder_nonce_hex"),auth.hex("challenge_hex"),transcript,auth["workspace_id_hex"].asString,auth["challenge_object_id_hex"].asString)
        assertArrayEquals(auth.hex("auth_input_sha256_hex"),digest);Keys.verify(key,digest,auth.hex("signature_raw_low_s_hex"),true)
        fails(1101){Keys.verify(key,sha(digest),auth.hex("signature_raw_low_s_hex"),true)}
        val f=json("fabric");val frame=Frame.parse(f.hex("frame_hex"));assertArrayEquals(f.hex("frame_hex"),frame.encode())
        val segments=Segmenter().encode(frame.encode(),f["att_value_length"].asInt)
        assertEquals(f["ble_segments_hex"].asJsonArray.map {it.asString},segments.map {it.hex()})
        val assembler=Reassembler();var result:ByteArray?=null;segments.forEach {assembler.accept(it)?.let {r->result=r}};assertArrayEquals(frame.encode(),result)
        val broken=frame.encode();broken[66]=(broken[66].toInt() xor 1).toByte();fails(1303){Frame.parse(broken)}
        val payloadBroken=frame.encode();payloadBroken[75]=(payloadBroken[75].toInt() xor 1).toByte();fails(1303){Frame.parse(payloadBroken)}
    }
    @Test fun canonicalNegativeVectorsAndUnsignedLimits() {
        for(v in json("negative")["cases"].asJsonArray.map {it.asJsonObject}.filter {it.has("cbor_hex")})fails(v["expected_error"].asInt){Canonical.decode(v.hex("cbor_hex"))}
        val max=MAX64;assertEquals(max,Canonical.decode(Cbor.encode(max)).num());assertEquals(BigInteger.valueOf(Long.MIN_VALUE),Canonical.decode(Cbor.encode(Long.MIN_VALUE)).num())
        fails(1101){Keys.parse(mapOf(1 to 2,-1 to 1,-2 to Es256.fixed(BigInteger.ONE),-3 to Es256.fixed(BigInteger.ONE)))}
        val v=json("canonical-cose");val key=Keys.parse(Canonical.decode(v.hex("cose_key_hex")));val neg=json("negative")["cases"].asJsonArray.map {it.asJsonObject}.first {it["mutation"].asString=="high_s_signature"}
        fails(1101){Keys.verify(key,Es256.signatureInput(v.hex("protected_hex"),v.hex("immutable_object_hex")),neg.hex("raw_signature_hex"))}
        fails(1002){Schema.payload(768,mapOf(0 to 0,1 to "test",2 to null,3 to 1))}
        fails(1205){Canonical.decode(ByteArray(4097))}
    }
    private data class VectorWorld(val records:Map<String,Record>,val trust:Trust,val contract:Contract,val ctx:Map<Int,Any?>,val fixture:JsonObject)
    private fun world():VectorWorld {
        val v=json("prosp-bytes");val keys=v["keys"].asJsonObject.entrySet().map {it.value.asJsonObject}.associate {o->o["device_id_hex"].asString to Keys.parse(Canonical.decode(o.hex("cose_key_hex")))}
        val records=v["objects"].asJsonObject.entrySet().associate {(_,e)->val r=Record.parse(e.asJsonObject.hex("transfer_record_hex"),{keys[it]});r.id to r}
        val authority=v["keys"].asJsonObject["authority"].asJsonObject["device_id_hex"].asString
        val t=Trust(v["workspace_id_hex"].asString,mapOf(authority to keys.getValue(authority)),records.values)
        val c=Contract(records.values.first {it.type==256});val ep=v["evaluation_epoch"].asJsonObject
        val ctx=mapOf(0 to c.scope,1 to mapOf(0 to ep["kind"].asInt,1 to ep["value"].asLong,2 to ep["uncertainty"].asInt),2 to v["time_confidence"].asInt,3 to v["policy_epoch"].asInt,4 to trustPolicy)
        return VectorWorld(records,t,c,ctx,v)
    }
    @Test fun frozenProspResidualsReductionsMergeAndInvalidation() {
        val w=world();val common=w.records.filterValues {it.type in listOf(256,770)}
        for(stage in w.fixture["stages"].asJsonArray.map {it.asJsonObject}) {
            val ids=stage["evidence"].asJsonArray.map {it.asString}.toSet()
            val extra=stage.get("invalidations")?.asJsonArray?.map {it.asString}?.toSet()?:emptySet()
            val input=common+w.records.filterKeys {it in ids||it in extra}
            val e=Prosp.evaluate(w.contract,input,w.trust,w.ctx)
            assertEquals(stage["name"].asString,stage["value"].asInt,e.value)
            assertEquals(stage["name"].asString,stage["residual_hex"].asString,Cbor.encode(e.residual.encoded()).hex())
        }
        for(o in w.records.values)when(o.type){
            257->Capsules.verifyCapsule(o,w.records,w.trust)
            261->{val p=o.payload;Capsules.verifyReduction(o,w.records.getValue(p[0].bytes(32).hex()),w.contract,w.records,w.trust)}
            262->if(o.payload[5].ids().isEmpty())Capsules.verifyMerge(o,w.records,w.trust) else fails(1501){Capsules.verifyMerge(o,w.records,w.trust)}
        }
        val rev=w.records.entries.reversed().associate {it.key to it.value};assertEquals(Prosp.evaluate(w.contract,w.records,w.trust,w.ctx).residual.encoded().let {Cbor.encode(it).hex()},Prosp.evaluate(w.contract,rev,w.trust,w.ctx).residual.encoded().let {Cbor.encode(it).hex()})
    }
    @Test fun capabilityProjectionPositiveAndNegativeVectors() {
        val f=json("capabilities")
        for(v in f["valid"].asJsonArray.map {it.asJsonObject}) {val p=Capabilities.payload("11".repeat(32),v["optional_capabilities"].asLong).toMutableMap();for((k,index) in mapOf("supported_transports" to 3,"available_transports" to 4,"connection_roles" to 5,"intelligence_flags" to 17))p[index]=v[k].asLong;Capabilities.validate(p)}
        for(v in f["invalid_expect_1201"].asJsonArray.map {it.asJsonObject}) {val coarse=v["optional_capabilities"].asLong;val p=Capabilities.payload("11".repeat(32),coarse).toMutableMap();for((k,index) in mapOf("supported_transports" to 3,"available_transports" to 4,"connection_roles" to 5,"intelligence_flags" to 17))if(v.has(k))p[index]=v[k].asLong
            fails(1201){Capabilities.validate(p);if(v.has("hello_coarse_capabilities"))ensure(coarse==v["hello_coarse_capabilities"].asLong)}
        }
    }
    @Test fun everyFrozenOperatorCaseThroughTheGeneralEvaluator() {
        val signer=JavaSigner.generate();val repo=MemoryRepository();val node=Node(signer,repo);node.createWorkspace()
        val entity=hash("operator-vector/entity");val scope=mapOf(0 to hash("operator-vector/scope"),1 to listOf(entity));val selector=mapOf(0 to entity,1 to 1)
        val credential=node.credential();var sequence=1000L
        fun record(type:Int,p:Map<Int,Any?>)=Record.create(signer,node.trust().workspace,type,BigInteger.valueOf(sequence++),p)
        for(case in json("prosp")["cases"].asJsonArray.map {it.asJsonObject}) {
            val op=case["operator"].asString;val inputs=case.get("inputs")?.asJsonArray?.map {it.asInt}?:emptyList()
            val atoms=mutableListOf<Record>();val coverages=mutableListOf<Record>()
            fun atom(value:Any?,unit:Int=0,obs:Long=100,sourceSeq:Int=1) {atoms.add(record(259,mapOf(0 to entity,1 to 1,2 to value,3 to unit,4 to signer.id.unhex(),5 to sourceSeq,6 to mapOf(0 to 0,1 to obs,2 to 0),7 to null,8 to 1,9 to hash("atom/$sequence"),10 to emptyList<Any>(),11 to credential.id.unhex())))}
            fun coverage(gap:Boolean) {coverages.add(record(260,mapOf(0 to signer.id.unhex(),1 to scope,2 to 0,3 to 100,4 to mapOf(0 to 0,1 to 0,2 to 0),5 to mapOf(0 to 0,1 to 10000,2 to 0),6 to hash("coverage"),7 to if(gap)listOf(listOf(0,1)) else emptyList<Any>())))}
            val expression:Expr=when(op) {
                "AND","OR"->Expr.make(if(op=="AND")1 else 2,*inputs.map {Expr.constant(it).encoded()}.toTypedArray())
                "THRESHOLD"->Expr.make(10,case["k"].asInt,*inputs.map {Expr.constant(it).encoded()}.toTypedArray())
                "BLOCK"->Expr.make(15,Expr.constant(inputs.single()).encoded())
                "NOT_CLOSED"->{if(inputs.single()==1)atom(listOf(0,true),1);Expr.make(3,Expr.make(11,selector).encoded())}
                "EQ","NE","LT","LE","GT","GE"->{
                    val id=mapOf("EQ" to 4,"NE" to 5,"LT" to 6,"LE" to 7,"GT" to 8,"GE" to 9).getValue(op)
                    val left=if(case.has("left_state")) {if(case["left_state"].asString=="CONFLICT"){atom(listOf(1,5),2);atom(listOf(1,6),2)};listOf(selector)} else listOf(case["left"].value(),case.get("left_unit")?.asInt?:case.get("unit")?.asInt?:2)
                    val right=listOf(case["right"].value(),case.get("right_unit")?.asInt?:case.get("unit")?.asInt?:2)
                    Expr.make(id,left,right)
                }
                "PRESENT"->{repeat(case["evidence_count"].asInt){atom(listOf(0,it==0),1)};if(case.get("closed_coverage")?.asBoolean==true)coverage(false);Expr.make(11,selector)}
                "FRESH"->{atom(listOf(0,true),1,case["observation"].asLong);Expr.make(12,selector,case["max_age"].asLong,0,2)}
                "AUTH_SOURCE"->{if(case["has_value"].asBoolean)atom(listOf(0,true),1);Expr.make(13,selector,if(case.get("role_present")?.asBoolean==true)16 else 32)}
                "COVERED"->{if(case["applicable"].asBoolean)coverage(!case["gap_free"].asBoolean);Expr.make(14,selector,signer.id.unhex())}
                else->error(op)
            }
            val c=Contract(record(256,mapOf(0 to 1,1 to "Operator vector",2 to scope,3 to expression.encoded(),4 to listOf(listOf(1,0)),5 to emptyList<Any>(),6 to listOf(listOf(1,signer.id.unhex(),true)),7 to trustPolicy,8 to emptyList<Any>(),9 to listOf(128,16,32),10 to emptyList<Any>())))
            val ctx=mapOf(0 to scope,1 to mapOf(0 to 0,1 to (case.get("evaluation")?.asLong?:150),2 to 0),2 to 2,3 to node.trust().epoch,4 to trustPolicy)
            val all=(listOf(credential,c.record)+atoms+coverages).associateBy {it.id};val result=Prosp.evaluate(c,all,node.trust(),ctx)
            assertEquals(case.toString(),case["expected"].asInt,result.value)
        }
    }

}
