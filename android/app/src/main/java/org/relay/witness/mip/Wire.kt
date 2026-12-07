package org.relay.witness.mip

import org.relay.witness.*
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.*
import java.security.interfaces.ECPublicKey
import java.security.spec.*
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

class MipError(val code:Int,override val message:String):Exception(message)
fun ensure(ok:Boolean,code:Int=1201,message:String="Invalid protocol object") {if(!ok)throw MipError(code,message)}
val ZERO=BigInteger.ZERO
val ONE=BigInteger.ONE
val MAX64=ONE.shiftLeft(64)-ONE
val MAX32=ONE.shiftLeft(32)-ONE
fun Any?.num():BigInteger=when(this) {is BigInteger->this;is Int->BigInteger.valueOf(toLong());is Long->BigInteger.valueOf(this);else->throw MipError(1201,"Expected integer")}
fun Any?.int():Int {val n=num();ensure(n.bitLength()<32);return n.toInt()}
fun Any?.long():Long {val n=num();ensure(n>=ZERO&&n.bitLength()<64);return n.toLong()}
fun Any?.bytes(n:Int?=null):ByteArray {ensure(this is ByteArray && (n==null || size==n));return this as ByteArray}
fun Any?.arr():List<Any?> {ensure(this is List<*>);return this as List<Any?>}
@Suppress("UNCHECKED_CAST") fun Any?.map():Map<Int,Any?> {ensure(this is Map<*,*> && keys.all {it is Int});return this as Map<Int,Any?>}
fun Any?.text():String {ensure(this is String);return this as String}
fun Any?.bool():Boolean {ensure(this is Boolean);return this as Boolean}
fun Any?.ids():List<String> = arr().map {it.bytes(32).hex()}
fun sortedIds(ids:Collection<String>)=ids.distinct().sorted().map {it.unhex()}
fun same(a:Any?,b:Any?)=Cbor.encode(a).contentEquals(Cbor.encode(b))
data class Tagged(val tag:Int,val value:Any?)
object Canonical {
    fun decode(bytes:ByteArray,max:Int=4096):Any? {
        ensure(bytes.size<=max,1205,"Object exceeds byte limit")
        var i=0;var items=0
        fun take(n:Int):ByteArray {ensure(n>=0&&n<=bytes.size-i,1207,"Truncated CBOR");return bytes.copyOfRange(i,i+n).also {i+=n}}
        fun read(depth:Int):Any? {
            ensure(depth<=24&&++items<=4096,1206,"CBOR nesting or item limit")
            val lead=take(1)[0].toInt() and 255;val major=lead ushr 5;val ai=lead and 31
            ensure(ai<28,1207,"Indefinite or reserved CBOR encoding")
            val n=if(ai<24)BigInteger.valueOf(ai.toLong()) else BigInteger(1,take(1 shl (ai-24))).also {ensure(it>=when(ai){24->BigInteger.valueOf(24);25->BigInteger.valueOf(256);26->ONE.shiftLeft(16);else->ONE.shiftLeft(32)},1207,"Non-shortest CBOR integer")}
            fun length():Int {ensure(n<=BigInteger.valueOf(max.toLong()),1206,"CBOR allocation limit");return n.toInt()}
            fun narrow(v:BigInteger):Any=if(v.bitLength()<31)v.toInt() else if(v.bitLength()<63)v.toLong() else v
            return when(major) {
                0->narrow(n)
                1->narrow(-ONE-n)
                2->take(length())
                3->{val raw=take(length());val s=try {Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(raw)).toString()}catch(e:Exception){throw MipError(1201,"Invalid UTF-8")};ensure(s.all {it=='\n'||it.code in 32..126},1201,"Text outside MIP-1 ASCII");s}
                4->{val count=length();ensure(count<=4096,1206);List(count){read(depth+1)}}
                5->{val count=length();val m=linkedMapOf<Any?,Any?>();var prior:ByteArray?=null
                    repeat(count) {val start=i;val k=read(depth+1);val kb=bytes.copyOfRange(start,i)
                        ensure(m.keys.none {same(it,k)},1201,"Duplicate CBOR map key")
                        ensure(prior==null||Cbor.compareBytes(prior!!,kb)<0,1207,"Noncanonical map order");prior=kb;m[k]=read(depth+1)};m}
                6->{ensure(n==BigInteger.valueOf(18),1207,"Unsupported CBOR tag");Tagged(18,read(depth+1))}
                7->when(ai){20->false;21->true;22->null;else->throw MipError(1207,"Float/simple CBOR prohibited")}
                else->throw MipError(1207,"CBOR type")
            }
        }
        val v=read(0);ensure(i==bytes.size,1207,"Trailing CBOR bytes");ensure(Cbor.encode(v).contentEquals(bytes),1207,"Noncanonical CBOR");return v
    }
}
interface Signer {
    val publicKey:ECPublicKey
    val key:Map<Int,Any?> get()=Es256.publicMap(publicKey)
    val id:String get()=sha(Cbor.encode(key)).hex()
    fun sign(input:ByteArray,prehashed:Boolean=false):ByteArray
}
class JavaSigner(private val pair:KeyPair):Signer {
    override val publicKey get()=pair.public as ECPublicKey
    override fun sign(input:ByteArray,prehashed:Boolean):ByteArray=Signature.getInstance(if(prehashed)"NONEwithECDSA" else "SHA256withECDSA").run {initSign(pair.private);update(input);Es256.raw(sign())}
    companion object {fun generate()=JavaSigner(KeyPairGenerator.getInstance("EC").apply {initialize(ECGenParameterSpec("secp256r1"))}.generateKeyPair())}
}
object Keys {
    private val params=AlgorithmParameters.getInstance("EC").apply {init(ECGenParameterSpec("secp256r1"))}.getParameterSpec(ECParameterSpec::class.java)
    fun parse(v:Any?):ECPublicKey {
        val m=v.map();ensure(m.keys==setOf(1,-1,-2,-3),1101,"COSE_Key schema")
        ensure(m[1].num()==BigInteger.valueOf(2)&&m[-1].num()==ONE,1101,"P-256 EC2 key required")
        val x=BigInteger(1,m[-2].bytes(32));val y=BigInteger(1,m[-3].bytes(32));val p=(params.curve.field as ECFieldFp).p
        ensure(x<p&&y<p&& y.pow(2).mod(p)==(x.pow(3)+params.curve.a*x+params.curve.b).mod(p),1101,"Point is not on P-256")
        return try {KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(x,y),params)) as ECPublicKey}catch(e:Exception){throw MipError(1101,"Invalid public key")}
    }
    fun id(k:ECPublicKey)=sha(Cbor.encode(Es256.publicMap(k))).hex()
    fun verify(k:ECPublicKey,input:ByteArray,signature:ByteArray,prehashed:Boolean=false) {
        val valid=runCatching {Signature.getInstance(if(prehashed)"NONEwithECDSA" else "SHA256withECDSA").run {initVerify(k);update(input);verify(Es256.der(signature))}}.getOrDefault(false)
        ensure(valid,1101,"Signature validation failed")
    }
    fun hmac(secret:ByteArray,data:ByteArray)=Mac.getInstance("HmacSHA256").run {init(SecretKeySpec(secret,"HmacSHA256"));doFinal(data)}
}
data class Record(val id:String,val envelope:Map<Int,Any?>,val cose:ByteArray,val encoded:ByteArray,val payloadBytes:ByteArray) {
    val type get()=envelope[1].int()
    val workspace get()=envelope[2].bytes(32).hex()
    val origin get()=envelope[3].bytes(32).hex()
    val sequence get()=envelope[4].num()
    val payload get()=envelope[6].map()
    val audience:List<String>? get()=envelope[7]?.let {if(it is ByteArray)listOf(it.hex()) else it.ids()}
    fun addressed(device:String)=audience==null||device in audience!! // origin does not bypass audience
    companion object {
        fun create(signer:Signer,workspace:String,type:Int,seq:BigInteger,payload:Map<Int,Any?>,audience:List<String>?=null):Record {
            val env=linkedMapOf<Int,Any?>(0 to listOf(1,0),1 to type,2 to workspace.unhex(),3 to signer.id.unhex(),4 to seq,5 to 1,6 to payload,10 to 0)
            if(audience!=null)env[7]=if(audience.size==1)audience.single().unhex() else sortedIds(audience)
            Schema.envelope(env);Schema.payload(type,payload)
            val bytes=Cbor.encode(env);val protected=Cbor.encode(mapOf(1 to -7,3 to "application/relay+cbor",4 to signer.id.unhex()))
            val signature=signer.sign(Es256.signatureInput(protected,bytes));Keys.verify(signer.publicKey,Es256.signatureInput(protected,bytes),signature)
            val cose=Cbor.encode(listOf(protected,emptyMap<Int,Any>(),bytes,signature));val id=sha(bytes).hex()
            val record=Cbor.encode(mapOf(0 to id.unhex(),1 to cose));ensure(record.size<=if(type<=10)3072 else 4096,1205)
            return Record(id,env,cose,record,bytes)
        }
        fun wrap(cose:ByteArray):ByteArray {
            val parsed=Canonical.decode(cose);val a=(if(parsed is Tagged)parsed.value else parsed).arr();ensure(a.size==4)
            return Cbor.encode(mapOf(0 to sha(a[2].bytes()),1 to cose))
        }
        fun parse(data:ByteArray,resolve:(String)->ECPublicKey?,verify:Boolean=true):Record {
            val outer=Canonical.decode(data).map();ensure(outer.keys==setOf(0,1));val id=outer[0].bytes(32).hex();val cose=outer[1].bytes()
            val tagged=Canonical.decode(cose);val a=(if(tagged is Tagged)tagged.value else tagged).arr();ensure(a.size==4)
            ensure(a[1].map().isEmpty());val protected=a[0].bytes();val h=Canonical.decode(protected).map()
            ensure(h.keys==setOf(1,3,4)&&h[1].num()==BigInteger.valueOf(-7)&&h[3]=="application/relay+cbor",1101,"COSE protected headers")
            val bytes=a[2].bytes();val env=Canonical.decode(bytes).map();Schema.envelope(env)
            ensure(sha(bytes).hex()==id,1201,"Object ID mismatch");ensure(h[4].bytes(32).contentEquals(env[3].bytes(32)),1101,"Signer key ID mismatch")
            val obj=Record(id,env,cose,data,bytes)
            if(verify) {
                val key=if(obj.type==1)Keys.parse(obj.payload[5]) else resolve(obj.origin)?:throw MipError(1202,"Signer key not yet available")
                ensure(Keys.id(key)==obj.origin,1101,"Public key/device ID mismatch")
                Keys.verify(key,Es256.signatureInput(protected,bytes),a[3].bytes(64))
            } else a[3].bytes(64)
            Schema.payload(obj.type,obj.payload);ensure(data.size<=if(obj.type<=10)3072 else 4096,1205)
            return obj
        }
    }
}
