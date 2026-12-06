package org.relay.witness

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey

/** Deterministic CBOR encoder; incoming bytes are bounded and checked by mip.Canonical. */
object Cbor {
    fun encode(value: Any?): ByteArray = ByteArrayOutputStream().also { write(it, value) }.toByteArray()
    private fun head(out: ByteArrayOutputStream, major: Int, n: Long) {
        require(n >= 0)
        when {
            n < 24 -> out.write((major shl 5) or n.toInt())
            n <= 255 -> { out.write((major shl 5) or 24); out.write(n.toInt()) }
            n <= 65535 -> { out.write((major shl 5) or 25); out.write(ByteBuffer.allocate(2).putShort(n.toShort()).array()) }
            n <= 0xffffffffL -> { out.write((major shl 5) or 26); out.write(ByteBuffer.allocate(4).putInt(n.toInt()).array()) }
            else -> { out.write((major shl 5) or 27); out.write(ByteBuffer.allocate(8).putLong(n).array()) }
        }
    }
    private fun write(out: ByteArrayOutputStream, v: Any?) {
        when(v) {
            null -> out.write(0xf6)
            is Boolean -> out.write(if(v) 0xf5 else 0xf4)
            is org.relay.witness.mip.Tagged -> { head(out,6,v.tag.toLong());write(out,v.value) }
            is BigInteger -> {
                val n=if(v.signum()<0) v.negate().subtract(BigInteger.ONE) else v
                require(n.bitLength()<=64)
                if(n.bitLength()<64) { if(v.signum()<0)head(out,1,n.toLong()) else head(out,0,n.toLong()) }
                else { out.write(if(v.signum()<0)0x3b else 0x1b);out.write(n.toByteArray().takeLast(8).toByteArray()) }
            }
            is Int -> write(out, v.toLong())
            is Long -> if(v >= 0) head(out,0,v) else head(out,1,-1-v)
            is ByteArray -> { head(out,2,v.size.toLong()); out.write(v) }
            is String -> { require(v.all { it == '\n' || it.code in 32..126 }) { "MIP-1 supports printable ASCII and line breaks." }; val b=v.toByteArray(Charsets.UTF_8); head(out,3,b.size.toLong()); out.write(b) }
            is List<*> -> { head(out,4,v.size.toLong()); v.forEach { write(out,it) } }
            is Map<*,*> -> {
                val entries=v.entries.map { encode(it.key) to it.value }.sortedWith { a,b -> compareBytes(a.first,b.first) }
                head(out,5,entries.size.toLong()); entries.forEach { (k,x) -> out.write(k); write(out,x) }
            }
            else -> error("Unsupported CBOR type")
        }
    }
    fun compareBytes(a: ByteArray,b: ByteArray):Int {
        // RFC 8949 core deterministic ordering: bytewise lexicographic order of encoded keys.
        for(i in 0 until minOf(a.size,b.size)) { val c=(a[i].toInt() and 255).compareTo(b[i].toInt() and 255); if(c!=0)return c }
        return a.size.compareTo(b.size)
    }
}
fun sha(bytes:ByteArray)=MessageDigest.getInstance("SHA-256").digest(bytes)
fun hash(s:String)=sha(s.toByteArray(Charsets.UTF_8))
fun ByteArray.hex()=joinToString(""){ "%02x".format(it.toInt() and 255) }
fun String.unhex()=chunked(2).map { it.toInt(16).toByte() }.toByteArray()
fun epoch(n:Long)=mapOf(0 to 2,1 to n,2 to 0)
val trustPolicy=hash("RELAY-MIP1-TRUST-1")

object Es256 {
    val order=BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",16)
    fun fixed(n:BigInteger):ByteArray = n.toByteArray().let { b -> ByteArray(32).also { out -> val t=if(b.size>32)b.takeLast(32).toByteArray() else b; t.copyInto(out,32-t.size) } }
    fun raw(der:ByteArray):ByteArray {
        require(der[0]==0x30.toByte())
        var i=2; require(der[i++]==2.toByte()); val rn=der[i++].toInt() and 255
        val r=BigInteger(1,der.copyOfRange(i,i+rn)); i+=rn
        require(der[i++]==2.toByte()); val sn=der[i++].toInt() and 255
        var s=BigInteger(1,der.copyOfRange(i,i+sn)); if(s>order.shiftRight(1))s=order-s
        require(r.signum()>0 && r<order && s.signum()>0 && s<order)
        return fixed(r)+fixed(s)
    }
    fun der(raw:ByteArray):ByteArray {
        require(raw.size==64)
        val r=BigInteger(1,raw.copyOfRange(0,32)); val s=BigInteger(1,raw.copyOfRange(32,64))
        require(r.signum()>0 && r<order && s.signum()>0 && s<=order.shiftRight(1))
        val rb=r.toByteArray(); val sb=s.toByteArray()
        return byteArrayOf(0x30,(4+rb.size+sb.size).toByte(),2,rb.size.toByte())+rb+byteArrayOf(2,sb.size.toByte())+sb
    }
    fun publicMap(key:ECPublicKey)=mapOf(1 to 2,-1 to 1,-2 to fixed(key.w.affineX),-3 to fixed(key.w.affineY))
    fun signatureInput(protected:ByteArray,payload:ByteArray)=Cbor.encode(listOf("Signature1",protected,byteArrayOf(),payload))
    fun verify(key:ECPublicKey,protected:ByteArray,payload:ByteArray,raw:ByteArray):Boolean = runCatching {
        Signature.getInstance("SHA256withECDSA").run { initVerify(key); update(signatureInput(protected,payload)); verify(der(raw)) }
    }.getOrDefault(false)
}

enum class Verdict(val label:String,val marker:String) {
    SUPPORTED("Supported","✓"), BLOCKED("Blocked","⊘"), INCOMPLETE("Incomplete","?"), CONFLICTED("Conflicted","⇄"), STALE("Stale","◷"), UNSUPPORTED("Unsupported","i"), INVALID("Invalid","×")
}
enum class Truth { FALSE,TRUE,UNKNOWN,CONFLICT,STALE,UNSUPPORTED,INVALID }
data class Requirement(val predicate:Int,val title:String,val description:String,val number:Boolean=false)
val requirements=listOf(
    Requirement(1,"Capacity","At least 50 people",true),
    Requirement(2,"Drinking water","Water is available"),
    Requirement(3,"Generator","Generator is operational"),
    Requirement(4,"Alternative power","Alternative power is available")
)
data class Observation(val id:String,val mission:String,val predicate:Int,val value:String,val sequence:Long,val time:Long,val active:Boolean=true,val source:String="",val confirmation:Int=1,val disposition:String="",val conflicted:Boolean=false)
data class Evaluation(val values:Map<Int,Truth>,val state:Verdict,val reason:String)
fun expression(op:Int,vararg args:Any?):List<Any?> {
    val bare=listOf(op)+args.toList()
    return listOf(op,sha(Cbor.encode(bare)).copyOf(16))+args.toList()
}
fun exerciseExpression(entity:ByteArray):List<Any?> {
    fun compare(p:Int,op:Int,type:Int,value:Any,unit:Int)=expression(op,listOf(mapOf(0 to entity,1 to p)),listOf(listOf(type,value),unit))
    return expression(1,compare(1,9,1,50,2),compare(2,4,0,true,1),expression(2,compare(3,4,0,true,1),compare(4,4,0,true,1)))
}
