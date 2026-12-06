package org.relay.witness.mip

import org.relay.witness.*
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer

object Fabric {
    fun crc(bytes:ByteArray):Int {var crc=-1;for(b in bytes){crc=crc xor (b.toInt() and 255);repeat(8){crc=(crc ushr 1) xor if(crc and 1!=0)0x82f63b78.toInt() else 0}};return crc.inv()}
    fun sessionID(a:ByteArray,b:ByteArray)=ByteBuffer.wrap(sha(a+b).copyOf(4)).int
    fun transferID(objectId:String,sender:String,session:Int)=sha(objectId.unhex()+sender.unhex()+ByteBuffer.allocate(4).putInt(session).array()).copyOf(16).hex()
    fun transcript(a:ByteArray,b:ByteArray)=sha(a+b+byteArrayOf(1,0))
    fun authDigest(a:ByteArray,b:ByteArray,challenge:ByteArray,transcript:ByteArray,workspace:String,challengeId:String)=sha("RELAY-AUTH-1".toByteArray()+a+b+challenge+transcript+workspace.unhex()+challengeId.unhex())
    fun temporary(secret:ByteArray,boot:ByteArray,seconds:Long)=Keys.hmac(secret,boot+ByteBuffer.allocate(8).putLong(seconds/900).array()).copyOf(16)
    fun retry(attempt:Int,id:String,peer:String):Long {val a=attempt.coerceIn(0,255);val h=sha(id.unhex()+peer.unhex()+byteArrayOf(a.toByte()));return minOf(300,1 shl minOf(a,8))*1000L+(((h[0].toInt() and 255) shl 8)+(h[1].toInt() and 255))%1000}
}
data class Frame(val flags:Int,val session:Int,val transfer:String,val id:String,val total:Int,val offset:Int,val payload:ByteArray) {
    fun encode():ByteArray {
        val header=ByteBuffer.allocate(66).put(0x52).put(0x4c).put(1).put(flags.toByte()).putInt(session).put(transfer.unhex()).put(id.unhex()).putInt(total).putInt(offset).putShort(payload.size.toShort()).array()
        return header+ByteBuffer.allocate(4).putInt(Fabric.crc(header)).array()+payload+sha(payload)
    }
    companion object {
        fun parse(bytes:ByteArray,limit:Int=4096,fragment:Int=64):Frame {
            ensure(bytes.size>=102&&bytes.size<=102+fragment,1206,"Frame byte limit")
            val b=ByteBuffer.wrap(bytes);ensure(b.get()==0x52.toByte()&&b.get()==0x4c.toByte()&&b.get()==1.toByte(),1303,"Fabric header")
            val flags=b.get().toInt() and 255;ensure(flags and 0xf8==0,1303)
            val session=b.int;val transfer=ByteArray(16).also {b.get(it)}.hex();val id=ByteArray(32).also {b.get(it)}.hex();val total=b.int;val offset=b.int;val length=b.short.toInt() and 65535;val crc=b.int
            ensure(total in 1..limit,1205,"Frame object limit");ensure(offset>=0&&length in 1..fragment&&offset.toLong()+length<=total&&bytes.size==102+length,1303,"Frame bounds")
            ensure(flags and 1==(if(offset==0)1 else 0)&&flags and 2==(if(offset+length==total)2 else 0),1303,"FIRST/FINAL mismatch")
            ensure(Fabric.crc(bytes.copyOf(66))==crc,1303,"CRC-32C mismatch")
            val payload=ByteArray(length).also {b.get(it)};val hash=ByteArray(32).also {b.get(it)};ensure(sha(payload).contentEquals(hash),1303,"Fragment digest mismatch")
            return Frame(flags,session,transfer,id,total,offset,payload)
        }
    }
}
class Segmenter {
    private var sequence=0
    fun encode(value:ByteArray,att:Int=20):List<ByteArray> {
        ensure(att>=20,1206);val chunk=att-5;val count=(value.size+chunk-1)/chunk;ensure(count in 1..255,1206,"Segment count")
        val seq=sequence;sequence=(sequence+1) and 65535
        return (0 until count).map {i->byteArrayOf(((if(i==0)1 else 0) or if(i==count-1)2 else 0).toByte(),(seq ushr 8).toByte(),seq.toByte(),i.toByte(),count.toByte())+value.copyOfRange(i*chunk,minOf(value.size,(i+1)*chunk))}
    }
}
class Reassembler(private val limit:Int=4096) {
    private var sequence=-1;private var next=0;private var count=0;private var out=ByteArrayOutputStream()
    var discarded=0;private set
    fun accept(v:ByteArray):ByteArray? {
        fun discard():ByteArray? {discarded++;sequence=-1;next=0;out.reset();return null}
        if(v.size<6)return discard()
        val flags=v[0].toInt() and 255;val seq=((v[1].toInt() and 255) shl 8) or (v[2].toInt() and 255);val index=v[3].toInt() and 255;val total=v[4].toInt() and 255
        if(total==0||index>=total||flags!=(if(index==0)1 else 0) or (if(index==total-1)2 else 0))return discard()
        if(index==0) {if(next>0)discarded++;sequence=seq;next=0;count=total;out.reset()}
        if(seq!=sequence||index!=next||count!=total||out.size()+v.size-5>limit)return discard()
        out.write(v,5,v.size-5);next++
        if(next==count) {val result=out.toByteArray();sequence=-1;next=0;out.reset();return result};return null
    }
}
class Inbound(val id:String,val transfer:String,val total:Int,prefix:ByteArray=byteArrayOf()) {
    private val data=ByteArray(total);private val held=BooleanArray(total)
    init {ensure(total in 1..4096&&prefix.size<=total,1206);prefix.copyInto(data);prefix.indices.forEach {held[it]=true}}
    val contiguous:Int get()=held.indexOfFirst {!it}.let {if(it<0)total else it}
    val complete get()=contiguous==total
    val prefix get()=data.copyOf(contiguous)
    fun accept(f:Frame):Int {ensure(f.id==id&&f.total==total&&f.transfer==transfer,1303,"Transfer identity mismatch");var n=0;f.payload.forEachIndexed {i,b->val p=f.offset+i;if(held[p])ensure(data[p]==b,1303,"Overlapping bytes differ") else n++};f.payload.forEachIndexed {i,b->data[f.offset+i]=b;held[f.offset+i]=true};return n}
    fun gaps():List<List<Int>> {val hi=held.indexOfLast {it}+1;val ranges=mutableListOf<List<Int>>();var i=0;while(i<hi){if(held[i])i++ else {val start=i;while(i<hi&&!held[i])i++;ranges.add(listOf(start,i))}};return ranges.take(32)}
}
