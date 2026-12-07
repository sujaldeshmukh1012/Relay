package org.relay.witness.mip

import org.relay.witness.*
import java.math.BigInteger

typealias Check=(Any?)->Unit
object Schema {
    fun uint(max:BigInteger=MAX64):Check = {v->ensure(v.num() in ZERO..max)}
    fun u(max:Long)=uint(BigInteger.valueOf(max))
    val bool:Check={it.bool();Unit}
    val nil:Check={ensure(it==null)}
    fun bytes(lo:Int,hi:Int=lo):Check={ensure(it.bytes().size in lo..hi)}
    fun text(lo:Int,hi:Int):Check={ensure(it.text().toByteArray().size in lo..hi);ensure(it.text().all {c->c=='\n'||c.code in 32..126})}
    fun array(check:Check,lo:Int,hi:Int,sorted:Boolean=false):Check={v->val a=v.arr();ensure(a.size in lo..hi);a.forEach(check);if(sorted)ensure(a.zipWithNext().all {(x,y)->Cbor.compareBytes(Cbor.encode(x),Cbor.encode(y))<0},1201,"Set is not sorted/unique")}
    fun tuple(vararg checks:Check):Check={v->val a=v.arr();ensure(a.size==checks.size);a.zip(checks.toList()).forEach {(x,c)->c(x)}}
    fun nullable(check:Check):Check={if(it!=null)check(it)}
    val b32=bytes(32)
    val refs=array(b32,0,64,true)
    val epoch:Check={v->val m=v.map();ensure(m.keys==setOf(0,1,2));u(2)(m[0]);uint()(m[1]);uint(MAX32)(m[2])}
    val scope:Check={v->val m=v.map();ensure(m.keys==setOf(0,1));b32(m[0]);array(b32,0,32,true)(m[1])}
    val context:Check={v->val m=v.map();ensure(m.keys==setOf(0,1,2,3,4));scope(m[0]);epoch(m[1]);u(2)(m[2]);uint()(m[3]);b32(m[4])}
    val fixed:Check={v->val a=v.arr();ensure(a.size==2);val c=a[0].num();val e=a[1].int();ensure(c.bitLength()<=63&&e in -9..9);ensure(if(c==ZERO)e==0 else c.mod(BigInteger.TEN)!=ZERO||e==9)}
    val typed:Check={v->val a=v.arr();ensure(a.size==2);when(a[0].int()){0->bool(a[1]);1->ensure(a[1].num() in BigInteger.valueOf(Long.MIN_VALUE)..BigInteger.valueOf(Long.MAX_VALUE));2->fixed(a[1]);3->text(0,128)(a[1]);4->bytes(0,256)(a[1]);else->throw MipError(1201,"Typed value")}}
    val selector:Check={v->val m=v.map();ensure(m.keys==setOf(0,1));b32(m[0]);uint(MAX32)(m[1])}
    val expr:Check={v->val a=v.arr();ensure(a.size>=3);u(255)(a[0]);bytes(16)(a[1])}
    fun fields(value:Any?,checks:Map<Int,Check>,optional:Boolean=true) {
        val m=value.map()
        for(k in m.keys) {ensure(k>=0&&k<=if(optional)255 else checks.keys.max(),1201,"Map key outside registry");if(k !in checks)ensure(optional&&k>=128,1002,"Unknown mandatory field $k")}
        for((k,c) in checks) {ensure(m.containsKey(k),1201,"Missing field $k");c(m[k])}
    }
    fun envelope(e:Map<Int,Any?>) {
        val allowed=setOf(0,1,2,3,4,5,6,7,8,9,10)
        e.keys.forEach {ensure(it in 0..255);if(it !in allowed)ensure(it>=128,1002,"Unknown envelope field")}
        for(k in listOf(0,1,2,3,4,5,6,10))ensure(e.containsKey(k))
        ensure(same(e[0],listOf(1,0)),1001,"Protocol version");u(65535)(e[1]);b32(e[2]);b32(e[3]);uint()(e[4]);ensure(e[5].int()==1,1002,"Schema version");e[6].map();ensure(e[10].int()==0,1002,"Extension flags")
        if(7 in e) {if(e[7] is ByteArray)b32(e[7]) else array(b32,1,16,true)(e[7])}
        if(8 in e)epoch(e[8]);if(9 in e)epoch(e[9])
        val zero=e[2].bytes().all {it==0.toByte()};ensure(if(e[1].int()==1)zero else !zero,1201,"Workspace ID use")
    }
    fun payload(type:Int,p:Map<Int,Any?>) {
        val u32=uint(MAX32);val u64=uint();val u16=u(65535);val b16=bytes(16);val empty=array(nil,0,0)
        val checks:Map<Int,Check> = when(type) {
            1->mapOf(0 to array(tuple(u(255),u(255),u(255)),1,4),1 to b32,2 to b16,3 to u64,4 to u16,5 to {Keys.parse(it);Unit},6 to u(1))
            2->mapOf(0 to b32,1 to array(u16,0,64,true),2 to bytes(97),3 to u32,4 to u32,5 to u(255),6 to u16,7 to u32,8 to u(255),9 to bytes(2),10 to u16,11 to u(255),12 to u16,13 to u16,14 to u16,15 to u16,16 to u16,17 to u16,18 to u32,19 to u64)
            3->(0..3).associateWith {b32}
            4->mapOf(0 to b32,1 to bytes(64),2 to bytes(1,2048),3 to u64)
            5->mapOf(0 to u32,1 to bool,2 to array(tuple(b32,u16,u32,u(255),nullable(epoch)),0,32,true))
            6->mapOf(0 to array(b32,1,16,true),1 to array(tuple(b32,u32),0,16,true))
            8->mapOf(0 to b32,1 to u(3),2 to bool,3 to epoch,4 to nullable(b32))
            9->mapOf(0 to u16,1 to nullable(b32),2 to bool,3 to u16)
            10->mapOf(0 to u16,1 to u64)
            256->mapOf(0 to u32,1 to text(1,256),2 to scope,3 to expr,4 to array(tuple(u32,u32),0,32,true),5 to array(tuple(u32,u64,u(2),u(2)),0,32,true),6 to array(tuple(u32,b32,bool),0,32,true),7 to b32,8 to empty,9 to tuple(u16,u(255),u16),10 to array(b16,0,32,true))
            257->mapOf(0 to b32,1 to u32,2 to scope,3 to context,4 to expr,5 to array(b16,0,128,true),6 to array(b16,0,128,true),7 to refs,8 to refs,9 to refs,10 to refs,11 to refs,12 to nullable(epoch),13 to u(255),14 to refs)
            258->mapOf(0 to b32,1 to array(b16,1,32,true),2 to array(u32,1,32,true),3 to array(b32,0,32,true),4 to nullable(tuple(u32,u64,u(2),u(2))),5 to nullable(tuple(u32,b32,bool)),6 to u32,7 to epoch)
            259->mapOf(0 to b32,1 to u32,2 to typed,3 to u16,4 to b32,5 to u64,6 to epoch,7 to nil,8 to u(2),9 to b32,10 to refs,11 to b32)
            260->mapOf(0 to b32,1 to scope,2 to u64,3 to u64,4 to epoch,5 to epoch,6 to b32,7 to array(tuple(u64,u64),0,32,true))
            261->mapOf(0 to b32,1 to b32,2 to context,3 to b32,4 to expr,5 to array(b16,1,128,true),6 to refs,7 to refs,8 to refs)
            262->mapOf(0 to b32,1 to context,2 to array(b32,2,16,true),3 to refs,4 to refs,5 to refs,6 to b32)
            263->mapOf(0 to array(b32,1,64,true),1 to scope,2 to u16,3 to refs,4 to epoch,5 to refs,6 to u(0))
            264->mapOf(0 to b32,1 to scope,2 to context,3 to u(6),4 to u(6),5 to refs,6 to refs,7 to refs,8 to nullable(b32),9 to epoch)
            768->mapOf(0 to u(0),1 to text(0,1024),2 to nullable(b32))
            770->mapOf(0 to u(4),1 to u64,2 to b32,3 to u32,4 to epoch,5 to nullable(epoch),6 to nullable {Keys.parse(it);Unit},7 to u16)
            else->throw MipError(1002,"Message type $type is not MIP-1")
        }
        fields(p,checks)
        when(type) {
            1->{ensure(p[4].int()>=64);p[0].arr().forEach {v->val a=v.arr();ensure(a[1].int()<=a[2].int())};val coarse=p[3].long();ensure(coarse ushr 18==0L && coarse and 7==7L && coarse ushr 16 and 3!=0L)}
            2->Capabilities.validate(p)
            6->{val ids=p[0].ids();ensure(p[1].arr().all {it.arr()[0].bytes(32).hex() in ids})}
            260->{ensure(p[2].num()<=p[3].num());val gaps=p[7].arr().map {it.arr()};ensure(gaps.all {it[0].num()<=it[1].num()});ensure(gaps.zipWithNext().all {(a,b)->a[1].num()<=b[0].num()})}
            770->{if(p[0].int() in listOf(0,3)) {ensure(p[6]!=null);ensure(Keys.id(Keys.parse(p[6]))==p[2].bytes(32).hex(),1201,"Credential key/subject binding")}}
        }
    }
}
object Capabilities {
    val requiredTypes=(1..6).toList()+listOf(7,8,9,10)+(256..264).toList()+listOf(768,770)
    const val CENTRAL=65543L
    const val PERIPHERAL=131079L
    fun bits(types:List<Int>,size:Int)=ByteArray(size).also {b->types.forEach {b[it/8]=(b[it/8].toInt() or (1 shl (it%8))).toByte()}}
    fun payload(id:String,coarse:Long=CENTRAL):Map<Int,Any?> = mapOf(0 to id.unhex(),1 to listOf(1),2 to bits(requiredTypes,97),3 to 1,4 to 1,5 to (coarse ushr 16 and 3).toInt(),6 to 64,7 to 4096,8 to 1,9 to byteArrayOf(-1,-1),10 to 128,11 to 16,12 to 32,13 to 64,14 to 32,15 to 1,16 to 1,17 to 0,18 to coarse,19 to 0)
    fun validate(p:Map<Int,Any?>) {
        val c=p[18].long();ensure(c ushr 18==0L&&c and 7==7L&&c ushr 16 and 3!=0L)
        val supported=(c ushr 2) and 31
        ensure(p[3].long()==supported&&p[4].long() and supported.inv()==0L&&p[5].long() and (c ushr 16 and 3).inv()==0L&&p[17].long()==(c ushr 12 and 7),1201,"Capability projection")
    }
    fun negotiate(p:Map<Int,Any?>,helloCoarse:Long,localRole:Int):Int {
        validate(p);ensure(p[18].long()==helloCoarse,1201,"HELLO/capabilities mismatch")
        ensure(p[1].arr().any {it.int()==1} && requiredTypes.all {type->p[2].bytes()[type/8].toInt() and (1 shl (type%8))!=0}&&p[9].bytes().all {it==(-1).toByte()}&&p[15].long() and 1==1L&&p[16].long() and 1==1L,1001,"Required MIP-1 profile not supported")
        ensure(p[4].long() and 1==1L&&p[5].long() and (if(localRole==0)2L else 1L)!=0L,1001,"BLE roles unavailable")
        for((key,min) in mapOf(6 to 64,7 to 4096,8 to 1,10 to 128,11 to 16,12 to 32,13 to 64,14 to 32))ensure(p[key].long()>=min,1001,"Peer limit below MIP-1")
        return minOf(64,p[6].int())
    }
}
