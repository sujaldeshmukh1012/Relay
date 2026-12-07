package org.relay.witness.mip

import org.relay.witness.*
import java.math.BigInteger
import java.security.interfaces.ECPublicKey

class Trust(val workspace:String,val authorities:Map<String,ECPublicKey>,updates:Collection<Record> = emptyList()) {
    val updates=updates.filter {it.type==770&&it.workspace==workspace&&it.origin in authorities}.distinctBy {it.id}.sortedWith(compareBy<Record> {it.payload[1].num()}.thenBy {it.id})
    val epoch:BigInteger=this.updates.maxOfOrNull {it.payload[1].num()}?:ZERO
    val conflictEpoch:BigInteger?=this.updates.groupBy {it.payload[2].bytes(32).hex()+"/"+it.payload[1].num()}.values.filter {it.size>1}.maxOfOrNull {it.first().payload[1].num()}
    val policyConflicted:Boolean get()=conflictEpoch!=null&&epoch<=conflictEpoch
    val keys:Map<String,ECPublicKey> = buildMap {putAll(authorities);this@Trust.updates.forEach {o->if(o.payload[0].int() in listOf(0,3)) {val k=Keys.parse(o.payload[6]);put(Keys.id(k),k)}}}
    fun isAuthority(id:String)=id in authorities
    fun roles(id:String):Long {
        val mine=updates.filter {it.payload[2].bytes(32).hex()==id};val latest=mine.maxOfOrNull {it.payload[1].num()}
        if(latest==null)return if(isAuthority(id))4 else 0
        val top=mine.filter {it.payload[1].num()==latest}
        if(top.any {it.payload[0].int()==2})return 0
        val candidates=mine.filter {it.payload[0].int() in listOf(0,1,3)}
        val roleEpoch=candidates.maxOfOrNull {it.payload[1].num()}?:return 0
        val winners=candidates.filter {it.payload[1].num()==roleEpoch}
        // Equal-epoch non-revocation updates use the smallest ID; authoritative operations stop while conflicted.
        val enrollment=mine.filter {it.payload[0].int()==0}.maxByOrNull {it.payload[1].num()}?:return if(isAuthority(id))4 else 0
        val validFrom=enrollment.payload[4].map();val until=enrollment.payload[5]?.map()
        if(validFrom[0].int()!=2 || validFrom[1].num()>epoch || until!=null && (until[0].int()!=2||until[1].num()<epoch))return 0
        return winners.minBy {it.id}.payload[3].long() or if(isAuthority(id))4 else 0
    }
    fun has(id:String,role:Long)=roles(id) and role==role
    fun active(id:String)=roles(id)!=0L
    fun credential(cose:ByteArray,peer:String,claimed:BigInteger):Record {
        val o=Record.parse(Record.wrap(cose),{authorities[it]})
        ensure(o.type==770&&o.workspace==workspace&&isAuthority(o.origin),1103,"Credential authority/workspace not pinned")
        val p=o.payload
        ensure(p[0].int()==0&&p[2].bytes(32).hex()==peer&&p[1].num()==claimed,1104,"Credential subject/epoch mismatch")
        val key=Keys.parse(p[6]);ensure(Keys.id(key)==peer,1104)
        val known=updates.filter {it.payload[2].bytes(32).hex()==peer&&it.payload[1].num()>=p[1].num()}
        ensure(known.none {it.payload[0].int()==2},1104,"Peer revoked at known policy epoch")
        val from=p[4].map();val until=p[5]?.map()
        ensure(from[0].int()==2&&from[1].num()<=epoch,1104,"Credential is not currently valid")
        ensure(until==null||until[0].int()==2&&until[1].num()>=epoch,1203,"Credential expired")
        val combined=Trust(workspace,authorities,updates+o)
        ensure(combined.has(peer,3),1102,"Peer lacks TRANSPORT and VERIFY")
        return o
    }
    fun validity(o:Record):Int {
        for(key in listOf(8,9))o.envelope[key]?.let {v->val ep=v.map();if(ep[0].int()!=2)return 1;val compare=epoch.compareTo(ep[1].num());if(key==8&&compare<0)return 1;if(key==9&&compare>0)return 2}
        return 0
    }
}
