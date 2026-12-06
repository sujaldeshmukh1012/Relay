package org.relay.witness.mip

import org.relay.witness.*

object Capsules {
    fun payload(c:Contract,ctx:Map<Int,Any?>,e:ProofEvaluation,parents:List<String> = emptyList()):Map<Int,Any?> = mapOf(
        0 to c.record.id.unhex(),1 to c.p[0],2 to c.scope,3 to ctx,4 to e.residual.encoded(),5 to e.remaining.map {it.unhex()},6 to e.satisfied.map {it.unhex()},7 to sortedIds(e.required),8 to sortedIds(e.conflicts),9 to sortedIds(e.coverage),10 to sortedIds(e.evidence),11 to sortedIds(parents),12 to null,13 to 8,14 to sortedIds(e.invalidations))
    fun exactInputs(cap:Record,objects:Map<String,Record>):Map<String,Record> {
        val p=cap.payload;val ids=(p[7].ids()+p[9].ids()+p[10].ids()+p[14].ids()+p[0].bytes(32).hex()).toSet()
        ensure(ids.all {it in objects},1202,"Capsule dependencies missing")
        return objects.filterKeys {it in ids || objects[it]?.type==770}
    }
    fun verifyCapsule(cap:Record,objects:Map<String,Record>,t:Trust) {
        val p=cap.payload;val c=objects[p[0].bytes(32).hex()]?.let {Contract(it)}?:throw MipError(1202,"Capsule contract missing")
        ensure(same(p[1],c.p[0])&&same(p[2],c.scope)&&same(p[3].map()[0],c.scope),1502,"Capsule contract/scope mismatch")
        val e=Prosp.evaluate(c,exactInputs(cap,objects),t,p[3].map());val original=c.expression.flatten().associateBy {it.id}
        fun verify(actual:Expr,expected:Expr) {
            if(actual.op==0&&expected.op!=0) {val v=e.values[expected.id];ensure(v in listOf(0,1)&&same(actual.encoded(),Expr.constant(v!!).encoded()),1501,"Capsule constant not independently supported");return}
            ensure(actual.op==expected.op&&actual.id==expected.id,1501,"Capsule tree changed");if(expected.op==10)ensure(same(actual.args[0],expected.args[0]),1501,"Threshold changed in residual")
            if(expected.children.isEmpty())ensure(same(actual.encoded(),expected.encoded()),1501) else {ensure(actual.children.size==expected.children.size,1501);actual.children.zip(expected.children).forEach {(a,b)->verify(a,b)}}
        }
        val residual=Expr.validate(p[4],false);verify(residual,c.expression)
        ensure(p[5].arr().map {it.bytes(16).hex()}==residual.flatten().filter {it.op!=0}.map {it.id}.distinct().sorted(),1501,"Remaining nodes mismatch")
        ensure(p[6].arr().all {id->e.values[id.bytes(16).hex()]==1&&id.bytes(16).hex() in original},1501,"Satisfied node not true")
        ensure(e.required.all {it in p[7].ids()},1202,"Missing authorization dependencies")
    }
    fun reductionPayload(parent:Record,c:Contract,e:ProofEvaluation):Map<Int,Any?> {
        val p=parent.payload;val prior=Expr.validate(p[4],false)
        val named=prior.flatten().filter {it.op in obligations&&e.values[it.id] in listOf(0,1)}.map {it.id}.distinct().sorted()
        ensure(named.isNotEmpty(),1501,"No decidable obligations to reduce")
        val result=replace(prior,named.associateWith {e.values.getValue(it)})
        return mapOf(0 to parent.id.unhex(),1 to c.record.id.unhex(),2 to p[3],3 to sha(Cbor.encode(p[4])),4 to result.encoded(),5 to named.map {it.unhex()},6 to sortedIds(e.evidence-p[10].ids().toSet()),7 to sortedIds(e.coverage-p[9].ids().toSet()),8 to sortedIds(e.invalidations-p[14].ids().toSet()))
    }
    fun replace(e:Expr,values:Map<String,Int>):Expr {
        values[e.id]?.let {return Expr.constant(it)}
        if(e.children.isEmpty())return e
        val kids=e.children.map {replace(it,values).encoded()}
        return Expr(e.op,e.id,if(e.op==10)listOf(e.args[0])+kids else kids)
    }
    fun verifyReduction(r:Record,parent:Record,c:Contract,objects:Map<String,Record>,t:Trust):Expr {
        val p=r.payload;val pp=parent.payload
        ensure(p[0].bytes(32).hex()==parent.id&&p[1].bytes(32).hex()==c.record.id&&pp[0].bytes(32).hex()==c.record.id,1502,"Reduction contract mismatch")
        ensure(same(p[2],pp[3]),1504,"Reduction context mismatch")
        ensure(p[3].bytes(32).contentEquals(sha(Cbor.encode(pp[4]))),1501,"Prior residual hash mismatch")
        val ev=(pp[10].ids()+p[6].ids()).distinct();val cv=(pp[9].ids()+p[7].ids()).distinct();val inv=(pp[14].ids()+p[8].ids()).distinct()
        val needed=(ev+cv+inv+pp[7].ids()+c.record.id).toSet();ensure(needed.all {it in objects},1202,"Reduction dependency missing")
        val e=Prosp.evaluate(c,objects.filterKeys {it in needed||objects[it]?.type==770},t,p[2].map())
        val original=c.expression.flatten().associateBy {it.id};val named=p[5].arr().map {it.bytes(16).hex()}
        var prior=Expr.validate(pp[4],false)
        // Outermost first; naming an already eliminated descendant fails rather than silently succeeding.
        val order=original.values.sortedByDescending {it.flatten().size}.map {it.id}.filter {it in named}
        ensure(order.size==named.size,1501,"Unknown reduction node")
        for(id in order) {ensure(original[id]?.op!=0&&prior.flatten().any {it.id==id&&it.op!=0},1501,"Absent/constant reduction node");val value=e.values[id];ensure(value in listOf(0,1),1501,"Reduction node is unresolved");prior=replace(prior,mapOf(id to value!!))}
        ensure(same(prior.encoded(),p[4]),1501,"Reduction recomputation mismatch")
        return prior
    }
    fun verifyMerge(m:Record,objects:Map<String,Record>,t:Trust) {
        val p=m.payload;val inputs=p[2].ids().map {objects[it]?:throw MipError(1202,"Merge capsule missing")};ensure(inputs.all {it.type==257},1502)
        val contract=p[0].bytes(32).hex();ensure(inputs.all {it.payload[0].bytes(32).hex()==contract},1502,"Merge contract mismatch")
        ensure(inputs.all {same(it.payload[3],p[1])},1504,"Merge context mismatch")
        for((field,capField) in listOf(3 to 10,4 to 9,5 to 14))ensure(p[field].ids()==inputs.flatMap {it.payload[capField].ids()}.distinct().sorted(),1501,"Merge is not exact set union")
        val c=objects[contract]?.let {Contract(it)}?:throw MipError(1202,"Merge contract missing")
        val result=objects[p[6].bytes(32).hex()]?:throw MipError(1202,"Merge result missing")
        ensure(result.type==257&&same(result.payload[3],p[1])&&result.payload[0].bytes(32).hex()==contract,1502)
        val needed=(p[3].ids()+p[4].ids()+p[5].ids()+inputs.flatMap {it.payload[7].ids()}+contract).toSet();ensure(needed.all {it in objects},1202)
        val e=Prosp.evaluate(c,objects.filterKeys {it in needed||objects[it]?.type==770},t,p[1].map())
        ensure(same(result.payload[4],e.residual.encoded())&&result.payload[10].ids()==p[3].ids()&&result.payload[9].ids()==p[4].ids()&&result.payload[14].ids()==p[5].ids(),1501,"Merge residual mismatch")
    }
}
