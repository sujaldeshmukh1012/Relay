package org.relay.witness

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.relay.witness.mip.*
import java.math.BigInteger
import java.security.*
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.UUID
import java.nio.ByteBuffer

data class Mission(val id:String,val title:String,val scope:String,val entity:String,val scopeId:String,val opened:Long)
data class LocalMessage(val id:Long,val recipient:String,val body:String,val time:Long,val incoming:Boolean=false,val status:String=uiString(R.string.ui_f7fe28f54817),val objectId:String?=null)
data class Activity(val title:String,val detail:String,val time:Long)
data class ObjectInfo(val id:String,val type:Int,val size:Int,val bytes:ByteArray)
data class CaptureSpec(val node:String,val entity:String,val predicate:Long,val title:String,val description:String,val type:Int,val unit:Int,val flexible:Boolean=false,val range:LongRange?=null)
class AndroidSigner(alias:String,requireExisting:Boolean=false):org.relay.witness.mip.Signer {
    private val ks=KeyStore.getInstance("AndroidKeyStore").apply {load(null)}
    private val name=alias
    init {check(!requireExisting||ks.containsAlias(alias)) {uiString(R.string.ui_016c65b86f34)};if(!ks.containsAlias(alias))KeyPairGenerator.getInstance("EC","AndroidKeyStore").apply {initialize(KeyGenParameterSpec.Builder(alias,KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY).setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1")).setDigests(KeyProperties.DIGEST_NONE,KeyProperties.DIGEST_SHA256).build())}.generateKeyPair()}
    override val publicKey get()=ks.getCertificate(name).publicKey as ECPublicKey
    override fun sign(input:ByteArray,prehashed:Boolean):ByteArray=Signature.getInstance(if(prehashed)"NONEwithECDSA" else "SHA256withECDSA").run {initSign(ks.getKey(name,null) as PrivateKey);update(input);Es256.raw(sign())}
}
class RelayStore(private val context:Context):SQLiteOpenHelper(context,"witness-mip1.db",null,1) {
    private val resourcesReady=run {UiResources.current=context.resources}
    var uiChanged:(()->Unit)?=null
    val prefs=context.getSharedPreferences("witness",Context.MODE_PRIVATE)
    private fun hasSignedObjects():Boolean=readableDatabase.rawQuery("SELECT name FROM sqlite_master WHERE type='table' AND name='mip_objects'",null).use {it.moveToFirst()}&&readableDatabase.rawQuery("SELECT COUNT(*) FROM mip_objects",null).use {it.moveToFirst();it.getLong(0)>0}
    val identity=AndroidSigner("relay-witness-mip1-v1",hasSignedObjects())
    val repository=SqlRepository(writableDatabase)
    val node=Node(identity,repository)
    val publicKey get()=identity.publicKey
    val publicMap get()=identity.key
    val deviceId get()=identity.id.unhex()
    val workspace get()=node.workspace
    val workspaceName get()=workspace?.let {draft("workspaceName/$it").ifBlank {uiString(R.string.ui_6c5876b378a3 ,it.take(8))}}?:uiString(R.string.ui_df398e4cbf96)
    val credential get()=runCatching {node.credential().id}.getOrNull()
    override fun onConfigure(db:SQLiteDatabase) {db.setForeignKeyConstraintsEnabled(true);db.execSQL("PRAGMA synchronous=FULL")}
    override fun onCreate(db:SQLiteDatabase) {
        db.execSQL("CREATE TABLE drafts(k TEXT PRIMARY KEY,v TEXT NOT NULL)")
        db.execSQL("CREATE TABLE mission_labels(id TEXT PRIMARY KEY,title TEXT,scope TEXT,opened INTEGER NOT NULL)")
        db.execSQL("CREATE TABLE message_drafts(id INTEGER PRIMARY KEY AUTOINCREMENT,recipient TEXT NOT NULL,body TEXT NOT NULL,time INTEGER NOT NULL,workspace TEXT NOT NULL)")
        db.execSQL("CREATE TABLE activity(title TEXT NOT NULL,detail TEXT NOT NULL,time INTEGER NOT NULL,workspace TEXT NOT NULL)")
    }
    override fun onUpgrade(db:SQLiteDatabase,oldVersion:Int,newVersion:Int)=Unit
    override fun onOpen(db:SQLiteDatabase) {super.onOpen(db);for(table in listOf("activity","message_drafts")){val names=db.rawQuery("PRAGMA table_info($table)",null).use {c->buildList {while(c.moveToNext())add(c.getString(1))}};if("workspace" !in names)db.execSQL("ALTER TABLE $table ADD COLUMN workspace TEXT")}}

    fun event(title:String,detail:String) {writableDatabase.execSQL("INSERT INTO activity(title,detail,time,workspace) VALUES(?,?,?,?)",arrayOf<Any>(title,detail,System.currentTimeMillis(),workspace?:""))}
    fun workspaces():List<String> = readableDatabase.rawQuery("SELECT k FROM mip_meta WHERE k LIKE 'credential/%' ORDER BY k",null).use {c->buildList {while(c.moveToNext())add(c.getString(0).substringAfter('/'))}}
    fun workspaceLabel(ws:String)=draft("workspaceName/$ws").ifBlank {ws.take(12)}
    fun selectWorkspace(ws:String) {node.selectWorkspace(ws);prefs.edit().remove("activeMission").apply()}
    fun setup(name:String) {require(name.isNotBlank()&&name.length<=60&&name.all {it.code in 32..126});val ws=node.createWorkspace();draft("workspaceName/$ws",name.trim());event(uiString(R.string.ui_b0f1bbb2f42e),uiString(R.string.ui_05bc47cf1b04 ,node.trust().epoch))}
    fun provision(hex:String) {val blob=hex.filterNot {it.isWhitespace()}.unhex();node.provision(blob);event(uiString(R.string.ui_8f85900f8dbb),node.trust().workspace.take(12));prefs.edit().remove("activeMission").apply()}
    fun createMission(title:String,scope:String):String {
        require(title.trim().length in 1..120&&scope.trim().length in 1..80&&(title+scope).all {it.code in 32..126})
        val entity=hash("relay/entity/"+UUID.randomUUID());val scopeId=hash("relay/scope/"+UUID.randomUUID())
        val p=mapOf(0 to 1,1 to uiString(R.string.ui_509337039453 ,title.trim()),2 to mapOf(0 to scopeId,1 to listOf(entity)),3 to exerciseExpression(entity),4 to (1..4).map {listOf(it,0x10)},5 to emptyList<Any>(),6 to emptyList<Any>(),7 to trustPolicy,8 to emptyList<Any>(),9 to listOf(128,16,32),10 to emptyList<Any>())
        val o=node.create(256,p)
        writableDatabase.execSQL("INSERT OR REPLACE INTO mission_labels VALUES(?,?,?,?)",arrayOf<Any>(o.id,title.trim(),scope.trim(),System.currentTimeMillis()))
        draft("missionTitle","");draft("missionScope","");node.capsule(o.id);event(uiString(R.string.ui_6ee2f18b524b),title);return o.id
    }
    fun open(id:String) {writableDatabase.execSQL("INSERT INTO mission_labels(id,opened) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET opened=excluded.opened",arrayOf<Any>(id,System.currentTimeMillis()));prefs.edit().putString("activeMission",id).apply();uiChanged?.invoke()}
    fun missions():List<Mission> {
        if(workspace==null)return emptyList()
        return node.all().values.filter {it.type==256}.map {o->
            val meta=readableDatabase.rawQuery("SELECT title,scope,opened FROM mission_labels WHERE id=?",arrayOf(o.id)).use {if(it.moveToFirst())Triple(it.getString(0),it.getString(1),it.getLong(2)) else null}
            val scope=o.payload[2].map();Mission(o.id,meta?.first?:o.payload[1].text(),meta?.second?:uiString(R.string.ui_f33028690db5 ,scope[0].bytes(32).hex().take(8)),scope[1].ids().firstOrNull()?:"00".repeat(32),scope[0].bytes(32).hex(),meta?.third?:0)
        }.sortedWith(compareByDescending<Mission> {it.opened}.thenBy {it.id})
    }
    fun context(m:Mission):Map<Int,Any?> {
        val c=Contract(node.all().getValue(m.id))
        return repository.metadata("context/${m.id}")?.let {Canonical.decode(it).map()}?:Prosp.defaultContext(c,node.trust())
    }
    private var evaluationVersion=-1L
    private val evaluations=mutableMapOf<String,ProofEvaluation>()
    @Synchronized fun evaluate(m:Mission):ProofEvaluation {if(evaluationVersion!=node.version){evaluations.clear();evaluationVersion=node.version};val ctx=context(m);val key=m.id+sha(Cbor.encode(ctx)).hex();return evaluations.getOrPut(key){node.evaluation(m.id,ctx)}}
    fun evaluation(m:Mission):Evaluation {
        val e=evaluate(m);val values=captures(m).associate {c->c.predicate.toInt() to Truth.entries[e.values[c.node]?:2]}
        return Evaluation(values,Verdict.entries[e.state],when(e.state){0->uiString(R.string.ui_45e27df54fdc);1->uiString(R.string.ui_1460eef5f629);3->uiString(R.string.ui_467e403a020e);4->uiString(R.string.ui_5b675a7863b5);5->uiString(R.string.ui_a41bb6cd76b0);6->uiString(R.string.ui_1e99384e8144);else->uiString(R.string.ui_fe13023a6bcb)})
    }
    fun captures(m:Mission):List<CaptureSpec> {
        val c=Contract(node.all().getValue(m.id));val local=readableDatabase.rawQuery("SELECT title FROM mission_labels WHERE id=?",arrayOf(m.id)).use {it.moveToFirst()&&!it.isNull(0)}
        val order=node.obligationOrder(m.id,context(m))
        return c.expression.flatten().flatMap {e->e.selectors().map {s->
            val pred=s[1].long();val literal=if(e.op in 4..9)e.args.map {it.arr()}.firstOrNull {it.size==2} else null
            val type=literal?.get(0)?.arr()?.get(0)?.int()?:3;val unit=literal?.get(1)?.int()?:0
            val name=if(local&&pred in 1..4)context.resources.getStringArray(R.array.exercise_requirement_names)[pred.toInt()-1] else uiString(R.string.ui_b6b2f25a5d55 ,pred)
            val description=if(local&&pred in 1..4)context.resources.getStringArray(R.array.exercise_requirement_descriptions)[pred.toInt()-1] else uiString(R.string.ui_0231c3a1f09d ,listOf(uiString(R.string.ui_733fd2b4c4e1),uiString(R.string.ui_24220025a0a5),uiString(R.string.ui_40f0b427d43b),uiString(R.string.ui_ca1dd3937925),uiString(R.string.ui_09b6a6dcd3f6),uiString(R.string.ui_86e30fcd039a),uiString(R.string.ui_1d3d412a0852),uiString(R.string.ui_b7ff6c8662e2),uiString(R.string.ui_599294f23ef0),uiString(R.string.ui_2233bfd2f569),uiString(R.string.ui_c51f7b72279e),uiString(R.string.ui_4e9f7a31eef4),uiString(R.string.ui_f65d3258c00d),uiString(R.string.ui_76722249c25a),uiString(R.string.ui_d40ed39a26f9),uiString(R.string.ui_82dd2cdf36f9))[e.op], s[0].bytes(32).hex().take(8))
            CaptureSpec(e.id,s[0].bytes(32).hex(),pred,name,description,type,unit,literal==null,if(local&&pred==1L)0L..1000000L else null)
        }}.distinctBy {it.node+it.entity+it.predicate}.sortedWith(compareBy<CaptureSpec> {order.indexOf(it.node).let {i->if(i<0)Int.MAX_VALUE else i}}.thenBy {it.node})
    }
    fun capture(m:Mission,token:String)=captures(m).firstOrNull {it.node==token}?:captures(m).first {it.predicate.toString()==token}
    fun observations(id:String):List<Observation> {
        val m=missions().find {it.id==id}?:return emptyList();val e=evaluate(m);val contract=Contract(node.all().getValue(id));val entities=contract.scope[1].ids()
        return node.all().values.filter {it.type==259&&(entities.isEmpty()||it.payload[0].bytes(32).hex() in entities)}.map {o->val p=o.payload;val v=p[2].arr();val value=when(v[0].int()){0->v[1].bool().toString();1->v[1].num().toString();2->v[1].arr().let {java.math.BigDecimal(it[0].num()).scaleByPowerOfTen(it[1].int()).toPlainString()};3->v[1].text();else->v[1].bytes().hex()};val active=o.id !in e.rejected.keys
            Observation(o.id,id,p[1].long().toInt(),value,o.sequence.min(BigInteger.valueOf(Long.MAX_VALUE)).toLong(),repository.metadata("received/${o.id}")?.toString(Charsets.US_ASCII)?.toLongOrNull()?:0,active,o.origin,p[8].int(),e.rejected[o.id]?:"",o.id in e.conflicts)
        }.sortedWith(compareByDescending<Observation> {it.sequence}.thenBy {it.id})
    }
    fun record(mission:Mission,predicate:Int,value:String) {record(mission,capture(mission,predicate.toString()),value)}
    fun record(mission:Mission,spec:CaptureSpec,value:String,type:Int=spec.type,unit:Int=spec.unit,observedEpoch:Map<Int,Any?>?=null) {
        val typed:Any=when(type){0->{require(value in listOf("true","false"));value=="true"};1->value.toLongOrNull()?:throw IllegalArgumentException(uiString(R.string.ui_ca8d86f104a0));2->{val d=java.math.BigDecimal(value).stripTrailingZeros();var coefficient=d.unscaledValue();var exponent=-d.scale();if(coefficient==BigInteger.ZERO)exponent=0;require(exponent in -9..9&&coefficient.bitLength()<=63);listOf(coefficient,exponent)};3->value;4->value.unhex();else->throw IllegalArgumentException(uiString(R.string.ui_a956485e60c2))}
        require(unit in 0..255)
        if(spec.range!=null)require(type==1&&(typed as Long) in spec.range)
        val t=node.trust();val contract=Contract(node.all().getValue(mission.id));ensure(contract.p[4].arr().any {rule->val a=rule.arr();a[0].num()==BigInteger.valueOf(spec.predicate)&&t.has(node.id,a[1].long())},1102,uiString(R.string.ui_172c86acb5b5));val seq=(repository.metadata("sequence/${t.workspace}/${node.id}")?.let {BigInteger(it)}?:BigInteger.ZERO)+BigInteger.ONE
        val observationEpoch=observedEpoch?:if(context(mission)[1].map()[0].int()==1)mapOf(0 to 1,1 to seq,2 to 0) else mapOf(0 to 2,1 to t.epoch,2 to 0)
        val o=node.create(259,mapOf(0 to spec.entity.unhex(),1 to spec.predicate,2 to listOf(type,typed),3 to unit,4 to deviceId,5 to seq,6 to observationEpoch,7 to null,8 to 1,9 to sha(Cbor.encode(listOf(type,typed))),10 to emptyList<Any>(),11 to node.credential().id.unhex()))
        repository.metadata("received/${o.id}",System.currentTimeMillis().toString().toByteArray());draft("capture/${mission.id}/${spec.node}/${spec.entity}/${spec.predicate}","");node.capsule(mission.id,context(mission));event(uiString(R.string.ui_38f11add3956),spec.title)
    }
    fun invalidate(mission:Mission,observation:Observation) {
        val ctx=context(mission);node.create(263,mapOf(0 to listOf(observation.id.unhex()),1 to Contract(node.all().getValue(mission.id)).scope,2 to 0,3 to emptyList<Any>(),4 to ctx[1],5 to emptyList<Any>(),6 to 0));node.capsule(mission.id,ctx);event(uiString(R.string.ui_be7a5f3ce714),observation.id.take(12))
    }
    fun draft(k:String,v:String) {writableDatabase.execSQL("INSERT OR REPLACE INTO drafts VALUES(?,?)",arrayOf("${workspace?:"none"}/$k",v))}
    fun draft(k:String)=readableDatabase.rawQuery("SELECT v FROM drafts WHERE k=?",arrayOf("${workspace?:"none"}/$k")).use {if(it.moveToFirst())it.getString(0) else ""}
    fun canObserve(m:Mission,spec:CaptureSpec):Boolean = runCatching {val c=Contract(node.all().getValue(m.id));c.p[4].arr().any {rule->val a=rule.arr();a[0].num()==java.math.BigInteger.valueOf(spec.predicate)&&node.trust().has(node.id,a[1].long())}}.getOrDefault(false)
    fun canRetract(o:Observation)=workspace!=null&&(o.source==node.id||node.trust().has(node.id,16)||node.trust().has(node.id,4))
    fun peerLabel(id:String)=draft("peerLabel/$id").ifBlank {if(id.matches(Regex("[a-f0-9]{64}")))uiString(R.string.ui_91ca155dd1a0 ,id.take(8)) else id}
    fun trustedRecipients():List<String> = if(workspace==null)emptyList() else node.trust().keys.keys.filter {it!=node.id&&node.trust().active(it)}.sorted()
    fun canSend(recipient:String)=recipient in trustedRecipients()
    fun saveMessage(recipient:String,body:String) {
        require(recipient.isNotBlank()&&recipient.length<=80&&body.isNotBlank()&&body.toByteArray().size<=1024)
        require((recipient+body).all {it=='\n'||it.code in 32..126})
        if(canSend(recipient)){val o=node.sendMessage(body,recipient);repository.receipt(node.trust().workspace,o.id,recipient,2);repository.metadata("received/${o.id}",System.currentTimeMillis().toString().toByteArray());event(uiString(R.string.ui_001e413a9b90),recipient.take(12))}
        else {writableDatabase.execSQL("INSERT INTO message_drafts(recipient,body,time,workspace) VALUES(?,?,?,?)",arrayOf<Any>(recipient.trim(),body.trim(),System.currentTimeMillis(),workspace?:""));event(uiString(R.string.ui_f77b7bf993ea),recipient)}
        draft("messageBody/$recipient","")
    }
    fun messages():List<LocalMessage> {
        val drafts=readableDatabase.rawQuery("SELECT * FROM message_drafts WHERE workspace=? ORDER BY time,id",arrayOf(workspace?:"")).use {c->buildList {while(c.moveToNext())add(LocalMessage(c.getLong(0),c.getString(1),c.getString(2),c.getLong(3)))}}
        if(workspace==null)return drafts
        val receipts=repository.receipts(workspace!!)
        val signed=node.all().values.filter {it.type==768}.map {o->val incoming=o.origin!=node.id;val recipient=if(incoming)o.origin else o.audience?.firstOrNull()?:o.origin
            val states=receipts.filter {it.id==o.id}.map {it.state};val state=listOf(7,5,3,9,2).firstOrNull {it in states}?:if(incoming)1 else 2
            val status=if(incoming)uiString(R.string.ui_7bdcd86ce133) else when(state){7->uiString(R.string.ui_eea956cde875);5->uiString(R.string.ui_c7d8d5dcd7df);3->uiString(R.string.ui_73f75316f9cd);9->uiString(R.string.ui_27eeb7a291bf);else->uiString(R.string.ui_6a599877d753)}
            LocalMessage(ByteBuffer.wrap(o.id.unhex().copyOf(8)).long,recipient,o.payload[1].text(),repository.metadata("received/${o.id}")?.toString(Charsets.US_ASCII)?.toLongOrNull()?:0,incoming,status,o.id)
        };return (drafts+signed).sortedWith(compareBy<LocalMessage> {it.time}.thenBy {it.id})
    }
    fun activity()=readableDatabase.rawQuery("SELECT title,detail,time FROM activity WHERE workspace=? ORDER BY time DESC,rowid DESC LIMIT 30",arrayOf(workspace?:"")).use {c->buildList {while(c.moveToNext())add(Activity(c.getString(0),c.getString(1),c.getLong(2)))}}
    fun objectInfo(id:String)=node.record(id)?.takeIf {it.workspace==workspace&&it.addressed(node.id)}?.let {ObjectInfo(id,it.type,it.encoded.size,it.encoded)}
    fun count()=if(workspace==null)0 else node.inventory().size
}
