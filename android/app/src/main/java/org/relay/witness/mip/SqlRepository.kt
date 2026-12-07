package org.relay.witness.mip

import android.content.ContentValues
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteFullException
import org.relay.witness.*

class SqlRepository(private val db:SQLiteDatabase):Repository {
    init {
        sql("CREATE TABLE IF NOT EXISTS mip_objects(id TEXT PRIMARY KEY,type INTEGER NOT NULL,origin TEXT NOT NULL,workspace TEXT NOT NULL,seq TEXT NOT NULL,record BLOB NOT NULL,status TEXT NOT NULL,hops INTEGER NOT NULL DEFAULT 0)")
        sql("DROP INDEX IF EXISTS mip_sequence")
        sql("CREATE UNIQUE INDEX IF NOT EXISTS mip_sequence ON mip_objects(workspace,origin,seq) WHERE status IN ('complete','incomplete')")
        sql("CREATE TABLE IF NOT EXISTS mip_meta(k TEXT PRIMARY KEY,v BLOB NOT NULL)")
        sql("CREATE TABLE IF NOT EXISTS mip_partial(workspace TEXT NOT NULL,id TEXT NOT NULL,total INTEGER NOT NULL,prefix BLOB NOT NULL,touched INTEGER NOT NULL,PRIMARY KEY(workspace,id))")
        val columns=db.rawQuery("PRAGMA table_info(mip_partial)",null).use {c->buildList {while(c.moveToNext())add(c.getString(1))}}
        if("touched" !in columns){sql("ALTER TABLE mip_partial ADD COLUMN touched INTEGER NOT NULL DEFAULT 0");sql("UPDATE mip_partial SET touched=?",arrayOf<Any>(System.currentTimeMillis()))}
        sql("CREATE TABLE IF NOT EXISTS mip_receipts(workspace TEXT NOT NULL,id TEXT NOT NULL,peer TEXT NOT NULL,state INTEGER NOT NULL,ack BLOB,PRIMARY KEY(workspace,id,peer))")
        sql("PRAGMA synchronous=FULL")
    }
    private fun sql(statement:String,args:Array<out Any?> = emptyArray()) {try {db.execSQL(statement,args)}catch(e:SQLiteFullException){throw MipError(1204,"Storage is full; data was not acknowledged")}}
    var failBeforeCommit=false
    override fun records():List<Pair<ByteArray,String>> = db.rawQuery("SELECT record,status FROM mip_objects ORDER BY id",null).use {c->buildList {while(c.moveToNext())add(c.getBlob(0) to c.getString(1))}}
    override fun put(record:Record,status:String,claimSequence:Boolean,hops:Int) {
        if(claimSequence)db.rawQuery("SELECT id FROM mip_objects WHERE workspace=? AND origin=? AND seq=? AND status IN ('complete','incomplete')",arrayOf(record.workspace,record.origin,record.sequence.toString())).use {c->ensure(!c.moveToFirst()||c.getString(0)==record.id,1105,"Durable sequence equivocation")}
        val size=db.rawQuery("SELECT COALESCE(SUM(length(record)),0) FROM mip_objects",null).use {it.moveToFirst();it.getLong(0)}
        val previousSize=db.rawQuery("SELECT length(record) FROM mip_objects WHERE id=?",arrayOf(record.id)).use {if(it.moveToFirst())it.getLong(0) else 0L}
        ensure(size-previousSize+record.encoded.size<=64L*1024*1024,1204,"Local object capacity reached; protected data retained")
        val values=ContentValues().apply {put("id",record.id);put("type",record.type);put("origin",record.origin);put("workspace",record.workspace);put("seq",record.sequence.toString());put("record",record.encoded);put("status",status);put("hops",hops)}
        try {
            val old=db.rawQuery("SELECT status FROM mip_objects WHERE id=?",arrayOf(record.id)).use {if(it.moveToFirst())it.getString(0) else null}
            if(old==null)db.insertOrThrow("mip_objects",null,values) else if(old in listOf("unverified","quarantined"))db.update("mip_objects",values,"id=?",arrayOf(record.id)) else db.update("mip_objects",ContentValues().apply {put("status",status)},"id=?",arrayOf(record.id))
        }catch(e:SQLiteFullException){throw MipError(1204,"Storage is full; object was not acknowledged")}
    }
    override fun status(id:String,status:String) {sql("UPDATE mip_objects SET status=? WHERE id=?",arrayOf(status,id))}
    override fun metadata(key:String)=db.rawQuery("SELECT v FROM mip_meta WHERE k=?",arrayOf(key)).use {if(it.moveToFirst())it.getBlob(0) else null}
    override fun metadata(key:String,value:ByteArray) {sql("INSERT OR REPLACE INTO mip_meta VALUES(?,?)",arrayOf<Any>(key,value))}
    override fun partial(workspace:String,id:String):Pair<Int,ByteArray>? {
        val result=db.rawQuery("SELECT total,prefix,touched FROM mip_partial WHERE workspace=? AND id=?",arrayOf(workspace,id)).use {if(it.moveToFirst())Triple(it.getInt(0),it.getBlob(1),it.getLong(2)) else null}?:return null
        if(System.currentTimeMillis()-result.third>24*3600000L){discard(workspace,id);return null}
        return result.first to result.second
    }
    override fun checkpoint(workspace:String,id:String,total:Int,prefix:ByteArray) {ensure(total in 1..4096&&prefix.size<=total,1206);val count=db.rawQuery("SELECT COUNT(*) FROM mip_partial",null).use {it.moveToFirst();it.getInt(0)};ensure(count<256||partial(workspace,id)!=null,1204,"Partial transfer journal full");sql("INSERT OR REPLACE INTO mip_partial(workspace,id,total,prefix,touched) VALUES(?,?,?,?,?)",arrayOf<Any>(workspace,id,total,prefix,System.currentTimeMillis()))}
    override fun discard(workspace:String,id:String) {sql("DELETE FROM mip_partial WHERE workspace=? AND id=?",arrayOf(workspace,id))}
    override fun receipt(workspace:String,id:String,peer:String,state:Int,ack:ByteArray?) {val old=db.rawQuery("SELECT state FROM mip_receipts WHERE workspace=? AND id=? AND peer=?",arrayOf(workspace,id,peer)).use {if(it.moveToFirst())it.getInt(0) else -1};if(old==7&&state!=7||old==5&&state !in listOf(5,7))return;sql("INSERT OR REPLACE INTO mip_receipts VALUES(?,?,?,?,?)",arrayOf(workspace,id,peer,state,ack))}
    override fun receipts(workspace:String):List<Receipt> = db.rawQuery("SELECT id,peer,state,ack FROM mip_receipts WHERE workspace=? ORDER BY id,peer",arrayOf(workspace)).use {c->buildList {while(c.moveToNext())add(Receipt(c.getString(0),c.getString(1),c.getInt(2),if(c.isNull(3))null else c.getBlob(3)))}}
    override fun forwarded(id:String) {sql("UPDATE mip_objects SET hops=MIN(8,hops+1) WHERE id=?",arrayOf(id))}
    override fun hops(id:String)=db.rawQuery("SELECT hops FROM mip_objects WHERE id=?",arrayOf(id)).use {if(it.moveToFirst())it.getInt(0) else 0}
    @Synchronized override fun <T> atomic(block:()->T):T {db.beginTransaction();try {val result=block();if(failBeforeCommit)throw MipError(1204,"Injected precommit failure");db.setTransactionSuccessful();return result}catch(e:SQLiteFullException){throw MipError(1204,"Storage exhausted")}finally {db.endTransaction()}}
}
