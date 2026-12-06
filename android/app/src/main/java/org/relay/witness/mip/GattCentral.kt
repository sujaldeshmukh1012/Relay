package org.relay.witness.mip

import android.Manifest
import android.bluetooth.*
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import java.util.UUID
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit

/** Android BLE central. Serializes GATT operations and waits for all CCCDs before HELLO. */
class GattCentral(private val context:Context,private val node:Node,private val executor:ScheduledExecutorService,private val publish:(String,Session?)->Unit) {
    companion object {
        fun uuid(n:Int)=UUID.fromString("7e1a000$n-6d4b-4c52-8f21-52454c415931")
        val SERVICE=uuid(1);val CONTROL=uuid(2);val RX=uuid(3);val TX=uuid(4);val STATUS=uuid(5)
        val CCCD=UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
    }
    private var gatt:BluetoothGatt?=null
    private var session:Session?=null
    private var connecting=false
    private val chars=mutableMapOf<UUID,BluetoothGattCharacteristic>()
    private var subscribing=0
    private data class Write(val uuid:UUID,val bytes:ByteArray)
    private val queue=java.util.ArrayDeque<Write>()
    private var writing=false
    private var disconnectWhenDrained=false
    private var ticker:java.util.concurrent.ScheduledFuture<*>?=null
    private val segmenters=mutableMapOf<Int,Segmenter>()
    private val reassemblers=mutableMapOf<Int,Reassembler>()
    private var generation=0
    private var link:Transport?=null
    private fun dispatch(block:()->Unit) {if(executor.isShutdown)return;try {executor.execute(block)}catch(_:java.util.concurrent.RejectedExecutionException){}}
    fun shutdown() {dispatch {disconnectInternal()}}
    private fun permission()=Build.VERSION.SDK_INT<31||context.checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT)==PackageManager.PERMISSION_GRANTED
    private fun fail(message:String) {publish(message,session);disconnectInternal()}
    fun connect(address:String) {dispatch {
        try {
            ensure(permission(),1104,"Nearby device permission needed");ensure(node.trust().active(node.id),1102,"Own credential is not active")
            disconnectInternal();generation++;val current=generation;connecting=true;publish("Connecting",null)
            val manager=context.getSystemService(BluetoothManager::class.java);val device=manager.adapter.getRemoteDevice(address)
            gatt=device.connectGatt(context,false,callback,BluetoothDevice.TRANSPORT_LE)
            executor.schedule({if(current==generation&&connecting)fail("Bluetooth setup timed out; retry connection")},20,TimeUnit.SECONDS)
        } catch(e:SecurityException){fail("Nearby device permission was removed")}catch(e:Exception){fail(e.message?:"Connection failed")}
    }}
    fun disconnect() {dispatch {if(session!=null)session?.close() else disconnectInternal()}}
    private fun disconnectInternal() {
        generation++;connecting=false;ticker?.cancel(false);ticker=null;disconnectWhenDrained=false;queue.clear();writing=false;chars.clear();segmenters.clear();reassemblers.clear();subscribing=0
        val old=gatt;gatt=null;try {if(permission())old?.disconnect();old?.close()}catch(_:SecurityException){}
        link?.disconnected?.invoke();link=null;session=null
    }
    private fun sendNext() {
        if(writing||queue.isEmpty())return
        try {
            ensure(permission(),1104);val g=gatt?:throw MipError(1301,"Disconnected")
            val next=queue.first;val ch=chars[next.uuid]?:throw MipError(1301,"Characteristic unavailable");writing=true
            val ok=if(Build.VERSION.SDK_INT>=33)g.writeCharacteristic(ch,next.bytes,BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT)==BluetoothStatusCodes.SUCCESS else {ch.writeType=BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT;ch.value=next.bytes;g.writeCharacteristic(ch)}
            ensure(ok,1301,"GATT write was not accepted")
        }catch(e:SecurityException){fail("Nearby device permission was removed")}catch(e:Exception){fail(e.message?:"GATT write failed")}
    }
    private fun subscribe() {
        if(subscribing==3) {ready();return}
        val id=listOf(CONTROL,TX,STATUS)[subscribing];val ch=chars.getValue(id);val descriptor=ch.getDescriptor(CCCD)?:throw MipError(1001,"Missing notification descriptor")
        ensure(permission(),1104)
        val g=gatt?:throw MipError(1301,"Disconnected")
        try {
            ensure(g.setCharacteristicNotification(ch,true),1301,"Cannot enable notifications")
            val value=if(id==CONTROL||id==TX&&ch.properties and BluetoothGattCharacteristic.PROPERTY_NOTIFY==0)BluetoothGattDescriptor.ENABLE_INDICATION_VALUE else BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
            val ok=if(Build.VERSION.SDK_INT>=33)g.writeDescriptor(descriptor,value)==BluetoothStatusCodes.SUCCESS else {descriptor.value=value;g.writeDescriptor(descriptor)}
            ensure(ok,1301,"CCCD write failed")
        }catch(e:SecurityException){throw MipError(1104,"Nearby permission revoked")}
    }
    private fun ready() {
        connecting=false
        val transport=object:Transport {
            override var receive:((Int,ByteArray)->Unit)?=null
            override var disconnected:(()->Unit)?=null
            override fun send(channel:Int,bytes:ByteArray) {
                ensure(queue.size<8192,1204,"Bluetooth operation queue full")
                val id=when(channel){0->CONTROL;1->RX;2->STATUS;else->throw MipError(1201,"Transport channel")}
                val segments=segmenters.getOrPut(channel){Segmenter()}.encode(bytes,20)
                ensure(queue.size+segments.size<=8192,1204,"Bluetooth queue capacity")
                segments.forEach {queue.add(Write(id,it))};sendNext()
            }
            override fun disconnect(){if(queue.isEmpty())disconnectInternal() else {disconnectWhenDrained=true;val current=generation;executor.schedule({if(current==generation&&disconnectWhenDrained)disconnectInternal()},5,TimeUnit.SECONDS)}}
        }
        link=transport;val active=Session(node,transport);session=active
        active.onEvent={publish(it,active)};publish("Bluetooth subscribed; authenticating",active);active.start()
        val current=generation
        ticker=executor.scheduleWithFixedDelay({if(current==generation)active.tick()},1,1,TimeUnit.SECONDS)
    }
    private fun notification(id:UUID,value:ByteArray) {dispatch {
        if(id !in listOf(CONTROL,TX,STATUS))return@dispatch
        val channel=when(id){CONTROL->0;TX->1;else->2}
        val bytes=reassemblers.getOrPut(channel){Reassembler(if(channel==1)166 else 4096)}.accept(value)?:return@dispatch
        link?.receive?.invoke(channel,bytes)
    }}
    private fun safe(block:()->Unit) {try {block()}catch(e:SecurityException){fail("Nearby device permission was removed")}catch(e:Exception){fail(e.message?:"Bluetooth failure")}}
    private val callback=object:BluetoothGattCallback() {
        override fun onConnectionStateChange(g:BluetoothGatt,status:Int,newState:Int) {dispatch {if(g!=gatt)return@dispatch;safe {
            if(status!=BluetoothGatt.GATT_SUCCESS||newState==BluetoothProfile.STATE_DISCONNECTED){fail("Disconnected; durable bytes retained");return@safe}
            if(newState==BluetoothProfile.STATE_CONNECTED){ensure(permission(),1104);publish("Discovering RELAY service",null);try {ensure(g.discoverServices(),1301,"Service discovery failed")}catch(e:SecurityException){throw MipError(1104,"Nearby device permission was removed")}}
        }}}
        override fun onServicesDiscovered(g:BluetoothGatt,status:Int) {dispatch {if(g!=gatt)return@dispatch;safe {
            ensure(status==BluetoothGatt.GATT_SUCCESS,1301,"Service discovery failed");val service=g.getService(SERVICE)?:throw MipError(1001,"RELAY service not found")
            for(id in listOf(CONTROL,RX,TX,STATUS))chars[id]=service.getCharacteristic(id)?:throw MipError(1001,"Missing RELAY characteristic")
            fun has(id:UUID,bits:Int)=chars.getValue(id).properties and bits==bits
            ensure(has(CONTROL,BluetoothGattCharacteristic.PROPERTY_WRITE or BluetoothGattCharacteristic.PROPERTY_INDICATE)&&has(RX,BluetoothGattCharacteristic.PROPERTY_WRITE)&&has(STATUS,BluetoothGattCharacteristic.PROPERTY_WRITE or BluetoothGattCharacteristic.PROPERTY_NOTIFY),1001,"Incompatible GATT properties")
            ensure(chars.getValue(TX).properties and (BluetoothGattCharacteristic.PROPERTY_NOTIFY or BluetoothGattCharacteristic.PROPERTY_INDICATE)!=0,1001,"TX cannot notify/indicate")
            publish("Subscribing",null);subscribe()
        }}}
        override fun onDescriptorWrite(g:BluetoothGatt,d:BluetoothGattDescriptor,status:Int) {dispatch {if(g!=gatt)return@dispatch;safe {ensure(status==BluetoothGatt.GATT_SUCCESS,1301,"Notification subscription rejected");subscribing++;subscribe()}}}
        override fun onCharacteristicWrite(g:BluetoothGatt,ch:BluetoothGattCharacteristic,status:Int) {dispatch {if(g!=gatt)return@dispatch;if(status!=BluetoothGatt.GATT_SUCCESS){fail("GATT write failed ($status)");return@dispatch};if(queue.isNotEmpty())queue.removeFirst();writing=false;if(queue.isEmpty()&&disconnectWhenDrained)disconnectInternal() else sendNext()}}
        override fun onCharacteristicChanged(g:BluetoothGatt,ch:BluetoothGattCharacteristic,value:ByteArray) {if(g==gatt)notification(ch.uuid,value.clone())}
        @Deprecated("API <33 callback") override fun onCharacteristicChanged(g:BluetoothGatt,ch:BluetoothGattCharacteristic) {if(Build.VERSION.SDK_INT<33&&g==gatt)notification(ch.uuid,ch.value.clone())}
    }
}
