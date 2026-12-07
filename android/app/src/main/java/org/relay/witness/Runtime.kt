package org.relay.witness

import android.Manifest
import android.app.Application
import android.bluetooth.BluetoothManager
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.lifecycle.AndroidViewModel
import java.util.UUID
import org.relay.witness.mip.*
import java.util.concurrent.Executors

data class Peer(val address:String,val name:String,val rssi:Int)
class WitnessModel(app:Application):AndroidViewModel(app) {
    var store by mutableStateOf(runCatching { RelayStore(app) }.getOrNull());private set
    var notice by mutableStateOf<String?>(null)
    var error by mutableStateOf<String?>(if(store==null)uiString(R.string.ui_d5898207b0fa) else null)
    var revision by mutableIntStateOf(0)
    var busy by mutableStateOf(false)
    var peers by mutableStateOf<List<Peer>>(emptyList())
    var scanning by mutableStateOf(false)
    var scanError by mutableStateOf<String?>(null)
    private val executor=Executors.newSingleThreadScheduledExecutor()
    private val handler=Handler(Looper.getMainLooper())
    private val bluetooth=app.getSystemService(BluetoothManager::class.java)
    private var scanner:android.bluetooth.le.BluetoothLeScanner?=null
    var sessionText by mutableStateOf(uiString(R.string.ui_771e05f27b99))
    var sessionState by mutableIntStateOf(0)
    var sentBytes by mutableStateOf(0L)
    var receivedBytes by mutableStateOf(0L)
    private var central=store?.let { s -> GattCentral(app,s.node,executor) { message,session -> publishSession(message,session) } }
    init {store?.node?.changed={handler.post {revision++}};store?.uiChanged={handler.post {revision++}}}
    fun retryStorage() {
        if(busy||store!=null)return
        busy=true
        executor.execute {val restored=runCatching {RelayStore(getApplication())};handler.post {busy=false;store=restored.getOrNull();val s=store
            if(s==null)error=restored.exceptionOrNull()?.message?:uiString(R.string.ui_09daafe104ac) else {s.node.changed={handler.post {revision++}};s.uiChanged={handler.post {revision++}};central=GattCentral(getApplication(),s.node,executor) {message,session->publishSession(message,session)};error=null};revision++}}
    }
    private data class SessionView(val text:String,val state:Int,val sent:Long,val received:Long)
    private var pendingTelemetry:SessionView?=null
    private var telemetryTask:Runnable?=null
    private fun publishSession(message:String,session:Session?) {
        val snapshot=SessionView(message,session?.state?:0,session?.bytesSent?:0,session?.bytesReceived?:0)
        handler.post {
            fun apply(v:SessionView) {sessionText=v.text;sessionState=v.state;sentBytes=v.sent;receivedBytes=v.received}
            if(message.startsWith("Transfer ")) {
                pendingTelemetry=snapshot
                if(telemetryTask==null){val task=Runnable {pendingTelemetry?.let {apply(it)};pendingTelemetry=null;telemetryTask=null};telemetryTask=task;handler.postDelayed(task,200)}
            } else {
                telemetryTask?.let {handler.removeCallbacks(it)};telemetryTask=null;pendingTelemetry=null
                apply(snapshot);revision++
            }
        }
    }
    fun connect(address:String) {stopScan();central?.connect(address)}
    fun disconnect() {central?.disconnect();sessionText=uiString(R.string.ui_771e05f27b99);sessionState=12}

    fun action(block:(RelayStore)->Unit,done:()->Unit={}) {
        if(busy)return
        val s=store?:return
        busy=true
        executor.execute {
            val result=runCatching { block(s) }
            handler.post { busy=false;revision++;if(result.isSuccess)done() else error=result.exceptionOrNull()?.message?:uiString(R.string.ui_2570e741c2aa) }
        }
    }
    fun permissions():Array<String> = if(Build.VERSION.SDK_INT>=31)arrayOf(Manifest.permission.BLUETOOTH_SCAN,Manifest.permission.BLUETOOTH_CONNECT) else arrayOf(Manifest.permission.ACCESS_FINE_LOCATION,Manifest.permission.ACCESS_COARSE_LOCATION)
    fun permitted()=permissions().all { getApplication<Application>().checkSelfPermission(it)==PackageManager.PERMISSION_GRANTED }
    fun bluetoothState():String=when {
        bluetooth?.adapter==null->uiString(R.string.ui_f4b75185a1c3)
        !permitted()->uiString(R.string.ui_c879cc0fe574)
        runCatching { bluetooth.adapter.isEnabled }.getOrDefault(false)->uiString(R.string.ui_cbe6f045cdd7)
        else->uiString(R.string.ui_15965d5f8ce5)
    }
    fun sessionLabel():String=when(sessionState){1->uiString(R.string.ui_18161495929a);2,3,4->uiString(R.string.ui_409174a70b4c);5,6->uiString(R.string.ui_348fbb017f40);7,8,9->uiString(R.string.ui_09b6991b680b);10->uiString(R.string.ui_f4098e1081f2);11->uiString(R.string.ui_76a032e9c77c);else->uiString(R.string.ui_771e05f27b99)}
    fun internetState():String=runCatching {val manager=getApplication<Application>().getSystemService(android.net.ConnectivityManager::class.java);val network=manager.activeNetwork?:return@runCatching uiString(R.string.ui_930888ee28cc);val caps=manager.getNetworkCapabilities(network)?:return@runCatching uiString(R.string.ui_6c1960501ded);if(caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED))uiString(R.string.ui_5c6665109c90) else uiString(R.string.ui_f89585d64856)}.getOrDefault(uiString(R.string.ui_6c1960501ded))
    fun freeStorageBytes():Long?=runCatching {getApplication<Application>().filesDir.usableSpace}.getOrNull()
    private val callback=object:ScanCallback() {
        override fun onScanResult(type:Int,result:ScanResult) {
            val name=result.scanRecord?.deviceName?:uiString(R.string.ui_7fad2991ab0a)
            val address=result.device.address
            handler.post { peers=(peers.filterNot { it.address==address }+Peer(address,name,result.rssi)).sortedBy { it.address } }
        }
        override fun onScanFailed(code:Int) { handler.post { scanning=false;scanError=uiString(R.string.ui_e007dcc854db ,code) } }
    }
    fun discover() {
        if(scanning) { stopScan();return }
        scanError=null
        if(!permitted()) { scanError=uiString(R.string.ui_06c70b2cba7d);return }
        if(runCatching { bluetooth?.adapter?.isEnabled }.getOrDefault(false)!=true) { scanError=uiString(R.string.ui_bbd9b6856508);return }
        if(Build.VERSION.SDK_INT<31) {
            val location=getApplication<Application>().getSystemService(android.location.LocationManager::class.java)
            if(location.getProviders(true).isEmpty()){scanError=uiString(R.string.ui_03431d4aaf85);return}
        }
        try {
            scanner=bluetooth?.adapter?.bluetoothLeScanner?:error(uiString(R.string.ui_66db92341aeb))
            peers=emptyList()
            scanner!!.startScan(listOf(ScanFilter.Builder().setServiceUuid(ParcelUuid(UUID.fromString("7e1a0001-6d4b-4c52-8f21-52454c415931"))).build()),ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build(),callback)
            scanning=true
            handler.postDelayed({ stopScan() },15000)
        } catch(e:SecurityException) { scanError=uiString(R.string.ui_83e9849a3e19);scanning=false }
        catch(e:Exception) { scanError=e.message?:uiString(R.string.ui_b2e9efa486d9);scanning=false }
    }
    fun stopScan() { try { scanner?.stopScan(callback) } catch(e:SecurityException) { scanError=uiString(R.string.ui_b7e00d9b57a0) };scanning=false }
    override fun onCleared() { stopScan();central?.shutdown();executor.execute {store?.close()};executor.shutdown() }
}
