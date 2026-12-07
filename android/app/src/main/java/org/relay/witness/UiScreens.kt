@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)
package org.relay.witness

import android.app.DatePickerDialog
import android.app.TimePickerDialog
import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material.icons.automirrored.outlined.Assignment
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.*
import androidx.compose.ui.unit.dp
import org.relay.witness.mip.*
import java.util.Calendar

fun captureValidation(spec:CaptureSpec,value:String,type:Int,unit:String):String? {
    if(unit.toIntOrNull() !in 0..255)return uiString(R.string.ui_c198343da31f)
    if(value.isBlank())return uiString(R.string.ui_7cb0c627563c)
    return when(type) {
        0->if(value in listOf("true","false"))null else uiString(R.string.ui_012bf4658405)
        1->{val n=value.toLongOrNull();if(n==null)uiString(R.string.ui_59ed32630b94) else if(spec.range!=null&&n !in spec.range)uiString(R.string.ui_dac0fe69cc22 ,spec.range.first, spec.range.last) else null}
        2->runCatching {val d=value.toBigDecimal().stripTrailingZeros();val exp=if(d.signum()==0)0 else -d.scale();if(exp !in -9..9||d.unscaledValue().bitLength()>63)uiString(R.string.ui_acac84eea9c9) else null}.getOrElse {uiString(R.string.ui_b2dc372f5a59)}
        3->if(value.length>128||value.any {it!='\n'&&it.code !in 32..126})uiString(R.string.ui_17273f227c4f) else null
        4->if(value.length>512||value.length%2!=0||value.any {it !in "0123456789abcdefABCDEF"})uiString(R.string.ui_63a5520e43fd) else null
        else->uiString(R.string.ui_d85cf2ec2d8c)
    }
}
@Composable fun AdaptiveChoices(title:String,options:List<String>,selected:String,onSelect:(String)->Unit) {
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        var expanded by rememberSaveable {mutableStateOf(false)}
        if(maxWidth<340.dp||LocalDensity.current.fontScale>1.3f) {
            Column {OutlinedButton(onClick={expanded=true},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)) {Text("$title: ${choiceLabel(selected)}")}
                DropdownMenu(expanded,onDismissRequest={expanded=false}) {options.forEach {option->DropdownMenuItem(text={Text(choiceLabel(option))},onClick={onSelect(option);expanded=false},modifier=Modifier.semantics {this.selected=option==selected})}}
            }
        } else FlowRow(horizontalArrangement=Arrangement.spacedBy(8.dp),modifier=Modifier.semantics {isTraversalGroup=true}) {options.forEach {option->FilterChip(selected==option,{onSelect(option)},label={Text(choiceLabel(option))})}}
    }
}
@Composable fun ObservationTime(value:Long?,onChange:(Long)->Unit) {
    val context=LocalContext.current
    Column(verticalArrangement=Arrangement.spacedBy(8.dp)) {
        Text(uiString(R.string.ui_0e55ce4dd220),style=MaterialTheme.typography.titleMedium,modifier=Modifier.semantics {heading()})
        Note(value?.let {time(it)}?:uiString(R.string.ui_ab48aff3cd4f))
        OutlinedButton(onClick={onChange(System.currentTimeMillis())},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)) {Text(uiString(R.string.ui_472398ad046b))}
        TextButton(onClick={val calendar=Calendar.getInstance().apply {if(value!=null)timeInMillis=value};var accepted=false
            val date=DatePickerDialog(context,{_,year,month,day->calendar.set(year,month,day);accepted=true},calendar.get(Calendar.YEAR),calendar.get(Calendar.MONTH),calendar.get(Calendar.DAY_OF_MONTH))
            date.datePicker.minDate=0
            date.setOnDismissListener {if(accepted)TimePickerDialog(context,{_,hour,minute->calendar.set(Calendar.HOUR_OF_DAY,hour);calendar.set(Calendar.MINUTE,minute);calendar.set(Calendar.SECOND,0);calendar.set(Calendar.MILLISECOND,0);onChange(calendar.timeInMillis)},calendar.get(Calendar.HOUR_OF_DAY),calendar.get(Calendar.MINUTE),android.text.format.DateFormat.is24HourFormat(context)).show()}
            date.show()
        }) {Text(uiString(R.string.ui_889f282a7d8c))}
        Note(uiString(R.string.ui_028ef657fe5e))
    }
}
@Composable fun InfrastructureHealth(model:WitnessModel) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    val store=model.store!!;val context=LocalContext.current
    Page(uiString(R.string.ui_912604ec0426),uiString(R.string.ui_a86c5d422edc)) {
        Group {
            InfoRow(uiString(R.string.ui_1ed77c3f7ffc),uiString(R.string.ui_1be9f9633127),Icons.Outlined.Info);Divider()
            InfoRow(uiString(R.string.ui_7e5a975b6add),uiString(R.string.ui_8c90ec3f0c9d),Icons.Outlined.Fingerprint);Divider()
            InfoRow(uiString(R.string.ui_4ca0a75c2b7f),if(store.workspace==null)uiString(R.string.ui_6e0ea9b1a89d) else if(store.node.trust().policyConflicted)uiString(R.string.ui_7ddfc0c4f5d0) else uiString(R.string.ui_867fb106e2f7 ,store.node.trust().epoch),Icons.Outlined.Workspaces);Divider()
            InfoRow(uiString(R.string.ui_6924d136373e),if(model.permitted())uiString(R.string.ui_43b11ec486dd) else uiString(R.string.ui_7c7a8e5cc42e),Icons.Outlined.Security) {context.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,android.net.Uri.parse("package:${context.packageName}")))};Divider()
            InfoRow(uiString(R.string.ui_c3b414887e43),model.bluetoothState(),Icons.Outlined.Bluetooth) {context.startActivity(Intent(Settings.ACTION_BLUETOOTH_SETTINGS))};Divider()
            InfoRow(uiString(R.string.ui_f7f1997c6cd1),model.sessionLabel(),Icons.Outlined.Link);Divider()
            InfoRow(uiString(R.string.ui_66c06c11d179),model.internetState(),Icons.Outlined.CloudOff);Divider()
            InfoRow(uiString(R.string.ui_064b344f4997),uiString(R.string.ui_dff17a123ce3),Icons.Outlined.CloudOff);Divider()
            InfoRow(uiString(R.string.ui_9e092dda4f0e),model.freeStorageBytes()?.let {uiString(R.string.ui_3c20b959e1c5 ,android.text.format.Formatter.formatShortFileSize(context,it))}?:uiString(R.string.ui_696f7d732dea),Icons.Outlined.Storage);Divider()
            InfoRow(uiString(R.string.ui_03128bed9062),uiString(R.string.ui_94fea4ba3884),Icons.AutoMirrored.Outlined.Assignment);Divider()
            InfoRow(uiString(R.string.ui_00c9a888f3b8),uiString(R.string.ui_0972eb5d2c92),Icons.Outlined.Edit)
        }
        Note(uiString(R.string.ui_8d7e03686a06))
    }
}
@Composable fun PrivacyPage() {
    Page(uiString(R.string.ui_503ff256d74c)) {
        Group {InfoRow(uiString(R.string.ui_08a33285b8d3),uiString(R.string.ui_0db7e04933a4));Divider();InfoRow(uiString(R.string.ui_cbe0b25aec1c),uiString(R.string.ui_7b9e349b2106));Divider();InfoRow(uiString(R.string.ui_b2200a93eabd),uiString(R.string.ui_248ee1b910cb));Divider();InfoRow(uiString(R.string.ui_642e7d86380c),uiString(R.string.ui_c826eda4e5a7));Divider();InfoRow(uiString(R.string.ui_01aee7b2e7c1),uiString(R.string.ui_de16fa1c19cd));Divider();InfoRow(uiString(R.string.ui_00c9a888f3b8),uiString(R.string.ui_f716d8e566da));Divider();InfoRow(uiString(R.string.ui_9e0bf1494c4f),uiString(R.string.ui_03a4bb702f8e))}
    }
}
@Composable fun StoragePage(store:RelayStore) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    val context=LocalContext.current
    Page(uiString(R.string.ui_9e092dda4f0e)) {
        val files=context.databaseList().map {context.getDatabasePath(it)}
        Group {InfoRow(uiString(R.string.ui_d33176198158),store.count().toString());Divider();InfoRow(uiString(R.string.ui_a06787287d3d),android.text.format.Formatter.formatShortFileSize(context,files.sumOf {it.length()}));Divider();InfoRow(uiString(R.string.ui_c57dcc060371),android.text.format.Formatter.formatShortFileSize(context,context.filesDir.usableSpace));Divider();InfoRow(uiString(R.string.ui_5a5f41e7b313),uiString(R.string.ui_1d8aba75e9d6));Divider();InfoRow(uiString(R.string.ui_61224fe79adf),uiString(R.string.ui_fba81b01ab1b))}
        Note(uiString(R.string.ui_dfefbea647f8))
    }
}
@Composable fun MessageDetails(token:String,store:RelayStore) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    val message=store.messages().find {it.objectId==token||"draft-${it.id}"==token}
    if(message==null){MissingContent();return}
    Page(uiString(R.string.ui_57cf911c6c21)) {
        Group {InfoRow(uiString(R.string.ui_bae7d5be7082),message.status);Divider();InfoRow(uiString(R.string.ui_2a20c7503389),store.peerLabel(message.recipient));Divider();InfoRow(if(message.incoming)uiString(R.string.ui_01cd9066a336) else uiString(R.string.ui_87222e82bf5d),time(message.time));Divider();InfoRow(uiString(R.string.ui_4f9be057f0ea),message.body)}
        if(message.objectId==null)Note(uiString(R.string.ui_619bff4cf4da)) else {
            val record=store.node.all()[message.objectId]
            Group {InfoRow(uiString(R.string.ui_6da13addb000),record?.origin?.let {store.peerLabel(it)}?:uiString(R.string.ui_3775ebbdbeeb));Divider();InfoRow(uiString(R.string.ui_51d9934555e2),record?.audience?.joinToString {store.peerLabel(it)}?:uiString(R.string.ui_885280d5f7c0))}
            Section(uiString(R.string.ui_151805e0f758))
            val receipts=store.workspace?.let {store.repository.receipts(it).filter {it.id==message.objectId}}?:emptyList()
            if(receipts.isEmpty())Note(uiString(R.string.ui_550d203b73f0)) else Group {receipts.forEachIndexed {i,r->if(i>0)Divider();val ack=r.ack?.let {runCatching {Record.parse(it,store.node::key)}.getOrNull()};InfoRow(store.peerLabel(r.peer),"${receiptLabel(r.state)}\n${ack?.payload?.get(3)?.let {epochLabel(it)}?:uiString(R.string.no_signed_receipt)}")}}
            ExpandableDetails(uiString(R.string.ui_4be37be90bfc)) {SelectionId(uiString(R.string.ui_def724654556),message.objectId);record?.let {SelectionId(uiString(R.string.ui_21d09ec76cf1),it.origin)}}
        }
        Note(uiString(R.string.ui_2f8fa226471d))
    }
}
fun receiptLabel(state:Int)=when(state){2->uiString(R.string.ui_6a599877d753);3->uiString(R.string.ui_73f75316f9cd);5->uiString(R.string.ui_c7d8d5dcd7df);7->uiString(R.string.ui_eea956cde875);8->uiString(R.string.ui_a689a999a5e6);9->uiString(R.string.ui_27eeb7a291bf);else->uiString(R.string.ui_15edcf8c7d38)}
@Composable fun ExpandableDetails(title:String,content:@Composable ColumnScope.()->Unit) {
    var expanded by rememberSaveable {mutableStateOf(false)}
    Column(verticalArrangement=Arrangement.spacedBy(12.dp)) {
        OutlinedButton(onClick={expanded=!expanded},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp).semantics {stateDescription=if(expanded)uiString(R.string.ui_6d1704748e0c) else uiString(R.string.ui_0084e8faecb6)}) {Text(if(expanded)uiString(R.string.ui_15d11dc57553 ,title) else uiString(R.string.ui_e3f5681910c7 ,title))}
        if(expanded)content()
    }
}
@Composable fun RequirementDetail(m:Mission,token:String,model:WitnessModel,nav:(String)->Unit) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    val store=model.store!!;val specs=store.captures(m).filter {it.node==token};val values=store.evaluate(m);val value=values.values[token]?:2
    val state=Verdict.entries[listOf(1,0,2,3,4,5,6)[value]]
    val observations=store.observations(m.id).filter {o->specs.any {it.predicate==(o.predicate.toLong() and 0xffffffffL)&&store.node.record(o.id)?.payload?.get(0)?.bytes(32)?.hex()==it.entity}}
    Page(specs.firstOrNull()?.title?:uiString(R.string.ui_e9c366b4f3c3)) {
        Status(Evaluation(emptyMap(),state,""))
        specs.forEach {Note(it.description)}
        if(value==3)Note(uiString(R.string.ui_f1d421c89825))
        if(observations.isEmpty())Note(uiString(R.string.ui_b62fdd76d82b)) else Group {observations.forEachIndexed {i,o->if(i>0)Divider();InfoRow(o.value,"${store.peerLabel(o.source)} · ${evidenceState(o)}",Icons.Outlined.Description) {nav("evidence/${m.id}/${o.id}")}}}
        val eligible=specs.firstOrNull {store.canObserve(m,it)}
        if(eligible!=null)Primary(uiString(R.string.ui_09dfd1b7ef31),!model.busy) {nav("capture/${m.id}/$token")} else Note(uiString(R.string.ui_a8005a2f7e58))
        ExpandableDetails(uiString(R.string.ui_212a8d8c2d9c)) {SelectionId(uiString(R.string.ui_30ee552d63e5),token);Note(uiString(R.string.ui_83d3197ef4a9 ,sha(Cbor.encode(store.context(m))).hex()))}
    }
}

@Composable fun WorkspacePage(model:WitnessModel) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    val store=model.store!!
    Page(uiString(R.string.manage_workspaces)) {
        Note(uiString(R.string.workspace_switch_explanation))
        Group {store.workspaces().forEachIndexed {i,ws->
            if(i>0)Divider()
            InfoRow(store.workspaceLabel(ws),if(ws==store.workspace)uiString(R.string.workspace_current) else ws.take(16),Icons.Outlined.Workspaces) {
                if(ws!=store.workspace){model.disconnect();model.action({it.selectWorkspace(ws)})}
            }
        }}
    }
}
@Composable fun PeerDetails(address:String,model:WitnessModel) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    val peer=model.peers.find {it.address==address}
    Page(uiString(R.string.peer_details)) {
        if(peer==null){Note(uiString(R.string.peer_no_longer_listed));return@Page}
        Group {InfoRow(uiString(R.string.peer_name),peer.name);Divider();InfoRow(uiString(R.string.peer_address),peer.address);Divider();InfoRow(uiString(R.string.peer_signal),uiString(R.string.peer_signal_value,peer.rssi));Divider();InfoRow(uiString(R.string.peer_identity),uiString(R.string.peer_unverified))}
        Note(uiString(R.string.peer_trust_explanation))
        Primary(uiString(R.string.peer_connect)) {model.connect(address)}
        InfoRow(uiString(R.string.peer_session),model.sessionLabel())
    }
}
