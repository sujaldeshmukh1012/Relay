@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package org.relay.witness

import android.content.Intent
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.*
import androidx.compose.ui.semantics.Role
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.automirrored.outlined.ArrowForward
import androidx.compose.material.icons.automirrored.outlined.Assignment
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.viewmodel.compose.viewModel
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import org.relay.witness.mip.*

class MainActivity:ComponentActivity() {
    override fun onCreate(savedInstanceState:Bundle?) { super.onCreate(savedInstanceState);UiResources.current=resources;enableEdgeToEdge();setContent { WitnessApp() } }
}
internal val LocalRuntimeRevision=compositionLocalOf {0}
private val rootNames get()=listOf(uiString(R.string.ui_70f8bb9a8a53),uiString(R.string.ui_323ea30c1dcc),uiString(R.string.ui_53ebc572b4a4),uiString(R.string.ui_f1702b468627))
private val rootIcons=listOf(Icons.Outlined.Home,Icons.AutoMirrored.Outlined.Assignment,Icons.Outlined.Bluetooth,Icons.Outlined.ChatBubbleOutline)
internal fun time(ms:Long)=if(ms<=0)uiString(R.string.ui_ec422d7ce375) else java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.MEDIUM,java.text.DateFormat.SHORT).format(Date(ms))

@Composable fun WitnessApp(model:WitnessModel=viewModel()) {
    val store=model.store
    var appearance by rememberSaveable { mutableStateOf(store?.prefs?.getString("appearance","System")?:"System") }
    var tab by rememberSaveable { mutableIntStateOf(0) }
    var homeStack by rememberSaveable { mutableStateOf(listOf("root")) }
    var missionStack by rememberSaveable { mutableStateOf(listOf("root")) }
    var networkStack by rememberSaveable { mutableStateOf(listOf("root")) }
    var messageStack by rememberSaveable { mutableStateOf(listOf("root")) }
    val stack=when(tab) { 0->homeStack;1->missionStack;2->networkStack;else->messageStack }
    fun setStack(s:List<String>) { when(tab) { 0->homeStack=s;1->missionStack=s;2->networkStack=s;else->messageStack=s } }
    fun navigate(r:String) { setStack(stack+r) }
    fun back() { if(stack.size>1)setStack(stack.dropLast(1)) }
    var previousWorkspace by rememberSaveable {mutableStateOf(store?.workspace)}
    LaunchedEffect(store?.workspace) {if(previousWorkspace!=store?.workspace){homeStack=listOf("root");missionStack=listOf("root");networkStack=listOf("root");messageStack=listOf("root");tab=0;previousWorkspace=store?.workspace}}
    val route=if(previousWorkspace!=store?.workspace)"root" else stack.last()
    val keyboard=LocalSoftwareKeyboardController.current
    val focus=LocalFocusManager.current
    LaunchedEffect(route,tab) { focus.clearFocus();keyboard?.hide() }
    BackHandler(stack.size>1) { back() }
    val holder=rememberSaveableStateHolder()
    val lifecycle=androidx.lifecycle.compose.LocalLifecycleOwner.current.lifecycle
    DisposableEffect(lifecycle) {val observer=androidx.lifecycle.LifecycleEventObserver {_,event->if(event==androidx.lifecycle.Lifecycle.Event.ON_RESUME)model.revision++;if(event==androidx.lifecycle.Lifecycle.Event.ON_STOP)model.stopScan()};lifecycle.addObserver(observer);onDispose {lifecycle.removeObserver(observer)}}
    val snackbar=remember {SnackbarHostState()}
    LaunchedEffect(model.notice) {model.notice?.let {snackbar.showSnackbar(it);model.notice=null}}
    val revision=model.revision
    val missions=remember(revision) { store?.missions()?:emptyList() }
    WitnessTheme(appearance) {
        CompositionLocalProvider(LocalRuntimeRevision provides revision) {
        if(store==null) { Surface(Modifier.fillMaxSize(),color=MaterialTheme.colorScheme.background) { Column(Modifier.padding(24.dp).statusBarsPadding()) { Text(uiString(R.string.ui_91572e01dbc6),style=MaterialTheme.typography.headlineMedium);Text(model.error?:uiString(R.string.ui_1363d05e9094));Spacer(Modifier.height(16.dp));Primary(uiString(R.string.ui_22eeb9187940),!model.busy) {model.retryStorage()} } };return@CompositionLocalProvider }
        BoxWithConstraints {
            val wide=maxWidth>=600.dp
            val largeLabels=LocalDensity.current.fontScale>1.3f
            Scaffold(containerColor=MaterialTheme.colorScheme.background,snackbarHost={SnackbarHost(snackbar)},bottomBar={ if(!wide&&!WindowInsets.isImeVisible) {
                Column(Modifier.fillMaxWidth().semantics {isTraversalGroup=true}) {
                    if(largeLabels)Text(rootNames[tab],Modifier.fillMaxWidth().padding(horizontal=20.dp,vertical=6.dp).clearAndSetSemantics {}.testTag("active_navigation_label"),style=MaterialTheme.typography.labelLarge,textAlign=androidx.compose.ui.text.style.TextAlign.Center)
                    NavigationBar(containerColor=MaterialTheme.colorScheme.surface,tonalElevation=0.dp) {
                        rootNames.forEachIndexed { i,label -> NavigationBarItem(selected=tab==i,onClick={tab=i},modifier=Modifier.testTag("nav_$i").semantics {contentDescription=label},icon={Icon(rootIcons[i],null)},label=if(largeLabels)null else ({Text(label,maxLines=1,style=MaterialTheme.typography.labelMedium)}),colors=NavigationBarItemDefaults.colors(indicatorColor=MaterialTheme.colorScheme.primaryContainer)) }
                    }
                }
            } }) { padding ->
                Row(Modifier.fillMaxSize().padding(padding)) {
                    if(wide) NavigationRail(modifier=Modifier.width(if(largeLabels)132.dp else 80.dp),containerColor=MaterialTheme.colorScheme.surface) { Spacer(Modifier.height(24.dp));rootNames.forEachIndexed { i,label -> NavigationRailItem(selected=tab==i,onClick={tab=i},modifier=Modifier.width(if(largeLabels)132.dp else 80.dp).testTag("nav_$i").semantics {contentDescription=label},icon={Icon(rootIcons[i],null)},label={Text(label)}) } }
                    Column(Modifier.weight(1f).fillMaxHeight().widthIn(max=900.dp)) {
                        Row(Modifier.fillMaxWidth().heightIn(min=56.dp).padding(horizontal=12.dp),verticalAlignment=Alignment.CenterVertically) {
                            if(stack.size>1) IconButton(onClick={back()}) { Icon(Icons.AutoMirrored.Outlined.ArrowBack,uiString(R.string.ui_b52b36b7269f)) }
                            Text(if(stack.size>1)rootNames[tab] else store.workspaceName,Modifier.weight(1f).padding(start=8.dp),style=MaterialTheme.typography.bodyMedium,color=MaterialTheme.colorScheme.onSurfaceVariant,maxLines=1,overflow=TextOverflow.Ellipsis)
                            if(tab==0 && route=="root")IconButton(onClick={navigate("settings")}) { Icon(Icons.Outlined.Settings,uiString(R.string.ui_c7f73bb54d92)) }
                            if(tab==1 && route=="root" && store.workspace!=null)TextButton(onClick={navigate("create")}) { Icon(Icons.Outlined.Add,null);Text(uiString(R.string.ui_6e157c5da441)) }
                            if(tab==3 && route=="root" && store.workspace!=null)IconButton(onClick={navigate("compose")}) { Icon(Icons.Outlined.Edit,uiString(R.string.ui_e6172c488b3d)) }
                        }
                        if(model.busy)LinearProgressIndicator(Modifier.fillMaxWidth())
                        holder.SaveableStateProvider("${store.workspace?:"none"}/$tab/$route") {
                            when {
                                route=="setup" -> Setup(model) { back() }
                                route=="create" -> CreateMission(model) { id -> setStack(listOf("root","mission/$id")) }
                                route.startsWith("mission/") -> missions.find { it.id==route.substringAfter("mission/") }?.let { MissionDetail(it,model,::navigate) } ?: MissingContent()
                                route.startsWith("capture/") -> {
                                    val parts=route.split('/');val mission=missions.find { it.id==parts[1] }
                                    mission?.let { Capture(it,parts[2],model) { setStack(listOf("root","mission/${it.id}")) } }?:MissingContent()
                                }
                                route.startsWith("evidence/") -> {
                                    val parts=route.split('/');val mission=missions.find { it.id==parts[1] }
                                    val obs=mission?.let { store.observations(it.id).find { o->o.id==parts[2] } }
                                    if(mission!=null && obs!=null) EvidenceDetail(mission,obs,model) {back()} else MissingContent()
                                }
                                route.startsWith("proof/") -> ObjectDetail(route.substringAfter('/'),store)
                                route=="settings" -> SettingsPage(model,appearance,{appearance=it;store.prefs.edit().putString("appearance",it).apply()},::navigate)
                                route=="about" -> About()
                                route=="health" -> InfrastructureHealth(model)
                                route=="privacy" -> PrivacyPage()
                                route=="storage" -> StoragePage(store)
                                route=="workspaces" -> WorkspacePage(model)
                                route.startsWith("peer/") -> PeerDetails(route.substringAfter('/'),model)
                                route.startsWith("message/") -> MessageDetails(route.substringAfter('/'),store)
                                route.startsWith("requirement/") -> {val parts=route.split('/');missions.find {it.id==parts[1]}?.let {RequirementDetail(it,parts[2],model,::navigate)}?:MissingContent()}
                                route=="lab" -> Lab(store)
                                route=="enroll" -> Enrollment(model) { back() }
                                route=="issue" -> IssueEnrollment(model)
                                route.startsWith("capsules/") -> CapsulePage(route.substringAfter('/'),model)
                                route=="transfers" -> TransferPage(store)
                                route=="compose" -> ComposeMessage(model) { recipient -> setStack(stack.dropLast(1)+"thread/$recipient") }
                                route.startsWith("thread/") -> Conversation(route.substringAfter('/'),model,::navigate)
                                route=="activity" -> ActivityPage(store)
                                tab==0 -> Home(model,missions,::navigate,{tab=1})
                                tab==1 -> MissionList(store,missions,::navigate)
                                tab==2 -> Network(model,::navigate)
                                else -> Messages(store,::navigate)
                            }
                        }
                    }
                }
            }
        }
        model.error?.let { error -> AlertDialog(onDismissRequest={model.error=null},title={Text(uiString(R.string.ui_fa5751f15299))},text={Text(error)},confirmButton={TextButton(onClick={model.error=null}) {Text(uiString(R.string.ui_bbfa773e5a63))}}) }
    }
    }
}

@Composable internal fun Page(title:String,subtitle:String?=null,root:Boolean=false,content:@Composable ColumnScope.()->Unit) {
    Column(Modifier.fillMaxSize().imePadding().verticalScroll(rememberScrollState()).padding(start=20.dp,end=20.dp,bottom=28.dp),verticalArrangement=Arrangement.spacedBy(20.dp)) {
        Column { Text(title,style=if(root)MaterialTheme.typography.headlineLarge else MaterialTheme.typography.headlineMedium,modifier=Modifier.semantics { heading() });if(subtitle!=null)Text(subtitle,Modifier.padding(top=6.dp),style=MaterialTheme.typography.bodyMedium,color=MaterialTheme.colorScheme.onSurfaceVariant) }
        content()
    }
}
@Composable internal fun Group(content:@Composable ColumnScope.()->Unit) {
    Surface(shape=RoundedCornerShape(14.dp),border=BorderStroke(1.dp,MaterialTheme.colorScheme.outlineVariant),color=MaterialTheme.colorScheme.surface,modifier=Modifier.fillMaxWidth()) { Column(content=content) }
}
@Composable internal fun Section(title:String,action:String?=null,onAction:()->Unit={}) {
    Row(Modifier.fillMaxWidth(),verticalAlignment=Alignment.CenterVertically) { Text(title,Modifier.weight(1f).semantics {heading()},style=MaterialTheme.typography.titleMedium);if(action!=null)TextButton(onClick=onAction) {Text(action)} }
}
@Composable internal fun InfoRow(title:String,detail:String,icon:ImageVector?=null,onClick:(()->Unit)?=null) {
    Row(Modifier.semantics(mergeDescendants=true) {}.fillMaxWidth().then(if(onClick!=null)Modifier.clickable(onClickLabel=title,role=Role.Button,onClick=onClick) else Modifier).heightIn(min=72.dp).padding(16.dp),verticalAlignment=Alignment.CenterVertically,horizontalArrangement=Arrangement.spacedBy(12.dp)) {
        if(icon!=null)Icon(icon,null,Modifier.size(22.dp),tint=MaterialTheme.colorScheme.onSurfaceVariant)
        Column(Modifier.weight(1f)) { Text(title,style=MaterialTheme.typography.bodyLarge,fontWeight=FontWeight.Medium);Text(detail,style=MaterialTheme.typography.bodyMedium,color=MaterialTheme.colorScheme.onSurfaceVariant) }
        if(onClick!=null)Icon(Icons.Outlined.ChevronRight,null,Modifier.size(20.dp),tint=MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
@Composable internal fun Divider() { HorizontalDivider(Modifier.padding(horizontal=16.dp),color=MaterialTheme.colorScheme.outlineVariant) }
@Composable internal fun Primary(text:String,enabled:Boolean=true,onClick:()->Unit) { val keyboard=LocalSoftwareKeyboardController.current;val focus=LocalFocusManager.current;Button(onClick={focus.clearFocus();keyboard?.hide();onClick()},enabled=enabled,modifier=Modifier.fillMaxWidth().heightIn(min=52.dp),shape=RoundedCornerShape(12.dp),contentPadding=PaddingValues(horizontal=18.dp,vertical=14.dp)) {Text(text)} }
@Composable internal fun Note(text:String) { Text(text,style=MaterialTheme.typography.bodyMedium,color=MaterialTheme.colorScheme.onSurfaceVariant) }
@Composable internal fun Status(e:Evaluation,hero:Boolean=false) {
    Text("${e.state.marker}  ${stateLabel(e.state)}",modifier=Modifier.clearAndSetSemantics {contentDescription=stateLabel(e.state)},style=MaterialTheme.typography.titleMedium,color=if(hero)when(e.state) {Verdict.SUPPORTED->Color(0xFF8BE0B2);Verdict.BLOCKED,Verdict.INVALID->Color(0xFFFF9EAC);else->Color(0xFFFFD28B)} else verdictColor(e.state))
}
@Composable internal fun Empty(icon:ImageVector,title:String,body:String,action:String?=null,onAction:()->Unit={}) {
    Column(Modifier.fillMaxWidth().padding(vertical=22.dp),horizontalAlignment=Alignment.Start,verticalArrangement=Arrangement.spacedBy(14.dp)) {
        Surface(shape=RoundedCornerShape(12.dp),color=MaterialTheme.colorScheme.surfaceVariant) {Icon(icon,null,Modifier.padding(14.dp).size(28.dp),tint=MaterialTheme.colorScheme.primary)}
        Text(title,style=MaterialTheme.typography.headlineMedium);Note(body)
        if(action!=null)Primary(action,onClick=onAction)
    }
}
@Composable internal fun MissingContent() { Page(uiString(R.string.ui_b5ef75a5769b)) { Note(uiString(R.string.ui_1b89287f2998)) } }

@Composable private fun Home(model:WitnessModel,missions:List<Mission>,nav:(String)->Unit,all:()->Unit) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    val store=model.store!!
    val active=missions.find { it.id==store.prefs.getString("activeMission",null) }?:missions.firstOrNull()
    Page(uiString(R.string.ui_70f8bb9a8a53),root=true) {
        Row(Modifier.fillMaxWidth().clickable(onClickLabel=uiString(R.string.ui_912604ec0426),role=Role.Button) {nav("health")}.heightIn(min=48.dp),verticalAlignment=Alignment.CenterVertically,horizontalArrangement=Arrangement.spacedBy(8.dp)) { Icon(Icons.Outlined.CloudOff,null,Modifier.size(18.dp),tint=MaterialTheme.colorScheme.onSurfaceVariant);Note("${model.bluetoothState()} · ${model.internetState()}") }
        when {
            store.workspace==null -> Column {Empty(Icons.Outlined.Workspaces,uiString(R.string.ui_ad591e051921),uiString(R.string.ui_70ebfe78c789),uiString(R.string.ui_8e0938b458e5)) {nav("setup")};OutlinedButton(onClick={nav("enroll")},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)) {Text(uiString(R.string.join_workspace))}}
            active==null -> Empty(Icons.AutoMirrored.Outlined.Assignment,uiString(R.string.ui_def057df13d7),uiString(R.string.ui_4d57f2b58a8c),uiString(R.string.ui_c5baa93d8679)) {nav("create")}
            else -> {
                val e=store.evaluation(active)
                Surface(color=heroColor(),shape=RoundedCornerShape(20.dp),border=BorderStroke(1.dp,Color(0xFF344259)),modifier=Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(22.dp),verticalArrangement=Arrangement.spacedBy(14.dp)) {
                        Text(uiString(R.string.ui_d8497e8ee6d3),style=MaterialTheme.typography.labelSmall,letterSpacing=1.6.sp,color=HeroMuted)
                        Column(verticalArrangement=Arrangement.spacedBy(5.dp)) {Text(active.title,style=MaterialTheme.typography.headlineMedium,color=Color.White);Text(active.scope,style=MaterialTheme.typography.bodyMedium,color=HeroMuted)}
                        Status(e,true)
                        Text(e.reason,style=MaterialTheme.typography.bodyMedium,color=HeroMuted)
                        RuntimeProofPath(active,store,compact=true,hero=true,onRequirement={nav("requirement/${active.id}/$it")})
                        Button(onClick={store.open(active.id);nav("mission/${active.id}")},colors=ButtonDefaults.buttonColors(containerColor=HeroAction,contentColor=Hero),shape=RoundedCornerShape(10.dp),modifier=Modifier.fillMaxWidth().heightIn(min=50.dp)) {Text(uiString(R.string.ui_49858332c26b),Modifier.weight(1f));Icon(Icons.AutoMirrored.Outlined.ArrowForward,null,Modifier.size(20.dp))}
                    }
                }
                val needed=store.captures(active).filter { store.evaluate(active).values[it.node]==2 }
                if(e.state!=Verdict.SUPPORTED && needed.isNotEmpty()) {
                    Column { Section(uiString(R.string.ui_5bb50ecf3a95));Spacer(Modifier.height(10.dp));Group { val r=needed.first();InfoRow(r.title,r.description,Icons.Outlined.RadioButtonUnchecked) {nav("capture/${active.id}/${r.node}")} } }
                }
                Column {Section(uiString(R.string.ui_ffd224e28a95),uiString(R.string.ui_931e1a4b152a),all);Spacer(Modifier.height(8.dp));Group { missions.take(3).forEachIndexed { i,m -> if(i>0)Divider();MissionRow(m,store) {store.open(m.id);nav("mission/${m.id}")} } } }
            }
        }
        val attention=missions.filter {store.evaluation(it).state in listOf(Verdict.CONFLICTED,Verdict.STALE)}
        val failed=store.workspace?.let {store.repository.receipts(it).any {r->r.state in listOf(8,9)}}?:false
        if(attention.isNotEmpty()||failed)Column {Section(uiString(R.string.ui_a126722ec044));Spacer(Modifier.height(10.dp));Group {attention.forEach {m->InfoRow(m.title,store.evaluation(m).reason,Icons.Outlined.WarningAmber) {store.open(m.id);nav("mission/${m.id}")}};if(failed)InfoRow(uiString(R.string.ui_183b94a88028),uiString(R.string.ui_85d82acd714c),Icons.Outlined.SyncProblem) {nav("transfers")}}}
        if(store.activity().isNotEmpty())Column {Section(uiString(R.string.ui_72d5617f3f47),uiString(R.string.ui_931e1a4b152a)) {nav("activity")};ActivityRows(store.activity().take(3))}
    }
}
@Composable private fun MissionRow(m:Mission,store:RelayStore,onClick:()->Unit) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    val e=store.evaluation(m)
    Row(Modifier.fillMaxWidth().clickable(onClick=onClick).heightIn(min=86.dp).padding(16.dp),verticalAlignment=Alignment.CenterVertically,horizontalArrangement=Arrangement.spacedBy(12.dp)) {
        Surface(shape=RoundedCornerShape(10.dp),color=MaterialTheme.colorScheme.surfaceVariant) {Icon(Icons.AutoMirrored.Outlined.Assignment,null,Modifier.padding(9.dp).size(21.dp),tint=MaterialTheme.colorScheme.onSurfaceVariant)}
        Column(Modifier.weight(1f),verticalArrangement=Arrangement.spacedBy(3.dp)) {Text(m.title,style=MaterialTheme.typography.titleMedium);Text(m.scope,style=MaterialTheme.typography.bodyMedium,color=MaterialTheme.colorScheme.onSurfaceVariant);Text("${e.state.marker} ${stateLabel(e.state)}",style=MaterialTheme.typography.bodyMedium,color=verdictColor(e.state))}
        Icon(Icons.Outlined.ChevronRight,null,Modifier.size(20.dp))
    }
}
@Composable private fun MissionList(store:RelayStore,missions:List<Mission>,nav:(String)->Unit) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    var query by rememberSaveable {mutableStateOf("")};var filter by rememberSaveable {mutableStateOf("All")}
    val filtered=missions.filter { (it.title+" "+it.scope).contains(query,true) && when(filter) {"Needs evidence"->store.evaluation(it).state==Verdict.INCOMPLETE;"Supported"->store.evaluation(it).state==Verdict.SUPPORTED;else->true} }
    LazyColumn(Modifier.fillMaxSize(),state=rememberLazyListState(),contentPadding=PaddingValues(20.dp),verticalArrangement=Arrangement.spacedBy(16.dp)) {
        item {Text(uiString(R.string.ui_323ea30c1dcc),style=MaterialTheme.typography.headlineLarge,modifier=Modifier.semantics {heading()})}
        item {OutlinedTextField(query,{query=it},Modifier.fillMaxWidth(),placeholder={Text(uiString(R.string.ui_08178e81f5a7))},leadingIcon={Icon(Icons.Outlined.Search,null)},singleLine=true,shape=RoundedCornerShape(12.dp))}
        item {AdaptiveChoices(uiString(R.string.ui_57e486ce18ce),listOf("All","Needs evidence","Supported"),filter,{filter=it})}
        if(filtered.isEmpty()) item {Empty(Icons.AutoMirrored.Outlined.Assignment,if(missions.isEmpty())uiString(R.string.ui_097b381ca7e4) else uiString(R.string.ui_9fcdafcb132c),if(missions.isEmpty())uiString(R.string.ui_bf36d1858eb3) else uiString(R.string.ui_08a8505473f8),if(missions.isEmpty())if(store.workspace==null)uiString(R.string.ui_8e0938b458e5) else uiString(R.string.ui_c5baa93d8679) else null) {nav(if(store.workspace==null)"setup" else "create")}}
        items(filtered,key={it.id}) {m -> Group {MissionRow(m,store) {store.open(m.id);nav("mission/${m.id}")}}}
    }
}
@Composable private fun MissionDetail(m:Mission,model:WitnessModel,nav:(String)->Unit) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    val store=model.store!!;val observations=store.observations(m.id);val e=store.evaluation(m)
    Page(m.title,uiString(R.string.ui_2a59368eb83d ,m.scope, store.node.record(m.id)?.payload?.get(0))) {
        Group { Column(Modifier.padding(18.dp),verticalArrangement=Arrangement.spacedBy(8.dp)) {Status(e);Text(e.reason,style=MaterialTheme.typography.bodyLarge);Note(uiString(R.string.ui_4d3720945a82 ,epochLabel(store.context(m)[1]), store.node.trust().epoch))}}
        if(e.state!=Verdict.SUPPORTED) {
            val next=store.captures(m).firstOrNull { store.evaluate(m).values[it.node] in listOf(0,2,3,4) }
            Column(verticalArrangement=Arrangement.spacedBy(10.dp)) {Section(uiString(R.string.ui_5bb50ecf3a95));Text(next?.description?:uiString(R.string.ui_b83b9657a305),style=MaterialTheme.typography.bodyLarge);if(next!=null)Primary(uiString(R.string.ui_09dfd1b7ef31),!model.busy) {nav("capture/${m.id}/${next.node}")}}
        }
        Column {Section(uiString(R.string.ui_84026f2d8b42));Spacer(Modifier.height(12.dp));Group {Column(Modifier.padding(16.dp)) {RuntimeProofPath(m,store,onRequirement={nav("requirement/${m.id}/$it")})}}}
        Column {Section(uiString(R.string.ui_7ea014de7bfb));Spacer(Modifier.height(10.dp));if(observations.isEmpty())Note(uiString(R.string.ui_06fbad2640b4)) else Group {observations.forEachIndexed {i,o -> if(i>0)Divider();val req=store.captures(m).firstOrNull {it.predicate==(o.predicate.toLong() and 0xffffffffL)}?:CaptureSpec("",m.entity,o.predicate.toLong(),uiString(R.string.ui_b6b2f25a5d55 ,o.predicate),uiString(R.string.ui_bc763cd41210),3,0);InfoRow("${req.title}: ${displayValue(o.predicate,o.value)}",evidenceState(o),Icons.Outlined.Description) {nav("evidence/${m.id}/${o.id}")}}}}
        Column {Section(uiString(R.string.ui_778007bb6cf8));Spacer(Modifier.height(10.dp));Group {InfoRow(uiString(R.string.ui_ee52de07fc5b),m.id.take(12)+uiString(R.string.ui_8ac1e5af18d5),Icons.Outlined.Fingerprint) {nav("proof/${m.id}")};Divider();InfoRow(uiString(R.string.ui_76855d9c32a2),uiString(R.string.ui_f238a14ffad6),Icons.Outlined.Sync) {nav("capsules/${m.id}")}}}
    }
}
private fun displayValue(predicate:Int,value:String)=when(value){"true"->uiString(R.string.ui_5397e0583f14);"false"->uiString(R.string.ui_816c52fd2bdd);else->value}

@Composable private fun Setup(model:WitnessModel,done:()->Unit) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    val store=model.store!!;var name by rememberSaveable {mutableStateOf(store.draft("workspaceName").ifBlank {uiString(R.string.ui_4d205d135ee6)})}
    Page(uiString(R.string.ui_8e0938b458e5),uiString(R.string.ui_0b37faf517ac)) {
        OutlinedTextField(name,{name=it;store.draft("workspaceName",it)},Modifier.fillMaxWidth(),label={Text(uiString(R.string.ui_6e0f2ba26a5e))},singleLine=true)
        Group {InfoRow(uiString(R.string.ui_a7f9620cca32),uiString(R.string.ui_b9066b01eb2c),Icons.Outlined.Fingerprint);Divider();InfoRow(uiString(R.string.ui_b5516e0939c8),uiString(R.string.ui_879ca26b5ecf),Icons.Outlined.Workspaces)}
        Note(uiString(R.string.ui_1992d12fb5d2))
        Primary(uiString(R.string.ui_a7052a026088),name.isNotBlank()&&!model.busy) {model.action({it.setup(name)},done)}
    }
}
@Composable private fun CreateMission(model:WitnessModel,done:(String)->Unit) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    val store=model.store!!
    var title by rememberSaveable {mutableStateOf(store.draft("missionTitle"))};var scope by rememberSaveable {mutableStateOf(store.draft("missionScope"))}
    var review by rememberSaveable {mutableStateOf(false)}
    Page(if(review)uiString(R.string.ui_f0d28042afab) else uiString(R.string.ui_143e684fd7af),uiString(R.string.ui_48676c63b57d)) {
        if(!review) {
            OutlinedTextField(title,{title=it;store.draft("missionTitle",it)},Modifier.fillMaxWidth(),label={Text(uiString(R.string.ui_9ac35b8a41ef))},placeholder={Text(uiString(R.string.ui_50d2c44c9325))},singleLine=true)
            OutlinedTextField(scope,{scope=it;store.draft("missionScope",it)},Modifier.fillMaxWidth(),label={Text(uiString(R.string.ui_2620d12a8e04))},placeholder={Text(uiString(R.string.ui_c7a8d62a7b91))},singleLine=true)
        } else {Text(title,style=MaterialTheme.typography.titleLarge);Note(scope)}
        Group {Column(Modifier.padding(18.dp),verticalArrangement=Arrangement.spacedBy(12.dp)) {Text(uiString(R.string.ui_24220025a0a5),style=MaterialTheme.typography.titleMedium);Text(uiString(R.string.ui_fd56392fe760),style=MaterialTheme.typography.bodyLarge);Text(uiString(R.string.ui_40f0b427d43b),style=MaterialTheme.typography.titleMedium);Text(uiString(R.string.ui_2b81fd419eaf),style=MaterialTheme.typography.bodyLarge)}}
        Note(uiString(R.string.ui_08c788d4cd32))
        Note(uiString(R.string.ui_21f334476617))
        if(review) {
            Primary(uiString(R.string.ui_1743ea307893),!model.busy) {var id="";model.action({id=it.createMission(title,scope)}) {done(id)}}
            TextButton(onClick={review=false}) {Text(uiString(R.string.ui_5964634bcdae))}
        } else Primary(uiString(R.string.ui_f0d28042afab),title.isNotBlank()&&scope.isNotBlank()) {review=true}
    }
}
@Composable private fun Capture(m:Mission,token:String,model:WitnessModel,done:()->Unit) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    val store=model.store!!;val options=store.captures(m).filter {it.node==token}.ifEmpty {listOf(store.capture(m,token))}
    var selected by rememberSaveable {mutableIntStateOf(0)}
    val req=options[selected.coerceIn(options.indices)];val predicate=req.predicate.toInt();val key="capture/${m.id}/${req.node}/${req.entity}/${req.predicate}"
    var inputType by rememberSaveable(key) {mutableIntStateOf(store.draft("$key/type").toIntOrNull()?:req.type)}
    var inputUnit by rememberSaveable(key) {mutableStateOf(store.draft("$key/unit").ifBlank {req.unit.toString()})}
    var value by rememberSaveable(key) {mutableStateOf(store.draft(key))};var review by rememberSaveable {mutableStateOf(false)}
    fun update(v:String) {value=v;store.draft(key,v)}
    val validation=captureValidation(req,value,inputType,inputUnit)
    val allowed=store.canObserve(m,req)
    val valid=validation==null&&allowed
    var observedMillis by rememberSaveable(key) {mutableStateOf(store.draft("$key/observedMillis").toLongOrNull())}
    val epochKind=store.context(m)[1].map()[0].int()
    val epoch=when(epochKind){0->observedMillis?.let {mapOf(0 to 0,1 to it,2 to 0)};1->null;else->mapOf(0 to 2,1 to store.node.trust().epoch,2 to 0)}
    val canReview=valid&&(epochKind!=0||observedMillis!=null)
    Page(if(review)uiString(R.string.ui_4bb2b9ef731f) else uiString(R.string.ui_09dfd1b7ef31),"${m.title} · ${m.scope}") {
        if(options.size>1)Group {options.forEachIndexed {i,spec->InfoRow(if(selected==i)uiString(R.string.ui_f0249a195237 ,spec.title) else spec.title,uiString(R.string.ui_a7068b9d4e0e ,spec.entity.take(12))) {selected=i;review=false}}}
        Text(req.title,style=MaterialTheme.typography.titleLarge);Note(req.description)
        if(req.flexible&&!review) {
            FlowRow(horizontalArrangement=Arrangement.spacedBy(6.dp)) {listOf(uiString(R.string.ui_b76ff4906f33),uiString(R.string.ui_9edcffff4461),uiString(R.string.ui_947fb644ca67),uiString(R.string.ui_c3328c39b0e2),uiString(R.string.ui_8e5fdab92dec)).forEachIndexed {i,label->FilterChip(inputType==i,{inputType=i;store.draft("$key/type",i.toString());update("")},label={Text(label)})}}
            OutlinedTextField(inputUnit,{inputUnit=it;store.draft("$key/unit",it)},Modifier.fillMaxWidth(),label={Text(uiString(R.string.ui_4bb37026bb41))},singleLine=true,keyboardOptions=KeyboardOptions(keyboardType=KeyboardType.Number))
        }
        if(!allowed)Text(uiString(R.string.ui_f0edc924931d),color=MaterialTheme.colorScheme.error)
        if(!review&&epochKind==0)ObservationTime(observedMillis) {observedMillis=it;store.draft("$key/observedMillis",it.toString())}
        if(review) {
            Group {InfoRow(uiString(R.string.ui_bc763cd41210),displayValue(predicate,value));Divider();InfoRow(uiString(R.string.ui_6da13addb000),store.deviceId.hex().take(16)+uiString(R.string.ui_8d6d790203c3));Divider();InfoRow(uiString(R.string.ui_14782fc15d4f),if(epochKind==1)uiString(R.string.ui_e06f85e9dff2) else epochLabel(epoch));Divider();InfoRow(uiString(R.string.ui_3424edc2354c),uiString(R.string.ui_3e213a2bce86))}
            Note(uiString(R.string.ui_29fe06e8439b))
            Primary(uiString(R.string.ui_5dec5ba64291),canReview&&!model.busy) {model.action({it.record(m,req,value,inputType,inputUnit.toInt(),epoch)}) {model.notice=uiString(R.string.ui_38f11add3956);done()}}
            TextButton(onClick={review=false}) {Text(uiString(R.string.ui_e9eb0f129466))}
        } else {
            if(inputType!=0)OutlinedTextField(value,{update(it)},Modifier.fillMaxWidth(),label={Text(if(req.title==uiString(R.string.ui_45bd908df490))uiString(R.string.ui_09db76f831ab) else uiString(R.string.ui_80a3c0035f92))},supportingText={Text(if(value.isNotBlank()&&validation!=null)validation else "${typeLabel(inputType)} · ${unitLabel(inputUnit.toIntOrNull()?:0)}")},isError=value.isNotBlank()&&validation!=null,keyboardOptions=KeyboardOptions(keyboardType=if(inputType in listOf(1,2))KeyboardType.Decimal else KeyboardType.Text),singleLine=true)
            else Group {Column(Modifier.selectableGroup()) {listOf("true" to uiString(R.string.ui_5397e0583f14),"false" to uiString(R.string.ui_816c52fd2bdd)).forEachIndexed {i,(v,label)->if(i>0)Divider();Row(Modifier.fillMaxWidth().selectable(selected=value==v,onClick={update(v)},role=Role.RadioButton).heightIn(min=60.dp).padding(horizontal=12.dp),verticalAlignment=Alignment.CenterVertically) {RadioButton(value==v,onClick=null);Text(label,style=MaterialTheme.typography.bodyLarge)}}}}
            Note(uiString(R.string.ui_236b5c6ed13c))
            Primary(uiString(R.string.ui_4bb2b9ef731f),canReview&&!model.busy) {review=true}
            TextButton(onClick={update("");done()}) {Text(uiString(R.string.ui_d4acc75099fc))}
        }
    }
}
@Composable private fun EvidenceDetail(m:Mission,o:Observation,model:WitnessModel,done:()->Unit) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    var confirm by rememberSaveable {mutableStateOf(false)}
    val store=model.store!!;val req=store.captures(m).firstOrNull {it.predicate==(o.predicate.toLong() and 0xffffffffL)}?:CaptureSpec("",m.entity,o.predicate.toLong(),uiString(R.string.ui_b6b2f25a5d55 ,o.predicate),uiString(R.string.ui_bc763cd41210),3,0)
    Page(req.title) {
        Text(displayValue(o.predicate,o.value),style=MaterialTheme.typography.headlineMedium)
        Group {InfoRow(uiString(R.string.ui_bae7d5be7082),evidenceState(o));Divider();InfoRow(uiString(R.string.ui_6da13addb000),o.source.take(16)+uiString(R.string.ui_8d6d790203c3));Divider();InfoRow(uiString(R.string.ui_14782fc15d4f),epochLabel(store.node.record(o.id)?.payload?.get(6)));Divider();InfoRow(uiString(R.string.ui_01cd9066a336),time(o.time)+uiString(R.string.ui_a001d229ff34));Divider();InfoRow(uiString(R.string.ui_4651a34e4df9),m.scope);Divider();InfoRow(uiString(R.string.ui_44ab85a252ad),if(o.source==store.node.id)uiString(R.string.ui_38f19f2f476d) else uiString(R.string.ui_4faa1e623c46))}
        SelectionId(uiString(R.string.ui_2fd9c4d62ac6),o.id)
        if(o.active&&store.canRetract(o))OutlinedButton(onClick={confirm=true},enabled=!model.busy,modifier=Modifier.fillMaxWidth().heightIn(min=50.dp)) {Text(uiString(R.string.ui_9a65fadfbec9))}
        Note(uiString(R.string.ui_1b5b5dbfe995))
    }
    if(confirm)AlertDialog(onDismissRequest={confirm=false},title={Text(uiString(R.string.ui_93ce730f2994))},text={Text(uiString(R.string.ui_32f81d1db7de))},confirmButton={TextButton(onClick={confirm=false;model.action({it.invalidate(m,o)},done)}) {Text(uiString(R.string.ui_d76de1fd497b))}},dismissButton={TextButton(onClick={confirm=false}) {Text(uiString(R.string.ui_56bd62841e12))}})
}
@Composable internal fun SelectionId(label:String,value:String) { Column(verticalArrangement=Arrangement.spacedBy(8.dp)) {Text(label,style=MaterialTheme.typography.titleMedium);androidx.compose.foundation.text.selection.SelectionContainer {Text(value,style=MaterialTheme.typography.bodyMedium,fontFamily=FontFamily.Monospace)}} }
@Composable private fun ObjectDetail(id:String,store:RelayStore) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    val info=store.objectInfo(id)
    Page(uiString(R.string.ui_ee52de07fc5b)) {SelectionId(uiString(R.string.ui_def724654556),id);Group {InfoRow(uiString(R.string.ui_1c54132b8e5a),uiString(R.string.ui_3cc1b47ea99e ,info?.size?:0));Divider();InfoRow(uiString(R.string.ui_2f32be1dc741),uiString(R.string.ui_1b1f7e966503));Divider();InfoRow(uiString(R.string.ui_9e092dda4f0e),uiString(R.string.ui_7a1016fec629))};SelectionId(uiString(R.string.ui_e387474c66f9),store.deviceId.hex());Note(uiString(R.string.ui_3a912c970cf1))}
}

@Composable private fun Network(model:WitnessModel,nav:(String)->Unit) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    val context=LocalContext.current
    val permission=rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { result -> if(result.values.all {it})model.discover() else model.scanError=uiString(R.string.ui_eececbe73c46);model.revision++ }
    DisposableEffect(Unit) {onDispose {model.stopScan()}}
    Page(uiString(R.string.ui_53ebc572b4a4),uiString(R.string.ui_b4d7c9d08e92),root=true) {
        Group {InfoRow(uiString(R.string.ui_e5a1e8830d12),model.bluetoothState(),Icons.Outlined.PhoneAndroid);Divider();InfoRow(uiString(R.string.ui_f7f1997c6cd1),model.sessionText,Icons.Outlined.LinkOff);Divider();InfoRow(uiString(R.string.ui_ba45d8d2ca47),uiString(R.string.ui_e61d7c644ee2 ,model.sentBytes, model.receivedBytes))}
        Note(uiString(R.string.ui_2bd0ea596486))
        Primary(if(model.scanning)uiString(R.string.ui_ae67431e198b) else uiString(R.string.ui_7a3dca0bcbe0)) { if(model.permitted())model.discover() else permission.launch(model.permissions()) }
        if(model.sessionState in 1..10)TextButton(onClick={model.disconnect()}) {Text(uiString(R.string.ui_ed28e0686e12))}
        model.scanError?.let {Text(it,color=MaterialTheme.colorScheme.error,style=MaterialTheme.typography.bodyMedium)}
        TextButton(onClick={context.startActivity(Intent(Settings.ACTION_BLUETOOTH_SETTINGS))}) {Text(uiString(R.string.ui_9c5ff5b1f59b))}
        if(android.os.Build.VERSION.SDK_INT<31)TextButton(onClick={context.startActivity(Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS))}) {Text(uiString(R.string.ui_c9ebb90d8a05))}
        Column {Section(if(model.scanning)uiString(R.string.ui_7303387238a2) else uiString(R.string.ui_2686428c1fc8));Spacer(Modifier.height(10.dp));if(model.peers.isEmpty())Note(if(model.scanning)uiString(R.string.ui_4d01e9ce26f4) else uiString(R.string.ui_533ee3f0e386)) else Group {model.peers.forEachIndexed {i,p -> if(i>0)Divider();InfoRow(p.name,uiString(R.string.ui_7fe6092d4786 ,p.address, p.rssi),Icons.Outlined.DeveloperBoard) {nav("peer/${p.address}")}}}}
        Group {InfoRow(uiString(R.string.ui_812412a05e2b),uiString(R.string.ui_e330f5f32e13),Icons.Outlined.SwapVert) {nav("transfers")}}
    }
}
@Composable private fun Messages(store:RelayStore,nav:(String)->Unit) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    val groups=store.messages().groupBy {it.recipient}.entries.sortedByDescending {it.value.last().time}
    Page(uiString(R.string.ui_f1702b468627),uiString(R.string.ui_41b17d776a8e),root=true) {
        if(groups.isEmpty())Empty(Icons.Outlined.ChatBubbleOutline,uiString(R.string.ui_f58811ba5ff5),uiString(R.string.ui_fcf75ec6bf31),if(store.workspace!=null)uiString(R.string.ui_e6172c488b3d) else uiString(R.string.ui_8e0938b458e5)) {nav(if(store.workspace!=null)"compose" else "setup")}
        else Group {groups.forEachIndexed {i,(recipient,messages) -> if(i>0)Divider();InfoRow(store.peerLabel(recipient),messages.last().body.take(80)+"\n${messages.last().status} · "+time(messages.last().time),Icons.Outlined.PersonOutline) {nav("thread/$recipient")}}}
    }
}
@Composable private fun ComposeMessage(model:WitnessModel,done:(String)->Unit) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    val store=model.store!!;var recipient by rememberSaveable {mutableStateOf(store.draft("messageRecipient"))};var body by rememberSaveable {mutableStateOf(store.draft("newMessage"))}
    Page(uiString(R.string.ui_1ed2e7b50fa1)) {
        OutlinedTextField(recipient,{recipient=it;store.draft("messageRecipient",it)},Modifier.fillMaxWidth(),label={Text(uiString(R.string.ui_8f1719c3e7bc))},supportingText={Text(if(store.canSend(recipient.trim()))uiString(R.string.ui_c24420d14b71) else uiString(R.string.ui_bbcd10be0f48))},singleLine=true)
        OutlinedTextField(body,{body=it;store.draft("newMessage",it)},Modifier.fillMaxWidth().heightIn(min=160.dp),label={Text(uiString(R.string.ui_68f4145fee7d))},supportingText={Text(uiString(R.string.ui_73e6c82c6448 ,body.toByteArray().size))})
        if(store.trustedRecipients().isNotEmpty())Group {store.trustedRecipients().forEach {id->InfoRow(uiString(R.string.ui_d057df6fbcc8),id.take(20)+"…",Icons.Outlined.PersonOutline) {recipient=id}}}
        Note(if(store.canSend(recipient.trim()))uiString(R.string.ui_ae02823d2318) else uiString(R.string.ui_3b4b4e97a1a4))
        Primary(if(store.canSend(recipient.trim()))uiString(R.string.ui_9bc2575c3930) else uiString(R.string.ui_87522ab55f09),recipient.isNotBlank()&&body.isNotBlank()&&body.toByteArray().size<=1024&&!model.busy) {val r=recipient.trim().replace('/','-');model.action({it.saveMessage(r,body);it.draft("newMessage","");it.draft("messageRecipient","")}) {done(r)}}
    }
}
@Composable private fun Conversation(recipient:String,model:WitnessModel,nav:(String)->Unit) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    val store=model.store!!;val messages=store.messages().filter {it.recipient==recipient};val key="messageBody/$recipient"
    var body by rememberSaveable {mutableStateOf(store.draft(key))}
    Column(Modifier.fillMaxSize().imePadding()) {
        Column(Modifier.padding(horizontal=20.dp,vertical=8.dp)) {Text(store.peerLabel(recipient),style=MaterialTheme.typography.headlineMedium);Note(if(store.canSend(recipient))uiString(R.string.ui_9a311b8ad885) else uiString(R.string.ui_bad341086e73))}
        LazyColumn(Modifier.weight(1f).padding(horizontal=20.dp),state=rememberLazyListState(),contentPadding=PaddingValues(vertical=20.dp),verticalArrangement=Arrangement.spacedBy(12.dp)) {
            items(messages,key={it.objectId?:"draft/${it.id}"}) {message ->Column(Modifier.fillMaxWidth(),horizontalAlignment=if(message.incoming)Alignment.Start else Alignment.End) {
                Surface(shape=RoundedCornerShape(14.dp,14.dp,3.dp,14.dp),color=if(message.incoming)MaterialTheme.colorScheme.surfaceVariant else MaterialTheme.colorScheme.primaryContainer,modifier=Modifier.widthIn(max=360.dp).clickable(onClickLabel=uiString(R.string.ui_57cf911c6c21),role=Role.Button) {nav("message/${message.objectId?:"draft-${message.id}"}")}) {Text(message.body,Modifier.padding(14.dp),style=MaterialTheme.typography.bodyLarge,color=if(message.incoming)MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.onPrimaryContainer)}
                Text("${message.status} · ${if(message.time>0)time(message.time) else uiString(R.string.receipt_time_unavailable)}",Modifier.padding(top=4.dp),style=MaterialTheme.typography.labelSmall,color=MaterialTheme.colorScheme.onSurfaceVariant)
            }}
        }
        Column(Modifier.background(MaterialTheme.colorScheme.surface).padding(16.dp),verticalArrangement=Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(body,{body=it;store.draft(key,it)},Modifier.fillMaxWidth(),label={Text(uiString(R.string.ui_71051dc8e0fc))},maxLines=5)
            Primary(if(store.canSend(recipient))uiString(R.string.ui_9bc2575c3930) else uiString(R.string.ui_87522ab55f09),body.isNotBlank()&&body.toByteArray().size<=1024&&!model.busy) {model.action({it.saveMessage(recipient,body)}) {body=""}}
        }
    }
}
@Composable private fun SettingsPage(model:WitnessModel,appearance:String,setAppearance:(String)->Unit,nav:(String)->Unit) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    val context=LocalContext.current;val store=model.store!!
    Page(uiString(R.string.ui_c7f73bb54d92)) {
        Column {Section(uiString(R.string.ui_4ca0a75c2b7f));Spacer(Modifier.height(10.dp));Group {InfoRow(store.workspaceName,if(store.workspace==null)uiString(R.string.ui_12689638c56c) else uiString(R.string.ui_227d22ae4d4d ,store.node.trust().epoch),Icons.Outlined.Workspaces) {nav("workspaces")};Divider();InfoRow(uiString(R.string.ui_31469e978d8f),uiString(R.string.ui_6248edb4d722),Icons.Outlined.Security) {nav("enroll")};Divider();InfoRow(uiString(R.string.ui_deeaf14fee45),uiString(R.string.ui_1c7d16117900),Icons.Outlined.PersonAdd) {nav("issue")};Divider();InfoRow(uiString(R.string.ui_6056a9f65113),store.deviceId.hex().take(16)+uiString(R.string.ui_a9a5b6efd1c7),Icons.Outlined.Fingerprint)}}
        Column {Section(uiString(R.string.ui_41def7a0febe));AdaptiveChoices(uiString(R.string.ui_41def7a0febe),listOf("System","Light","Dark"),appearance,setAppearance)}
        Group {
            InfoRow(uiString(R.string.ui_d06d55570938),uiString(R.string.ui_c6a225f3fbd2),Icons.Outlined.Security) {context.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,android.net.Uri.parse("package:${context.packageName}")))};Divider()
            InfoRow(uiString(R.string.ui_cf01481f626d),uiString(R.string.ui_f61a9f469dc4),Icons.Outlined.Lock) {nav("privacy")};Divider()
            InfoRow(uiString(R.string.ui_9e092dda4f0e),uiString(R.string.ui_001b27e3ad0f ,store.count()),Icons.Outlined.Storage) {nav("storage")};Divider();InfoRow(uiString(R.string.ui_912604ec0426),uiString(R.string.ui_7b876376f3ac),Icons.Outlined.HealthAndSafety) {nav("health")};Divider()
            InfoRow(uiString(R.string.ui_05cd0227af79),uiString(R.string.ui_6ff19144ee9b),Icons.Outlined.Science) {nav("lab")};Divider()
            InfoRow(uiString(R.string.ui_6b21fb791ac0),uiString(R.string.ui_37a4ca3fa50c),Icons.Outlined.Info) {nav("about")}
        }
    }
}
@Composable private fun Lab(store:RelayStore) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    Page(uiString(R.string.ui_3af2279f9e30),uiString(R.string.ui_b907eb61a095)) {
        Group {InfoRow(uiString(R.string.ui_fa19bba3fccf),uiString(R.string.ui_5d78bbba9980));Divider();InfoRow(uiString(R.string.ui_622b22b6b387),uiString(R.string.ui_df295e2c6332));Divider();InfoRow(uiString(R.string.ui_0da9f99020ea),store.count().toString());Divider();InfoRow(uiString(R.string.ui_161479453ff8),uiString(R.string.ui_b8f4b6e7f5ef));Divider();InfoRow(uiString(R.string.ui_40ad084903ef),uiString(R.string.ui_22beb1760cf2));Divider();InfoRow(uiString(R.string.ui_0797782f9642),uiString(R.string.ui_f6cd0eb93a76));Divider();InfoRow(uiString(R.string.ui_d6573a2c8ad2),uiString(R.string.ui_6e95bdc32fd3));Divider();InfoRow(uiString(R.string.ui_00c9a888f3b8),uiString(R.string.ui_811931bba8d1))}
        Note(uiString(R.string.ui_d1b807f8ea55))
        SelectionId(uiString(R.string.ui_7c9f0f8d9fcf),store.deviceId.hex());store.workspace?.let {SelectionId(uiString(R.string.ui_ccd491049ce4),it)}
    }
}
@Composable private fun About() {
    Page(uiString(R.string.ui_f9d053c70123),uiString(R.string.ui_e644ad0eee0b)) {
        Text(uiString(R.string.ui_c5f20f2c1212),style=MaterialTheme.typography.titleMedium)
        Note(uiString(R.string.ui_da91bd6c13be))
        Group {InfoRow(uiString(R.string.ui_7c62a1424469),uiString(R.string.ui_bfd1fe25fc37));Divider();InfoRow(uiString(R.string.ui_80a72603036b),uiString(R.string.ui_e6eb4495a52d))}
        Note(uiString(R.string.ui_b4cda992f33f))
    }
}
@Composable private fun ActivityRows(activities:List<Activity>) {
    Column {activities.forEach {a ->Row(Modifier.fillMaxWidth().padding(vertical=10.dp),horizontalArrangement=Arrangement.spacedBy(14.dp)) {Box(Modifier.padding(top=8.dp).size(6.dp).background(MaterialTheme.colorScheme.outline,RoundedCornerShape(3.dp)));Column(Modifier.weight(1f)) {Text(a.title,style=MaterialTheme.typography.bodyLarge);Note(a.detail);Text(time(a.time),Modifier.padding(top=4.dp),style=MaterialTheme.typography.labelSmall,color=MaterialTheme.colorScheme.onSurfaceVariant)}}}}
}
@Composable private fun ActivityPage(store:RelayStore) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current
Page(uiString(R.string.ui_81c0d915fa6d)) {ActivityRows(store.activity())}}

@Composable internal fun RuntimeProofPath(m:Mission,store:RelayStore,compact:Boolean=false,hero:Boolean=false,onRequirement:(String)->Unit) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    val contract=Contract(store.node.all().getValue(m.id));val e=store.evaluate(m);val specs=store.captures(m).associateBy {it.node}
    val normal=if(hero)Color.White else MaterialTheme.colorScheme.onSurface
    val muted=if(hero)HeroMuted else MaterialTheme.colorScheme.onSurfaceVariant
    @Composable fun Branch(node:Expr,depth:Int) {
        val value=e.values[node.id]?:2;val verdict=Verdict.entries[listOf(1,0,2,3,4,5,6)[value]]
        if(node.children.isNotEmpty()) {
            val label=when(node.op){1->uiString(R.string.ui_24220025a0a5);2->uiString(R.string.ui_40f0b427d43b);10->uiString(R.string.ui_6e22905c199b ,node.args[0].int());3->uiString(R.string.ui_333d80cb63f7);15->uiString(R.string.ui_8938bae76eae);else->uiString(R.string.ui_5791eaf6d1f7 ,node.op)}
            Text(if(depth>3)uiString(R.string.ui_e10128f9602f ,label, depth+1) else label,Modifier.padding(start=(minOf(depth,3)*12).dp,top=6.dp,bottom=4.dp).semantics {heading()},style=MaterialTheme.typography.bodyMedium,color=muted)
            node.children.forEach {Branch(it,depth+1)}
        } else {
            val spec=specs[node.id]
            Row(Modifier.padding(start=(minOf(depth,3)*12).dp).drawBehind {drawLine(muted.copy(alpha=0.4f),Offset(1.dp.toPx(),0f),Offset(1.dp.toPx(),size.height),1.dp.toPx())}.padding(start=8.dp).fillMaxWidth().semantics(mergeDescendants=true) {}.then(if(spec!=null)Modifier.clickable(onClickLabel=uiString(R.string.ui_b4fbaf55e3c0),role=Role.Button) {onRequirement(node.id)} else Modifier).heightIn(min=48.dp),verticalAlignment=Alignment.CenterVertically,horizontalArrangement=Arrangement.spacedBy(10.dp)) {
                Text(verdict.marker,Modifier.width(22.dp).clearAndSetSemantics {},fontSize=20.sp,color=if(hero)if(value==1)Color(0xFF8BE0B2) else HeroMuted else verdictColor(verdict))
                Column(Modifier.weight(1f)) {Text(spec?.title?:if(node.op==0)uiString(R.string.ui_0bebb8671416 ,node.args[0].int()) else uiString(R.string.ui_e9c366b4f3c3),style=MaterialTheme.typography.bodyLarge,color=normal);if(!compact)Text("${spec?.description?:"Contract constant"} · ${stateLabel(verdict)}",style=MaterialTheme.typography.bodyMedium,color=muted)}
            }
        }
    }
    Column(verticalArrangement=Arrangement.spacedBy(4.dp)) {
        if(compact) {
            contract.expression.children.ifEmpty {listOf(contract.expression)}.take(3).forEach {child->val v=e.values[child.id]?:2;val label=specs[child.id]?.title?:when(child.op){2->uiString(R.string.ui_142dad9af9c1);1->uiString(R.string.ui_67239158866e);else->uiString(R.string.ui_b29cb9d316c5)};Row(Modifier.heightIn(min=36.dp),horizontalArrangement=Arrangement.spacedBy(10.dp)) {Text(Verdict.entries[listOf(1,0,2,3,4,5,6)[v]].marker,color=if(v==1)Color(0xFF8BE0B2) else HeroMuted);Text(label,color=normal,style=MaterialTheme.typography.bodyMedium)}}
            if(contract.expression.children.size>3)Text(uiString(R.string.ui_1d6a310a7c39 ,contract.expression.children.size-3),color=muted,style=MaterialTheme.typography.bodyMedium)
        } else Branch(contract.expression,0)
    }
}
@Composable private fun Enrollment(model:WitnessModel,done:()->Unit) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    val store=model.store!!;var input by rememberSaveable {mutableStateOf(store.draft("enrollment"))};var reviewed by rememberSaveable {mutableStateOf(false)};var summary by rememberSaveable {mutableStateOf("")}
    val clipboard=androidx.compose.ui.platform.LocalClipboardManager.current
    Page(uiString(R.string.ui_40fd1eeb2143),uiString(R.string.ui_a4350b4d3f96)) {
        SelectionId(uiString(R.string.ui_fc47d3293c9b),store.node.id)
        OutlinedButton(onClick={clipboard.setText(androidx.compose.ui.text.AnnotatedString(Cbor.encode(store.publicMap).hex()))}) {Text(uiString(R.string.ui_449d4a1198c5))}
        if(!reviewed) {
            OutlinedTextField(input,{input=it;store.draft("enrollment",it)},Modifier.fillMaxWidth().heightIn(min=150.dp),label={Text(uiString(R.string.ui_30e38eaa442b))},supportingText={Text(uiString(R.string.ui_fd31cd7ce217))})
            Primary(uiString(R.string.ui_76bf02ecc386),input.isNotBlank()&&!model.busy) {try {val map=Canonical.decode(input.filterNot {it.isWhitespace()}.unhex()).map();val key=Keys.parse(map[1]);val record=Record.parse(Record.wrap(map[2].bytes()),{if(it==Keys.id(key))key else null});ensure(record.payload[2].bytes(32).hex()==store.node.id,1104,uiString(R.string.ui_f2e03556da76));summary=uiString(R.string.ui_0ecf45fa59d2 ,map[0].bytes(32).hex(), Keys.id(key), record.payload[3].num(), record.payload[1].num());reviewed=true}catch(e:Exception){model.error=e.message?:uiString(R.string.ui_07337c9a02d6)}}
        } else {
            androidx.compose.foundation.text.selection.SelectionContainer {Text(summary,style=MaterialTheme.typography.bodyMedium,fontFamily=FontFamily.Monospace)}
            Note(uiString(R.string.ui_bb64e467b21a))
            Primary(uiString(R.string.ui_a11d9b414b22),!model.busy) {model.action({it.provision(input);it.draft("enrollment","")},done)}
            TextButton(onClick={reviewed=false}) {Text(uiString(R.string.ui_c8f3324f11e2))}
        }
    }
}
@Composable private fun IssueEnrollment(model:WitnessModel) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    val store=model.store!!;var keyHex by rememberSaveable {mutableStateOf("")};var result by rememberSaveable {mutableStateOf("")};var verifierOnly by rememberSaveable {mutableStateOf(false)}
    val clipboard=androidx.compose.ui.platform.LocalClipboardManager.current
    Page(uiString(R.string.ui_deeaf14fee45)) {
        if(store.workspace==null||!store.node.trust().isAuthority(store.node.id)) {Note(uiString(R.string.ui_f27bbd7b0316));return@Page}
        OutlinedTextField(keyHex,{keyHex=it},Modifier.fillMaxWidth().heightIn(min=130.dp),label={Text(uiString(R.string.ui_594fb614cae4))})
        Row(Modifier.fillMaxWidth().heightIn(min=48.dp).toggleable(verifierOnly,role=Role.Checkbox,onValueChange={verifierOnly=it}),verticalAlignment=Alignment.CenterVertically) {Checkbox(verifierOnly,null);Text(uiString(R.string.ui_3ab2d7e45344))}
        Note(if(verifierOnly)uiString(R.string.ui_ccb25d528336) else uiString(R.string.ui_0d11e72041ad))
        Primary(uiString(R.string.ui_dc76a56d19a6),keyHex.isNotBlank()&&!model.busy) {model.action({val key=Canonical.decode(keyHex.filterNot {it.isWhitespace()}.unhex()).map();result=it.node.enroll(key,if(verifierOnly)3 else 0x13).hex()})}
        if(result.isNotEmpty()) {SelectionId(uiString(R.string.ui_30e38eaa442b),result);OutlinedButton(onClick={clipboard.setText(androidx.compose.ui.text.AnnotatedString(result))}) {Text(uiString(R.string.ui_18960e36bd5c))};Note(uiString(R.string.ui_35362f65cc83))}
    }
}
@Composable private fun CapsulePage(contractId:String,model:WitnessModel) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    val store=model.store!!;var selected by rememberSaveable {mutableStateOf(listOf<String>())}
    val caps=store.node.all().values.filter {it.type==257&&it.payload[0].bytes(32).hex()==contractId}.sortedBy {it.id}
    Page(uiString(R.string.ui_651a7196e5f3),uiString(R.string.ui_7963c90533b8)) {
        Primary(uiString(R.string.ui_f022eef96539),!model.busy) {model.action({val m=it.missions().first {m->m.id==contractId};it.node.capsule(contractId,it.context(m))})}
        TextButton(onClick={model.action({it.node.witnesses(contractId)})}) {Text(uiString(R.string.ui_977ea091caa0))}
        TextButton(onClick={model.action({val m=it.missions().first {m->m.id==contractId};it.node.result(contractId,it.context(m))})}) {Text(uiString(R.string.ui_5f819c216d98))}
        if(caps.isEmpty())Note(uiString(R.string.ui_0e4646fbd211))
        caps.forEach {cap->Group {Column(Modifier.padding(16.dp),verticalArrangement=Arrangement.spacedBy(10.dp)) {
            Text(cap.id.take(20)+"…",fontFamily=FontFamily.Monospace)
            Note(uiString(R.string.ui_5d2a4452b078 ,cap.payload[5].arr().size, cap.payload[10].arr().size, sha(Cbor.encode(cap.payload[3])).hex().take(12)))
            Row(Modifier.fillMaxWidth().heightIn(min=48.dp).toggleable(cap.id in selected,role=Role.Checkbox,onValueChange={checked->selected=if(checked)(selected+cap.id).distinct() else selected-cap.id}).semantics {contentDescription=uiString(R.string.ui_b864fa8fae38 ,cap.id.take(12))},verticalAlignment=Alignment.CenterVertically) {Checkbox(cap.id in selected,null);Text(uiString(R.string.ui_f7aeebaa7afc))}
            TextButton(onClick={model.action({it.repository.metadata("context/$contractId",Cbor.encode(cap.payload[3]))})},enabled=!model.busy) {Text(uiString(R.string.ui_38bc0f831e34))}
            TextButton(onClick={model.action({it.node.reduce(cap.id)})},enabled=!model.busy) {Text(uiString(R.string.ui_f72484ac228f))}
        }}}
        if(selected.size>=2)Primary(uiString(R.string.ui_d56f3d0089b8),!model.busy) {model.action({it.node.merge(selected)}) {selected=emptyList()}}
        Note(uiString(R.string.ui_55a857a68791))
    }
}
@Composable private fun TransferPage(store:RelayStore) {
    @Suppress("UNUSED_VARIABLE") val runtimeRevision=LocalRuntimeRevision.current

    Page(uiString(R.string.ui_812412a05e2b)) {
        val receipts=store.workspace?.let {store.repository.receipts(it)}?:emptyList()
        if(receipts.isEmpty())Empty(Icons.Outlined.SwapVert,uiString(R.string.ui_56261a6ab869),uiString(R.string.ui_012c4c39ec49))
        else Group {receipts.forEachIndexed {i,r->if(i>0)Divider();val state=when(r.state){2->uiString(R.string.ui_6a599877d753);3->uiString(R.string.ui_73f75316f9cd);5->uiString(R.string.ui_c7d8d5dcd7df);7->uiString(R.string.ui_eea956cde875);8->uiString(R.string.ui_a689a999a5e6);9->uiString(R.string.ui_27eeb7a291bf);else->uiString(R.string.ui_15edcf8c7d38)};InfoRow(r.id.take(16)+"…",uiString(R.string.ui_ab0d3ba167d6 ,state, r.peer.take(12)),Icons.Outlined.SwapVert)}}
        Note(uiString(R.string.ui_e7ebb5d234d6))
    }
}
