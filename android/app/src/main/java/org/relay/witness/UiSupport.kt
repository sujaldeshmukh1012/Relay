package org.relay.witness

import android.content.res.Resources
import androidx.annotation.StringRes
import androidx.compose.runtime.Composable
import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import org.relay.witness.mip.*

/** Android resources, refreshed by the activity on configuration changes. No UI text is protocol data. */
object UiResources { lateinit var current:Resources }
fun uiString(@StringRes id:Int,vararg args:Any?):String=UiResources.current.getString(id,*args)
fun evidenceState(o:Observation):String=when {
    o.confirmation==0->uiString(R.string.ui_7fa753bf18ca)
    o.disposition=="Invalidated"->uiString(R.string.ui_16c6671dfdee)
    o.disposition.isNotBlank()->uiString(R.string.ui_7b335a1e2c65 ,o.disposition)
    o.conflicted->uiString(R.string.ui_6d8f545cdefc)
    o.confirmation==2->uiString(R.string.ui_07f43222c650)
    else->uiString(R.string.ui_8a40d45514b8)
}
fun epochLabel(value:Any?):String {
    if(value==null)return uiString(R.string.ui_64130409b6d1)
    val ep=value.map();val uncertainty=ep[2].num()
    val label=when(ep[0].int()) {0->uiString(R.string.ui_8213f5104ff0 ,java.time.Instant.ofEpochMilli(ep[1].long()));1->uiString(R.string.ui_4ac5b45d34d7 ,ep[1].num());else->uiString(R.string.ui_91595279a0e4 ,ep[1].num())}
    return if(uncertainty.signum()==0)label else uiString(R.string.ui_ffcd8eeede0b ,label, uncertainty)
}
fun unitLabel(id:Int)=when(id){0->uiString(R.string.ui_bbdbb5757315);1->uiString(R.string.ui_b76ff4906f33);2->uiString(R.string.ui_aa7a43a1dc50);3->uiString(R.string.ui_5bc93878c3ba);4->uiString(R.string.ui_4001def38250);5->uiString(R.string.ui_a236ed19f6b8);6->uiString(R.string.ui_f97859b8bc80);else->uiString(R.string.ui_ca73c179d2a8 ,id)}
fun typeLabel(id:Int)=listOf(uiString(R.string.ui_b76ff4906f33),uiString(R.string.ui_9edcffff4461),uiString(R.string.ui_947fb644ca67),uiString(R.string.ui_c3328c39b0e2),uiString(R.string.ui_8e5fdab92dec)).getOrElse(id){uiString(R.string.ui_dd77b211164c)}
fun stateLabel(v:Verdict)=uiString(listOf(R.string.state_supported,R.string.state_blocked,R.string.state_incomplete,R.string.state_conflicted,R.string.state_stale,R.string.state_unsupported,R.string.state_invalid)[v.ordinal])
@Composable fun heroColor()=if(MaterialTheme.colorScheme.background.luminance()<0.1f)Color(0xFF1C2D4A) else Hero

fun contrastRatio(foreground:Color,background:Color):Double {
    val a=foreground.luminance().toDouble();val b=background.luminance().toDouble()
    return (maxOf(a,b)+0.05)/(minOf(a,b)+0.05)
}

fun choiceLabel(value:String)=when(value){"System"->uiString(R.string.appearance_system);"Light"->uiString(R.string.appearance_light);"Dark"->uiString(R.string.appearance_dark);"All"->uiString(R.string.filter_all);"Needs evidence"->uiString(R.string.filter_needs_evidence);"Supported"->uiString(R.string.state_supported);else->value}
