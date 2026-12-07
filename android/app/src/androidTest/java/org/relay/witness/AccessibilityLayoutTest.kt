package org.relay.witness

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.UiAutomation
import android.graphics.Bitmap
import android.os.ParcelFileDescriptor
import android.view.accessibility.AccessibilityNodeInfo
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import java.io.File

/** Emulator-only accessibility and responsive-layout checks, independent of workspace fixtures. */
class AccessibilityLayoutTest {
    @get:Rule val rule=createAndroidComposeRule<MainActivity>()
    private val instrumentation get()=InstrumentationRegistry.getInstrumentation()
    private fun shell(command:String):String=instrumentation.getUiAutomation(UiAutomation.FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES).executeShellCommand(command).use {ParcelFileDescriptor.AutoCloseInputStream(it).readBytes().toString(Charsets.UTF_8).trim()}
    private fun snap(name:String) {
        rule.waitForIdle()
        val file=File(instrumentation.targetContext.getExternalFilesDir(null),"screenshots/$name.png");file.parentFile!!.mkdirs()
        file.outputStream().use {rule.onRoot().captureToImage().asAndroidBitmap().compress(Bitmap.CompressFormat.PNG,100,it)}
        shell("mkdir -p /data/local/tmp/relay-witness-review")
        shell("cp ${file.absolutePath} /data/local/tmp/relay-witness-review/$name.png")
    }
    @Test fun navigationAtTwoHundredPercentAndTabletWidth() {
        val font=shell("settings get system font_scale")
        try {
            shell("wm size 840x1800");shell("settings put system font_scale 2.0")
            rule.activityRule.scenario.recreate();rule.waitForIdle()
            repeat(4) {i->rule.onNodeWithTag("nav_$i").assertHasClickAction().performClick().assertIsSelected();snap("a11y-320dp-200percent-$i")}
            rule.onNodeWithTag("nav_0").performClick()
            rule.onNodeWithContentDescription("Settings").performClick()
            rule.onNodeWithText("Infrastructure health").performScrollTo().performClick()
            snap("a11y-health-large-text")
            rule.onNodeWithContentDescription("Back").performClick()
            rule.onNodeWithText("Privacy").performScrollTo().performClick()
            snap("a11y-privacy-large-text")
            shell("settings put system font_scale 1.0");shell("wm size 2100x1800")
            rule.activityRule.scenario.recreate();rule.waitForIdle()
            snap("a11y-tablet")
        } finally {
            shell("settings put system font_scale ${if(font=="null")"1.0" else font}");shell("wm size reset")
        }
    }
    @Test fun installedTalkBackCanFocusLabeledNativeNavigation() {
        val oldServices=shell("settings get secure enabled_accessibility_services")
        val oldEnabled=shell("settings get secure accessibility_enabled")
        val service="com.google.android.marvin.talkback/com.google.android.marvin.talkback.TalkBackService"
        try {
            shell("pm grant com.google.android.marvin.talkback android.permission.POST_NOTIFICATIONS")
            val services=if(oldServices=="null"||oldServices.isBlank())service else "$oldServices:$service"
            shell("settings put secure enabled_accessibility_services $services")
            shell("settings put secure accessibility_enabled 1")
            val manager=instrumentation.targetContext.getSystemService(android.view.accessibility.AccessibilityManager::class.java)
            rule.waitUntil(20000) {manager.isTouchExplorationEnabled&&manager.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_SPOKEN).any {it.resolveInfo.serviceInfo.packageName=="com.google.android.marvin.talkback"}}
            instrumentation.targetContext.startActivity(android.content.Intent(instrumentation.targetContext,MainActivity::class.java).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK or android.content.Intent.FLAG_ACTIVITY_REORDER_TO_FRONT))
            rule.onNodeWithTag("nav_0").assertHasClickAction()
            val automation=instrumentation.getUiAutomation(UiAutomation.FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES)
            automation.serviceInfo=automation.serviceInfo.apply {flags=flags or AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS}
            fun descendants(n:AccessibilityNodeInfo):List<AccessibilityNodeInfo> = listOf(n)+(0 until n.childCount).flatMap {n.getChild(it)?.let(::descendants)?:emptyList()}
            var target:AccessibilityNodeInfo?=null
            try {rule.waitUntil(15000) {target=automation.windows.flatMap {it.root?.let(::descendants)?:emptyList()}.firstOrNull {it.packageName?.toString()=="org.relay.witness"&&it.isClickable&&descendants(it).any {child->child.contentDescription?.toString()=="Missions"||child.text?.toString()=="Missions"}};target!=null}} catch(e:Throwable) {throw AssertionError("Windows: "+automation.windows.joinToString {w->"${w.title}: "+w.root?.let(::descendants)?.joinToString {"[${it.text}/${it.contentDescription}/${it.isClickable}]"}},e)}
            rule.waitUntil(10000) {target!!.refresh();target!!.isAccessibilityFocused||target!!.performAction(AccessibilityNodeInfo.ACTION_ACCESSIBILITY_FOCUS)}
            assertTrue("Missions must support accessible activation",target!!.performAction(AccessibilityNodeInfo.ACTION_CLICK))
            rule.onNodeWithTag("nav_1").assertIsSelected()
            assertTrue("TalkBack remains enabled",manager.isTouchExplorationEnabled)
        } finally {
            if(oldServices=="null")shell("settings delete secure enabled_accessibility_services") else shell("settings put secure enabled_accessibility_services $oldServices")
            shell("settings put secure accessibility_enabled ${if(oldEnabled=="null")"0" else oldEnabled}")
        }
    }
}
