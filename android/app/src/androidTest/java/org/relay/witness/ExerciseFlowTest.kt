package org.relay.witness

import android.graphics.Bitmap
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.*
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Rule
import org.junit.Test
import org.junit.Assert.*
import java.io.File
import androidx.lifecycle.ViewModelProvider
import org.relay.witness.mip.*

/** Isolated emulator exercise. Never seeds the delivered APK's store. */
class ExerciseFlowTest {
    @get:Rule val rule=createAndroidComposeRule<MainActivity>()
    private fun snap(name:String) {
        rule.waitForIdle()
        val instrumentation=InstrumentationRegistry.getInstrumentation()
        val file=File(instrumentation.targetContext.getExternalFilesDir(null),"screenshots/$name.png")
        file.parentFile!!.mkdirs()
        val bitmap=if(name.contains("keyboard"))instrumentation.uiAutomation.takeScreenshot()!! else rule.onRoot().captureToImage().asAndroidBitmap()
        file.outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG,100,it) }
        instrumentation.uiAutomation.executeShellCommand("mkdir -p /data/local/tmp/relay-witness-review").use { android.os.ParcelFileDescriptor.AutoCloseInputStream(it).readBytes() }
        instrumentation.uiAutomation.executeShellCommand("cp ${file.absolutePath} /data/local/tmp/relay-witness-review/$name.png").use { android.os.ParcelFileDescriptor.AutoCloseInputStream(it).readBytes() }
    }
    private fun shell(command:String) {
        InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand(command).use {android.os.ParcelFileDescriptor.AutoCloseInputStream(it).readBytes()}
    }
    private fun click(text:String) {rule.onNodeWithText(text).performScrollTo().performSemanticsAction(SemanticsActions.OnClick) {it()}}
    private fun settled() {rule.waitUntil(10000) {rule.onAllNodesWithText("Action needs attention").fetchSemanticsNodes().isEmpty()};rule.waitForIdle()}
    @Test fun completeLocalExerciseAndPersistAcrossRelaunch() {
        snap("01-empty-home")
        click("Create workspace")
        click("Create exercise workspace")
        rule.waitUntil(15000) {rule.onAllNodesWithText("Create mission").fetchSemanticsNodes().isNotEmpty()}
        click("Create mission")
        rule.onNodeWithText("Mission title").performTextInput("Shelter resource check")
        rule.onNodeWithText("Entity / scope").performTextInput("North shelter")
        click("Review contract");click("Sign and activate exercise")
        try {rule.waitUntil(15000) {rule.onAllNodesWithText("Proof Path").fetchSemanticsNodes().isNotEmpty()}} catch(e:Exception) {snap("failure-exercise");throw AssertionError(rule.onRoot().printToString(),e)}
        snap("02-mission-incomplete")
        click("Capacity");click("Record evidence")
        snap("03-evidence-capture")
        rule.onNodeWithText("Observed capacity (people)").performTextInput("60")
        click("Review observation");click("Confirm and save locally")
        try {rule.waitUntil(15000) {rule.onAllNodesWithText("Proof Path").fetchSemanticsNodes().isNotEmpty()}} catch(e:Exception) {snap("failure-exercise");throw AssertionError(rule.onRoot().printToString(),e)}
        click("Drinking water");click("Record evidence");click("Yes");click("Review observation");click("Confirm and save locally")
        try {rule.waitUntil(15000) {rule.onAllNodesWithText("Proof Path").fetchSemanticsNodes().isNotEmpty()}} catch(e:Exception) {snap("failure-exercise");throw AssertionError(rule.onRoot().printToString(),e)}
        click("Generator");click("Record evidence");click("Yes");click("Review observation");click("Confirm and save locally")
        rule.waitUntil(15000) {rule.onAllNodesWithContentDescription("Supported").fetchSemanticsNodes().isNotEmpty()}
        snap("04-mission-supported")
        click("Portable capsules")
        snap("14-portable-capsules")
        rule.onNodeWithContentDescription("Back").performClick()
        rule.onNodeWithContentDescription("Back").performClick()
        snap("05-home-light")
        rule.onNodeWithTag("nav_1").performClick()
        snap("06-missions")
        rule.onNodeWithTag("nav_2").performClick()
        snap("07-network-permission-needed")
        rule.onNodeWithTag("nav_3").performClick()
        click("Compose message")
        rule.onNodeWithText("Recipient label").performTextInput("Field team")
        rule.onNodeWithText("Message").performTextInput("Capacity and water observed at North shelter.")
        click("Save locally")
        rule.waitUntil(10000) {rule.onAllNodesWithText("Draft conversation · No authenticated recipient").fetchSemanticsNodes().isNotEmpty()}
        snap("08-message-local-draft")
        rule.onNodeWithText("Capacity and water observed at North shelter.").performSemanticsAction(SemanticsActions.OnClick) {it()}
        snap("19-message-details")
        rule.onNodeWithContentDescription("Back").performClick()
        rule.onNodeWithText("Message draft").performClick().performTextInput("Unsent interruption draft")
        snap("20-composer-keyboard")
        shell("input keyevent 4")

        rule.onNodeWithTag("nav_0").performClick()
        rule.onNodeWithContentDescription("Settings").performClick()
        snap("09-settings-light")
        click("Enroll this device")
        snap("15-enrollment")
        rule.onNodeWithContentDescription("Back").performClick()
        click("Enroll another device")
        snap("16-issue-invitation")
        rule.onNodeWithContentDescription("Back").performClick()
        click("Dark")
        snap("10-settings-dark")
        rule.onNodeWithContentDescription("Back").performClick()
        snap("11-home-dark")
        rule.activityRule.scenario.recreate()
        rule.waitForIdle()
        snap("12-home-restored-dark")
        try {
            shell("wm size 840x1800")
            shell("settings put system font_scale 1.5")
            rule.waitForIdle()
            rule.activityRule.scenario.recreate()
            snap("13-home-narrow-large-text")
        } finally {
            shell("settings put system font_scale 1.0")
            shell("wm size reset")
        }
        val store=RelayStore(InstrumentationRegistry.getInstrumentation().targetContext)
        val mission=store.missions().single()
        assertEquals(3,store.observations(mission.id).size)
        assertEquals(Verdict.SUPPORTED,store.evaluation(mission).state)
        assertEquals(1,store.messages().size)
        assertEquals("Unsent interruption draft",store.draft("messageBody/Field team"))
        // Test rollback: rejected input must not consume a signed-object sequence or commit a row.
        val count=store.count()
        assertThrows(IllegalArgumentException::class.java) {store.record(mission,1,"-1")}
        assertEquals(count,store.count())
        val generator=store.observations(mission.id).first {it.predicate==3}
        store.invalidate(mission,generator)
        assertEquals(Verdict.INCOMPLETE,store.evaluation(mission).state)
        assertEquals(3,store.observations(mission.id).size)
        store.close()
        val model=ViewModelProvider(rule.activity)[WitnessModel::class.java]
        rule.runOnIdle {model.action({s->
            val signer=JavaSigner.generate()
            s.node.enroll(signer.key,0x13)
            val evidence=Record.create(signer,s.workspace!!,259,ONE,mapOf(0 to mission.entity.unhex(),1 to 1,2 to listOf(1,10),3 to 2,4 to signer.id.unhex(),5 to 1,6 to mapOf(0 to 2,1 to s.node.trust().epoch,2 to 0),7 to null,8 to 1,9 to hash("isolated conflicting test observation"),10 to emptyList<Any>(),11 to s.node.all().values.first {it.type==770&&it.payload[2].bytes(32).hex()==signer.id}.id.unhex()))
            s.node.accept(evidence.encoded)
            s.node.sendMessage("Isolated pending transfer fixture",signer.id)
        })}
        rule.waitUntil(15000) {!model.busy}
        rule.onNodeWithTag("nav_0").performClick()
        rule.onNodeWithContentDescription("Conflicted").assertExists()
        click("Continue mission")
        rule.onNodeWithContentDescription("Conflicted").assertExists()
        snap("17-conflicting-evidence")
        rule.onNodeWithContentDescription("Back").performClick()
        rule.onNodeWithTag("nav_2").performClick()
        click("Transfers")
        snap("18-disconnected-pending-transfer")

    }
}
