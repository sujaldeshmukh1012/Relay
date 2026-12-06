package org.relay.witness
import org.relay.witness.mip.*
import org.junit.Assert.*
import org.junit.Test
class WorkspaceIsolationTest {
    @Test fun returningToPinnedWorkspaceRestoresOnlyItsAuthorizedObjects() {
        val repository=MemoryRepository();val signer=JavaSigner.generate();val node=Node(signer,repository)
        fun contract(label:String):Record {val entity=hash(label);return node.create(256,mapOf(0 to 1,1 to label,2 to mapOf(0 to hash("scope/$label"),1 to listOf(entity)),3 to exerciseExpression(entity),4 to (1..4).map {listOf(it,0x10)},5 to emptyList<Any>(),6 to emptyList<Any>(),7 to trustPolicy,8 to emptyList<Any>(),9 to listOf(128,16,32),10 to emptyList<Any>()))}
        val first=node.createWorkspace();val a=contract("First workspace")
        val second=node.createWorkspace();val b=contract("Second workspace")
        assertFalse(a.id in node.all());assertTrue(b.id in node.all())
        node.selectWorkspace(first);assertTrue(a.id in node.all());assertFalse(b.id in node.all())
        val restored=Node(signer,repository);assertEquals(first,restored.workspace);assertTrue(a.id in restored.all())
        restored.selectWorkspace(second);assertTrue(b.id in restored.all());assertFalse(a.id in restored.all())
        assertThrows(MipError::class.java) {restored.selectWorkspace("00".repeat(32))}
        assertEquals(second,restored.workspace)
    }
}
