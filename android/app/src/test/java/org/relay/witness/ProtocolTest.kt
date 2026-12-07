package org.relay.witness

import org.junit.Test
import org.junit.Assert.*
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.interfaces.ECPublicKey
import java.security.spec.*

class ProtocolTest {
    private val vector=mapOf(
        "public_x_hex" to "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        "public_y_hex" to "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
        "cose_key_hex" to "a4010220012158206b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2962258204fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
        "device_id_hex" to "b5d5e1275063b1bec731a51c1133b69e5ae5812fe66d167516e88f3fadae55a4",
        "immutable_object_hex" to "a800820100011903000258201111111111111111111111111111111111111111111111111111111111111111035820b5d5e1275063b1bec731a51c1133b69e5ae5812fe66d167516e88f3fadae55a40401050106a30000016b68656c6c6f2072656c617902f60a00",
        "object_id_hex" to "734910fa1a76f2e6fc9433fea8fdf1bb4cb6a1e51ee7579aa49b464bbdacfb62",
        "protected_hex" to "a3012603766170706c69636174696f6e2f72656c61792b63626f72045820b5d5e1275063b1bec731a51c1133b69e5ae5812fe66d167516e88f3fadae55a4",
        "sig_structure_hex" to "846a5369676e617475726531583ea3012603766170706c69636174696f6e2f72656c61792b63626f72045820b5d5e1275063b1bec731a51c1133b69e5ae5812fe66d167516e88f3fadae55a4405868a800820100011903000258201111111111111111111111111111111111111111111111111111111111111111035820b5d5e1275063b1bec731a51c1133b69e5ae5812fe66d167516e88f3fadae55a40401050106a30000016b68656c6c6f2072656c617902f60a00",
        "sig_structure_sha256_hex" to "3bedc3dc3b3dafcd151e8d6f957cb6cef4d7d1bebd4bf55dfb7c52739282c55a",
        "signature_raw_low_s_hex" to "ed0ca946839f2a80613e5a35992584e41d612afce1fb75471e8da576b9a255b86a667b3ddbb54b5306a92bd41eab140b88c0b6c8065d7623b5707329ba62045b",
        "cose_sign1_untagged_hex" to "84583ea3012603766170706c69636174696f6e2f72656c61792b63626f72045820b5d5e1275063b1bec731a51c1133b69e5ae5812fe66d167516e88f3fadae55a4a05868a800820100011903000258201111111111111111111111111111111111111111111111111111111111111111035820b5d5e1275063b1bec731a51c1133b69e5ae5812fe66d167516e88f3fadae55a40401050106a30000016b68656c6c6f2072656c617902f60a005840ed0ca946839f2a80613e5a35992584e41d612afce1fb75471e8da576b9a255b86a667b3ddbb54b5306a92bd41eab140b88c0b6c8065d7623b5707329ba62045b",
        "transfer_record_hex" to "a2005820734910fa1a76f2e6fc9433fea8fdf1bb4cb6a1e51ee7579aa49b464bbdacfb620158ee84583ea3012603766170706c69636174696f6e2f72656c61792b63626f72045820b5d5e1275063b1bec731a51c1133b69e5ae5812fe66d167516e88f3fadae55a4a05868a800820100011903000258201111111111111111111111111111111111111111111111111111111111111111035820b5d5e1275063b1bec731a51c1133b69e5ae5812fe66d167516e88f3fadae55a40401050106a30000016b68656c6c6f2072656c617902f60a005840ed0ca946839f2a80613e5a35992584e41d612afce1fb75471e8da576b9a255b86a667b3ddbb54b5306a92bd41eab140b88c0b6c8065d7623b5707329ba62045b"
    )
    @Test fun frozenCanonicalCoseVector() {
        val params=AlgorithmParameters.getInstance("EC").apply {init(ECGenParameterSpec("secp256r1"))}.getParameterSpec(ECParameterSpec::class.java)
        val key=KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(BigInteger(vector.getValue("public_x_hex"),16),BigInteger(vector.getValue("public_y_hex"),16)),params)) as ECPublicKey
        assertEquals(vector["cose_key_hex"],Cbor.encode(Es256.publicMap(key)).hex())
        assertEquals(vector["device_id_hex"],sha(Cbor.encode(Es256.publicMap(key))).hex())
        val payload=vector.getValue("immutable_object_hex").unhex()
        val encoded=Cbor.encode(mapOf(0 to listOf(1,0),1 to 768,2 to ByteArray(32) {0x11},3 to vector.getValue("device_id_hex").unhex(),4 to 1,5 to 1,6 to mapOf(0 to 0,1 to "hello relay",2 to null),10 to 0))
        assertArrayEquals(payload,encoded)
        val protected=vector.getValue("protected_hex").unhex()
        val cose=Cbor.encode(listOf(protected,emptyMap<Int,Any>(),payload,vector.getValue("signature_raw_low_s_hex").unhex()))
        assertEquals(vector["cose_sign1_untagged_hex"],cose.hex())
        assertEquals(vector["transfer_record_hex"],Cbor.encode(mapOf(0 to sha(payload),1 to cose)).hex())
        assertEquals(vector["object_id_hex"],sha(payload).hex())
        assertEquals(vector["sig_structure_hex"],Es256.signatureInput(protected,payload).hex())
        assertTrue(Es256.verify(key,protected,payload,vector.getValue("signature_raw_low_s_hex").unhex()))
        payload[0]=(payload[0].toInt() xor 1).toByte()
        assertFalse(Es256.verify(key,protected,payload,vector.getValue("signature_raw_low_s_hex").unhex()))
    }
    @Test fun highSIsRejected() {
        val raw=vector.getValue("signature_raw_low_s_hex").unhex()
        val high=Es256.order-BigInteger(1,raw.copyOfRange(32,64))
        assertThrows(IllegalArgumentException::class.java) {Es256.der(raw.copyOfRange(0,32)+Es256.fixed(high))}
    }
    @Test fun integerBoundariesAndCanonicalMapOrder() {
        assertEquals("1b7fffffffffffffff",Cbor.encode(Long.MAX_VALUE).hex())
        assertEquals("3b7fffffffffffffff",Cbor.encode(Long.MIN_VALUE).hex())
        assertEquals("a400000101201821211818",Cbor.encode(mapOf(-2 to 24,1 to 1,0 to 0,-1 to 33)).hex())
        assertThrows(IllegalArgumentException::class.java) {Cbor.encode("non-ASCII: \u00e9")}
    }
    private fun obs(p:Int,v:String,seq:Long=1,active:Boolean=true)=Observation("$p/$seq/$v","mission",p,v,seq,0,active)
    @Test fun missingEvidenceNeverBecomesNegative() {
        assertEquals(Verdict.INCOMPLETE,ExerciseEvaluator.evaluate(emptyList()).state)
        assertEquals(Truth.UNKNOWN,ExerciseEvaluator.evaluate(listOf(obs(1,"0"))).values[2])
    }
    @Test fun powerAlternativesAreNotAllRequired() {
        val e=ExerciseEvaluator.evaluate(listOf(obs(1,"50"),obs(2,"true"),obs(3,"true")))
        assertEquals(Verdict.SUPPORTED,e.state)
        assertEquals(Truth.UNKNOWN,e.values[4])
    }
    @Test fun orderIndependentAndRetractionReopens() {
        val evidence=listOf(obs(1,"50"),obs(2,"true"),obs(3,"true"),obs(2,"false",2))
        assertEquals(Verdict.BLOCKED,ExerciseEvaluator.evaluate(evidence).state)
        assertEquals(ExerciseEvaluator.evaluate(evidence),ExerciseEvaluator.evaluate(evidence.reversed()))
        assertEquals(Verdict.INCOMPLETE,ExerciseEvaluator.evaluate(listOf(obs(1,"50"),obs(2,"true"),obs(3,"true",active=false))).state)
    }
    @Test fun conflictAndInvalidCannotHideBehindTrueAlternative() {
        assertEquals(Truth.CONFLICT,Logic.or(listOf(Truth.TRUE,Truth.CONFLICT)))
        assertEquals(Truth.INVALID,Logic.and(listOf(Truth.FALSE,Truth.INVALID)))
        assertEquals(Verdict.CONFLICTED,ExerciseEvaluator.evaluate(listOf(obs(1,"50"),obs(2,"true"),obs(3,"true"),obs(4,"true"),obs(4,"false"))).state)
    }
    @Test fun expressionIdsComeFromOriginalCanonicalArguments() {
        val n=expression(0,1)
        assertArrayEquals(sha(Cbor.encode(listOf(0,1))).copyOf(16),n[1] as ByteArray)
    }
}
