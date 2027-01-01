package com.kshare.app

import com.kshare.app.gesture.HandGestureStateMachine
import com.kshare.app.gesture.LandmarkPoint
import com.kshare.app.protocol.ProtocolCanonicalizer
import com.kshare.app.protocol.ProtocolVersionNegotiator
import com.kshare.app.security.EccSignatureCodec
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec

class ProtocolAndTransferTest {

    @Test
    fun protocolVersionNegotiationSelectsHighestCommonVersion() {
        val negotiated = ProtocolVersionNegotiator.negotiate(
            localVersion = "1.2.0",
            localMin = "1.0.0",
            remoteVersion = "1.0.0",
            remoteMin = "1.0.0"
        )
        assertEquals("1.0.0", negotiated)
    }

    @Test
    fun protocolVersionNegotiationRejectsIncompatibleRanges() {
        val negotiated = ProtocolVersionNegotiator.negotiate(
            localVersion = "2.1.0",
            localMin = "2.0.0",
            remoteVersion = "1.5.0",
            remoteMin = "1.0.0"
        )
        assertNull(negotiated)
    }

    @Test
    fun gestureStateMachineRejectsSingleFrameNoise() {
        val sm = HandGestureStateMachine(grabLatchFrames = 4)
        val pinchHand = List(21) { idx ->
            when (idx) {
                0 -> LandmarkPoint(0.5f, 0.8f, 0f)
                4 -> LandmarkPoint(0.5f, 0.5f, 0f)
                8 -> LandmarkPoint(0.51f, 0.51f, 0f)
                9 -> LandmarkPoint(0.5f, 0.6f, 0f)
                else -> LandmarkPoint(0.5f, 0.35f, 0f)
            }
        }
        val result = sm.processLandmarks(pinchHand, 1000L)
        assertNull(result)
    }

    @Test
    fun canonicalJsonOrdersObjectKeysDeterministically() {
        val objA = JsonObject(
            mapOf(
                "z" to JsonPrimitive(1),
                "a" to JsonObject(mapOf("b" to JsonPrimitive("x"), "a" to JsonPrimitive(true))),
                "m" to JsonArray(listOf(JsonPrimitive(3), JsonPrimitive(2)))
            )
        )
        assertEquals("""{"a":{"a":true,"b":"x"},"m":[3,2],"z":1}""", ProtocolCanonicalizer.canonicalize(objA))
    }

    @Test
    fun eccSignatureCodecConvertsDerAndP1363RoundTrip() {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val kp = kpg.generateKeyPair()

        val message = "kshare-canonical-payload".toByteArray(Charsets.UTF_8)
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(kp.private)
        signer.update(message)
        val derSig = signer.sign()

        val p1363 = EccSignatureCodec.derToP1363(derSig, 32)
        assertEquals(64, p1363.size)

        val reconstructedDer = EccSignatureCodec.p1363ToDer(p1363)
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(kp.public)
        verifier.update(message)
        assertEquals(true, verifier.verify(reconstructedDer))
    }

    @Test
    fun sanitizeRelativePathStripsTraversalSegments() {
        val clean = ProtocolCanonicalizer.sanitizeRelativePath("../../etc/passwd\\..\\secret.txt")
        assertEquals("etc/passwd/secret.txt", clean)
    }

    @Test
    fun sasDerivationMatchesSymmetricInputOrdering() {
        fun sas(fp1: String, fp2: String, n1: String, n2: String): String {
            val fps = listOf(fp1, fp2).sorted().joinToString(":")
            val nonces = listOf(n1, n2).sorted().joinToString(":")
            val digest = MessageDigest.getInstance("SHA-256").digest("$fps|$nonces".toByteArray())
            val hexPrefix = digest.take(4).joinToString("") { "%02x".format(it) }
            return (hexPrefix.toLong(16) % 1_000_000L).toString().padStart(6, '0')
        }
        assertEquals(sas("aaa", "bbb", "n1", "n2"), sas("bbb", "aaa", "n2", "n1"))
    }
}
