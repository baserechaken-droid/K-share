package com.kshare.app

import com.kshare.app.data.KShareDatabase
import com.kshare.app.data.TransferFileEntity
import com.kshare.app.data.TransferRecoveryCodec
import com.kshare.app.gesture.GestureAction
import com.kshare.app.gesture.GestureSector
import com.kshare.app.gesture.HandGestureStateMachine
import com.kshare.app.gesture.LandmarkPoint
import com.kshare.app.protocol.DeviceIdentityDescriptor
import com.kshare.app.protocol.DevicePlatform
import com.kshare.app.protocol.KShareJson
import com.kshare.app.protocol.KeyAgreementScheme
import com.kshare.app.protocol.LanDiscoveryBeacon
import com.kshare.app.protocol.ProtocolCanonicalizer
import com.kshare.app.protocol.ProtocolVersionNegotiator
import com.kshare.app.protocol.TransportType
import com.kshare.app.protocol.VisibilityMode
import com.kshare.app.security.EccSignatureCodec
import com.kshare.app.security.HkdfSha256
import com.kshare.app.storage.MediaCollectionTarget
import com.kshare.app.storage.SharedStorageRules
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class ProtocolAndTransferTest {

    private fun hexToBytes(hex: String): ByteArray =
        hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }

    @Test
    fun protocolVersionNegotiationSelectsHighestCommonVersion() {
        val negotiated = ProtocolVersionNegotiator.negotiate(
            localVersion = "1.2.0",
            localMin = "1.0.0",
            remoteVersion = "1.1.0",
            remoteMin = "1.0.0"
        )
        assertEquals("1.1.0", negotiated)
        assertEquals(
            KeyAgreementScheme.`ecdh-hkdf-sha256-v1`,
            ProtocolCanonicalizer.selectKeyAgreementScheme("1.1.0", listOf("hkdf-sha256"))
        )
        assertEquals(
            KeyAgreementScheme.`ecdh-raw-v1`,
            ProtocolCanonicalizer.selectKeyAgreementScheme("1.0.0", listOf("e2ee-aes-gcm"))
        )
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
    fun cryptoVectorsMatchWebAndNodeBitForBit() {
        val stream = checkNotNull(javaClass.classLoader?.getResourceAsStream("cryptoVectors.json"))
        val vec = KShareJson.parseToJsonElement(stream.bufferedReader().use { it.readText() }).jsonObject

        val rawSecret = hexToBytes(vec["rawSecretHex"]!!.jsonPrimitive.content)
        val salt = Base64.getDecoder().decode(vec["saltBase64"]!!.jsonPrimitive.content)
        val sessionId = vec["sessionId"]!!.jsonPrimitive.content
        val deviceIds = vec["deviceIds"]!!.jsonArray.map { it.jsonPrimitive.content }

        val (encKey, authKey) = HkdfSha256.deriveSessionKeys(
            rawSecret = rawSecret,
            salt = salt,
            sessionId = sessionId,
            deviceIdA = deviceIds[0],
            deviceIdB = deviceIds[1]
        )
        assertEquals(vec["expectedEncKeyHex"]!!.jsonPrimitive.content, bytesToHex(encKey.encoded))
        assertEquals(vec["expectedAuthKeyHex"]!!.jsonPrimitive.content, bytesToHex(authKey))

        val iv = Base64.getDecoder().decode(vec["ivBase64"]!!.jsonPrimitive.content)
        val aad = vec["aadUtf8"]!!.jsonPrimitive.content.toByteArray(Charsets.UTF_8)
        val plaintext = vec["plaintextUtf8"]!!.jsonPrimitive.content.toByteArray(Charsets.UTF_8)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(encKey.encoded, "AES"), GCMParameterSpec(128, iv))
        cipher.updateAAD(aad)
        val ct = cipher.doFinal(plaintext)
        assertEquals(
            vec["expectedCiphertextWithTagBase64"]!!.jsonPrimitive.content,
            Base64.getEncoder().encodeToString(ct)
        )
        val ctOnly = ct.copyOfRange(0, ct.size - 16)
        assertEquals(
            vec["expectedCiphertextHmacHex"]!!.jsonPrimitive.content,
            bytesToHex(HkdfSha256.hmacSha256(authKey, ctOnly))
        )
    }

    @Test
    fun gestureStateMachineRejectsNoiseAndResolvesSectorsAndFallback() {
        val sm = HandGestureStateMachine(
            grabLatchFrames = 2,
            releaseLatchFrames = 1,
            throwSpeedThreshold = 0.25f,
            minHoldMs = 200L,
            minThrowDisplacement = 0.1f
        )
        val pinchHand = List(21) { idx ->
            when (idx) {
                0 -> LandmarkPoint(0.5f, 0.8f, 0f)
                4 -> LandmarkPoint(0.5f, 0.5f, 0f)
                8 -> LandmarkPoint(0.51f, 0.51f, 0f)
                9 -> LandmarkPoint(0.5f, 0.6f, 0f)
                else -> LandmarkPoint(0.5f, 0.35f, 0f)
            }
        }
        assertNull(sm.processLandmarks(pinchHand, 1000L))
        assertTrue(sm.processLandmarks(pinchHand, 1050L) is GestureAction.GrabStarted)

        val openPalmSmallMove = List(21) { idx ->
            when (idx) {
                0 -> LandmarkPoint(0.52f, 0.8f, 0f)
                4 -> LandmarkPoint(0.32f, 0.6f, 0f)
                8, 12, 16, 20 -> LandmarkPoint(0.52f, 0.2f, 0f)
                9 -> LandmarkPoint(0.52f, 0.55f, 0f)
                else -> LandmarkPoint(0.52f, 0.55f, 0f)
            }
        }
        // Too short hold duration -> Released (not ThrowTriggered)
        assertTrue(sm.processLandmarks(openPalmSmallMove, 1100L) is GestureAction.Released)

        val calibrated = HandGestureStateMachine.resolveGestureTarget(
            angleDeg = -90.0,
            sectorAssignments = mapOf(GestureSector.UP to "ks-desk-top"),
            explicitManualDeviceId = "ks-manual"
        )
        assertFalse(calibrated.usedFallback)
        assertEquals("ks-desk-top", calibrated.deviceId)

        val fallback = HandGestureStateMachine.resolveGestureTarget(
            angleDeg = 0.0,
            sectorAssignments = mapOf(GestureSector.LEFT to "ks-desk-left"),
            explicitManualDeviceId = "ks-manual"
        )
        assertTrue(fallback.usedFallback)
        assertEquals("ks-manual", fallback.deviceId)

        val unselected = HandGestureStateMachine.resolveGestureTarget(
            angleDeg = 0.0,
            sectorAssignments = emptyMap(),
            explicitManualDeviceId = null
        )
        assertNull(unselected.deviceId)
        assertFalse(unselected.usedFallback)
    }

    @Test
    fun canonicalJsonAndBeaconBytesAreDeterministic() {
        val objA = JsonObject(
            mapOf(
                "z" to JsonPrimitive(1),
                "a" to JsonObject(mapOf("b" to JsonPrimitive("x"), "a" to JsonPrimitive(true))),
                "m" to JsonArray(listOf(JsonPrimitive(3), JsonPrimitive(2)))
            )
        )
        assertEquals("""{"a":{"a":true,"b":"x"},"m":[3,2],"z":1}""", ProtocolCanonicalizer.canonicalize(objA))

        val desc = DeviceIdentityDescriptor(
            deviceId = "ks-and-0123456789ab",
            deviceName = "Pixel Test",
            platform = DevicePlatform.android,
            osVersion = "Android 15",
            publicKeySpki = "PUB",
            ecdhPublicKeySpki = "ECDH",
            fingerprint = "0123456789abcdef".repeat(4),
            capabilities = listOf("hkdf-sha256", "local-tcp"),
            transports = listOf(TransportType.`local-wifi-tcp`),
            visibility = VisibilityMode.everyone,
            roomId = "room-1",
            lastSeenAt = 1000L
        )
        val beacon = LanDiscoveryBeacon(
            descriptor = desc,
            tcpPort = 41235,
            issuedAt = 1000L,
            nonce = "abc",
            signature = ""
        )
        val beaconJson = String(ProtocolCanonicalizer.buildCanonicalBeaconBytes(beacon), Charsets.UTF_8)
        assertTrue(beaconJson.contains("\"kind\":\"kshare-discovery-v2\""))
        assertTrue(beaconJson.contains("\"tcpPort\":41235"))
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

    @Test
    fun sharedStorageRulesResolveCollisionsHierarchyCollectionsAndSpace() {
        assertEquals(
            "report (2).pdf",
            SharedStorageRules.resolveUniqueFileName(
                "report.pdf",
                setOf("report.pdf", "Report (1).pdf")
            )
        )
        assertEquals(
            "archive",
            SharedStorageRules.resolveUniqueFileName("archive", setOf("other.zip"))
        )
        assertEquals(
            "archive (1)",
            SharedStorageRules.resolveUniqueFileName("archive", setOf("archive"))
        )
        assertEquals(
            listOf("Photos", "2026", "img_01.jpg"),
            SharedStorageRules.sanitizeHierarchySegments("../../Photos\\2026/img:01.jpg")
        )
        assertEquals(
            MediaCollectionTarget.IMAGES,
            SharedStorageRules.selectMediaCollection("image/jpeg", preserveNestedFolder = false)
        )
        assertEquals(
            MediaCollectionTarget.VIDEO,
            SharedStorageRules.selectMediaCollection("video/mp4", preserveNestedFolder = false)
        )
        assertEquals(
            MediaCollectionTarget.AUDIO,
            SharedStorageRules.selectMediaCollection("audio/mpeg", preserveNestedFolder = false)
        )
        assertEquals(
            MediaCollectionTarget.DOWNLOADS,
            SharedStorageRules.selectMediaCollection("image/jpeg", preserveNestedFolder = true)
        )
        assertEquals(
            MediaCollectionTarget.DOWNLOADS,
            SharedStorageRules.selectMediaCollection("application/vnd.android.package-archive", preserveNestedFolder = false)
        )
        assertTrue(SharedStorageRules.hasSufficientSpace(availableBytes = 100L * 1024 * 1024, requiredBytes = 50L * 1024 * 1024))
        assertFalse(SharedStorageRules.hasSufficientSpace(availableBytes = 20L * 1024 * 1024, requiredBytes = 10L * 1024 * 1024))
        // Overflow safety check
        assertFalse(SharedStorageRules.hasSufficientSpace(availableBytes = 100L * 1024 * 1024, requiredBytes = Long.MAX_VALUE))
    }

    @Test
    fun roomMigration1To2IsNonDestructiveAndIncludesPublicationColumns() {
        val sql = KShareDatabase.MIGRATION_1_2_SQL
        assertTrue(sql.none { it.contains("DROP TABLE", ignoreCase = true) })
        assertTrue(sql.none { it.contains("DELETE FROM", ignoreCase = true) })
        assertTrue(sql.any { it.contains("destinationUri") })
        assertTrue(sql.any { it.contains("publishState") })
        assertTrue(sql.any { it.contains("publishedUri") })
        assertTrue(sql.any { it.contains("publishedDisplayName") })
        assertTrue(sql.any { it.contains("tempStorageKind") })
    }

    @Test
    fun revalidatePartFileKeepsVerifiedChunksPrunesCorruptedAndRejectsInvalidMetadata() {
        val tempFile = java.io.File.createTempFile("kshare-recovery-", ".kshare.part")
        try {
            val chunk0 = ByteArray(1024) { (it % 251).toByte() }
            val chunk1 = ByteArray(1024) { ((it * 7) % 251).toByte() }
            val goodHash0 = MessageDigest.getInstance("SHA-256").digest(chunk0).joinToString("") { "%02x".format(it) }
            val badHash1 = "0".repeat(64)
            tempFile.writeBytes(chunk0 + chunk1)

            val entity = TransferFileEntity(
                transferId = "tx1",
                fileId = "f1",
                name = "movie.bin",
                relativePath = "movie.bin",
                expectedSize = 2048L,
                expectedSha256 = "streaming",
                mimeType = "application/octet-stream",
                chunkSize = 1024,
                totalChunks = 2,
                receivedChunksJson = TransferRecoveryCodec.encodeChunkSet(setOf(0, 1)),
                chunkHashesJson = TransferRecoveryCodec.encodeChunkHashes(mapOf(0 to goodHash0, 1 to badHash1)),
                partFilePath = tempFile.absolutePath,
                state = "transferring",
                updatedAt = 1000L
            )
            val (verified, missing) = TransferRecoveryCodec.revalidatePartFile(entity)
            assertEquals(setOf(0), verified)
            assertEquals(listOf(1), missing)

            // All-chunks-valid check (simulates publish-failed recovery with zero re-download needed)
            val goodHash1 = MessageDigest.getInstance("SHA-256").digest(chunk1).joinToString("") { "%02x".format(it) }
            val completeEntity = entity.copy(
                chunkHashesJson = TransferRecoveryCodec.encodeChunkHashes(mapOf(0 to goodHash0, 1 to goodHash1)),
                state = "publish-failed"
            )
            val (allVerified, noneMissing) = TransferRecoveryCodec.revalidatePartFile(completeEntity)
            assertEquals(setOf(0, 1), allVerified)
            assertTrue(noneMissing.isEmpty())

            // Invalid metadata (zero chunkSize) MUST return empty verified + empty missing
            val invalid = entity.copy(chunkSize = 0)
            val (invVerified, invMissing) = TransferRecoveryCodec.revalidatePartFile(invalid)
            assertTrue(invVerified.isEmpty())
            assertTrue(invMissing.isEmpty())

            // 0-byte empty file revalidation succeeds without crashing
            val emptyFile = java.io.File.createTempFile("kshare-empty-", ".kshare.part")
            try {
                val emptyHash = MessageDigest.getInstance("SHA-256").digest(ByteArray(0)).joinToString("") { "%02x".format(it) }
                val emptyEntity = entity.copy(
                    fileId = "f-empty",
                    expectedSize = 0L,
                    totalChunks = 1,
                    partFilePath = emptyFile.absolutePath,
                    receivedChunksJson = TransferRecoveryCodec.encodeChunkSet(setOf(0)),
                    chunkHashesJson = TransferRecoveryCodec.encodeChunkHashes(mapOf(0 to emptyHash))
                )
                val (ev, em) = TransferRecoveryCodec.revalidatePartFile(emptyEntity)
                assertEquals(setOf(0), ev)
                assertTrue(em.isEmpty())
            } finally {
                emptyFile.delete()
            }
        } finally {
            tempFile.delete()
        }
    }

    @Test
    fun gestureMirroringResetAndClassificationLatencyStayFast() {
        assertEquals(0.25f, HandGestureStateMachine.mirrorFrontCameraX(0.75f, true), 0.0001f)
        assertEquals(0.75f, HandGestureStateMachine.mirrorFrontCameraX(0.75f, false), 0.0001f)

        val sm = HandGestureStateMachine()
        val sampleHand = List(21) { idx ->
            when (idx) {
                0 -> LandmarkPoint(0.5f, 0.8f, 0f)
                4 -> LandmarkPoint(0.32f, 0.6f, 0f)
                8, 12, 16, 20 -> LandmarkPoint(0.52f, 0.2f, 0f)
                else -> LandmarkPoint(0.52f, 0.55f, 0f)
            }
        }
        val startNs = System.nanoTime()
        repeat(1000) { i ->
            sm.processLandmarks(sampleHand, i * 16L)
            if (i % 100 == 0) sm.reset()
        }
        val elapsedMs = (System.nanoTime() - startNs) / 1_000_000.0
        assertTrue("Expected 1000 landmark classifications under 200ms, got ${elapsedMs}ms", elapsedMs < 200.0)
    }
}
