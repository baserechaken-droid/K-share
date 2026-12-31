package com.kshare.app

import com.kshare.app.gesture.AndroidGesturePose
import com.kshare.app.gesture.GestureAction
import com.kshare.app.gesture.HandGestureStateMachine
import com.kshare.app.gesture.LandmarkPoint
import com.kshare.app.protocol.ProtocolVersionNegotiator
import org.junit.Assert.*
import org.junit.Test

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
        // 1 stray frame should NOT latch grab
        val result = sm.processLandmarks(pinchHand, 1000L)
        assertNull(result)
    }
}
