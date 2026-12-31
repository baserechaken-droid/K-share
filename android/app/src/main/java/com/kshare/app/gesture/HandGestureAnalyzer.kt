package com.kshare.app.gesture

import kotlin.math.atan2
import kotlin.math.hypot

data class LandmarkPoint(val x: Float, val y: Float, val z: Float)

enum class AndroidGesturePose { NONE, OPEN_PALM, PINCH, GRAB_FIST }

sealed class GestureAction {
    data class GrabStarted(val pose: AndroidGesturePose, val confidence: Float) : GestureAction()
    data class ThrowTriggered(val angleDeg: Double, val speed: Float) : GestureAction()
    object Released : GestureAction()
}

/**
 * Local MediaPipe 21-landmark classifier & debouncer for Android CameraX pipeline.
 * Mirrors src/lib/gestureClassifier.ts logic to ensure identical UX across mobile & desktop.
 */
class HandGestureStateMachine(
    private val minConfidence: Float = 0.72f,
    private val grabLatchFrames: Int = 4,
    private val releaseLatchFrames: Int = 3,
    private val throwSpeedThreshold: Float = 0.45f
) {
    private var isGrabbing = false
    private var grabCount = 0
    private var releaseCount = 0
    private var prevPalmX: Float? = null
    private var prevPalmY: Float? = null
    private var prevTimeMs: Long = 0L

    fun processLandmarks(landmarks: List<LandmarkPoint>, nowMs: Long): GestureAction? {
        if (landmarks.size < 21) return null
        val wrist = landmarks[0]
        val thumbTip = landmarks[4]
        val indexTip = landmarks[8]
        val middleMcp = landmarks[9]
        val middleTip = landmarks[12]
        val ringTip = landmarks[16]
        val pinkyTip = landmarks[20]

        val palmScale = maxOf(0.04f, hypot(wrist.x - middleMcp.x, wrist.y - middleMcp.y))
        val palmX = (wrist.x + landmarks[5].x + middleMcp.x + landmarks[13].x + landmarks[17].x) / 5f
        val palmY = (wrist.y + landmarks[5].y + middleMcp.y + landmarks[13].y + landmarks[17].y) / 5f

        var speed = 0f
        var angleDeg = 0.0
        val pX = prevPalmX
        val pY = prevPalmY
        if (pX != null && pY != null && nowMs > prevTimeMs) {
            val dt = maxOf(0.008f, (nowMs - prevTimeMs) / 1000f)
            val vx = (palmX - pX) / dt
            val vy = (palmY - pY) / dt
            speed = hypot(vx, vy)
            angleDeg = Math.toDegrees(atan2(vy.toDouble(), vx.toDouble()))
        }
        prevPalmX = palmX
        prevPalmY = palmY
        prevTimeMs = nowMs

        val pinchDist = hypot(thumbTip.x - indexTip.x, thumbTip.y - indexTip.y) / palmScale
        val avgCurl = (
            hypot(wrist.x - indexTip.x, wrist.y - indexTip.y) +
                hypot(wrist.x - middleTip.x, wrist.y - middleTip.y) +
                hypot(wrist.x - ringTip.x, wrist.y - ringTip.y) +
                hypot(wrist.x - pinkyTip.x, wrist.y - pinkyTip.y)
            ) / (4f * palmScale)

        val (pose, conf) = when {
            pinchDist < 0.38f -> AndroidGesturePose.PINCH to minOf(0.99f, 1f - pinchDist / 0.5f)
            avgCurl < 1.38f -> AndroidGesturePose.GRAB_FIST to minOf(0.98f, 1.5f - avgCurl * 0.4f)
            avgCurl > 1.75f -> AndroidGesturePose.OPEN_PALM to 0.92f
            else -> AndroidGesturePose.NONE to 0f
        }

        if (pose == AndroidGesturePose.NONE || conf < minConfidence) {
            grabCount = maxOf(0, grabCount - 1)
            return null
        }

        if (!isGrabbing) {
            if (pose == AndroidGesturePose.GRAB_FIST || pose == AndroidGesturePose.PINCH) {
                grabCount++
                if (grabCount >= grabLatchFrames) {
                    isGrabbing = true
                    releaseCount = 0
                    return GestureAction.GrabStarted(pose, conf)
                }
            } else {
                grabCount = 0
            }
        } else if (pose == AndroidGesturePose.OPEN_PALM) {
            releaseCount++
            if (releaseCount >= releaseLatchFrames) {
                isGrabbing = false
                grabCount = 0
                releaseCount = 0
                return if (speed >= throwSpeedThreshold) {
                    GestureAction.ThrowTriggered(angleDeg, speed)
                } else {
                    GestureAction.Released
                }
            }
        } else {
            releaseCount = 0
        }
        return null
    }
}
