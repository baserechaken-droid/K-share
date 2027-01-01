package com.kshare.app.gesture

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Matrix
import android.os.SystemClock
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import com.google.mediapipe.framework.image.BitmapImageBuilder
import com.google.mediapipe.tasks.core.BaseOptions
import com.google.mediapipe.tasks.vision.core.RunningMode
import com.google.mediapipe.tasks.vision.handlandmarker.HandLandmarker
import kotlin.math.atan2
import kotlin.math.hypot

data class LandmarkPoint(val x: Float, val y: Float, val z: Float)

enum class AndroidGesturePose { NONE, OPEN_PALM, PINCH, GRAB_FIST }

enum class GestureSector { LEFT, UP, RIGHT }

sealed class GestureAction {
    data class GrabStarted(val pose: AndroidGesturePose, val confidence: Float) : GestureAction()
    data class ThrowTriggered(
        val angleDeg: Double,
        val speed: Float,
        val sector: GestureSector,
        val displacement: Float,
        val holdMs: Long
    ) : GestureAction()
    object Released : GestureAction()
}

data class ResolvedGestureTarget(
    val deviceId: String?,
    val sector: GestureSector,
    val usedFallback: Boolean,
    val reason: String
)

/**
 * Local MediaPipe 21-landmark classifier & debouncer for Android CameraX pipeline.
 * Mirrors src/lib/gestureClassifier.ts with 4-frame EMA velocity smoothing, minimum hold duration,
 * net displacement rejection, and explicit directional sector + manual fallback target resolution.
 */
class HandGestureStateMachine(
    private val minConfidence: Float = 0.72f,
    private val grabLatchFrames: Int = 4,
    private val releaseLatchFrames: Int = 3,
    private val throwSpeedThreshold: Float = 0.45f,
    private val minHoldMs: Long = 180L,
    private val minThrowDisplacement: Float = 0.08f,
    private val emaAlpha: Float = 0.4f
) {
    private var isGrabbing = false
    private var grabCount = 0
    private var releaseCount = 0
    private var grabStartMs = 0L
    private var grabStartX = 0f
    private var grabStartY = 0f
    private var prevPalmX: Float? = null
    private var prevPalmY: Float? = null
    private var prevTimeMs: Long = 0L
    private var emaVx = 0f
    private var emaVy = 0f
    private var hasVelocitySample = false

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

        val pX = prevPalmX
        val pY = prevPalmY
        if (pX != null && pY != null && nowMs > prevTimeMs) {
            val dt = maxOf(0.008f, (nowMs - prevTimeMs) / 1000f)
            val vx = (palmX - pX) / dt
            val vy = (palmY - pY) / dt
            if (!hasVelocitySample) {
                emaVx = vx
                emaVy = vy
                hasVelocitySample = true
            } else {
                emaVx = emaAlpha * vx + (1f - emaAlpha) * emaVx
                emaVy = emaAlpha * vy + (1f - emaAlpha) * emaVy
            }
        }
        prevPalmX = palmX
        prevPalmY = palmY
        prevTimeMs = nowMs

        val smoothedSpeed = hypot(emaVx, emaVy)
        val smoothedAngleDeg = Math.toDegrees(atan2(emaVy.toDouble(), emaVx.toDouble()))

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
                    grabStartMs = nowMs
                    grabStartX = palmX
                    grabStartY = palmY
                    return GestureAction.GrabStarted(pose, conf)
                }
            } else {
                grabCount = 0
            }
        } else if (pose == AndroidGesturePose.OPEN_PALM) {
            releaseCount++
            if (releaseCount >= releaseLatchFrames) {
                val holdMs = nowMs - grabStartMs
                val displacement = hypot(palmX - grabStartX, palmY - grabStartY)
                isGrabbing = false
                grabCount = 0
                releaseCount = 0
                return if (
                    smoothedSpeed >= throwSpeedThreshold &&
                    holdMs >= minHoldMs &&
                    displacement >= minThrowDisplacement
                ) {
                    GestureAction.ThrowTriggered(
                        angleDeg = smoothedAngleDeg,
                        speed = smoothedSpeed,
                        sector = mapDirectionAngleToSector(smoothedAngleDeg),
                        displacement = displacement,
                        holdMs = holdMs
                    )
                } else {
                    GestureAction.Released
                }
            }
        } else {
            releaseCount = 0
        }
        return null
    }

    companion object {
        fun mapDirectionAngleToSector(angleDeg: Double): GestureSector {
            return when {
                angleDeg < -125.0 || angleDeg > 125.0 -> GestureSector.LEFT
                angleDeg in -125.0..-55.0 -> GestureSector.UP
                else -> GestureSector.RIGHT
            }
        }

        fun resolveGestureTarget(
            angleDeg: Double,
            sectorAssignments: Map<GestureSector, String>,
            fallbackDeviceId: String?
        ): ResolvedGestureTarget {
            val sector = mapDirectionAngleToSector(angleDeg)
            val calibrated = sectorAssignments[sector]
            if (!calibrated.isNullOrBlank()) {
                return ResolvedGestureTarget(
                    deviceId = calibrated,
                    sector = sector,
                    usedFallback = false,
                    reason = "Matched calibrated $sector sector"
                )
            }
            return ResolvedGestureTarget(
                deviceId = fallbackDeviceId,
                sector = sector,
                usedFallback = true,
                reason = if (fallbackDeviceId != null) {
                    "Fallback Target Lock (Manual Selection)"
                } else {
                    "No calibrated sector or manual target selected"
                }
            )
        }
    }
}

/**
 * Live CameraX ImageAnalysis.Analyzer backed by MediaPipe HandLandmarker (hand_landmarker.task).
 * Runs entirely on-device without uploading camera frames anywhere.
 */
class KShareCameraGestureAnalyzer(
    context: Context,
    private val isFrontCamera: Boolean = true,
    private val onAction: (GestureAction) -> Unit,
    private val onError: (String) -> Unit = {}
) : ImageAnalysis.Analyzer {

    private val stateMachine = HandGestureStateMachine()
    private val landmarker: HandLandmarker? = runCatching {
        val baseOptions = BaseOptions.builder()
            .setModelAssetPath("hand_landmarker.task")
            .build()
        val options = HandLandmarker.HandLandmarkerOptions.builder()
            .setBaseOptions(baseOptions)
            .setNumHands(1)
            .setMinHandDetectionConfidence(0.6f)
            .setMinHandPresenceConfidence(0.6f)
            .setMinTrackingConfidence(0.6f)
            .setRunningMode(RunningMode.VIDEO)
            .build()
        HandLandmarker.createFromOptions(context, options)
    }.onFailure { err ->
        onError(err.message ?: "Failed to load MediaPipe hand_landmarker.task asset")
    }.getOrNull()

    override fun analyze(imageProxy: ImageProxy) {
        val detector = landmarker
        if (detector == null) {
            imageProxy.close()
            return
        }

        try {
            val bitmap = imageProxy.toBitmap()
            val matrix = Matrix().apply {
                postRotate(imageProxy.imageInfo.rotationDegrees.toFloat())
                if (isFrontCamera) {
                    postScale(-1f, 1f, bitmap.width / 2f, bitmap.height / 2f)
                }
            }
            val rotatedBitmap = Bitmap.createBitmap(
                bitmap,
                0,
                0,
                bitmap.width,
                bitmap.height,
                matrix,
                true
            )
            val mpImage = BitmapImageBuilder(rotatedBitmap).build()
            val frameTimeMs = SystemClock.uptimeMillis()
            val result = detector.detectForVideo(mpImage, frameTimeMs)
            val firstHand = result.landmarks().firstOrNull()
            if (firstHand != null && firstHand.size >= 21) {
                val points = firstHand.map { lm -> LandmarkPoint(lm.x(), lm.y(), lm.z()) }
                val action = stateMachine.processLandmarks(points, frameTimeMs)
                if (action != null) {
                    onAction(action)
                }
            }
        } catch (err: Exception) {
            onError(err.message ?: "Gesture frame analysis error")
        } finally {
            imageProxy.close()
        }
    }

    fun close() {
        runCatching { landmarker?.close() }
    }
}
