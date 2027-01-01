package com.kshare.app.gesture

import android.content.Context
import android.graphics.Bitmap
import android.os.SystemClock
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import com.google.mediapipe.framework.image.BitmapImageBuilder
import com.google.mediapipe.tasks.core.BaseOptions
import com.google.mediapipe.tasks.vision.core.ImageProcessingOptions
import com.google.mediapipe.tasks.vision.core.RunningMode
import com.google.mediapipe.tasks.vision.handlandmarker.HandLandmarker
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.util.concurrent.ExecutorService
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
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

sealed class GestureModelState {
    object Idle : GestureModelState()
    object Loading : GestureModelState()
    data class Ready(val initDurationMs: Long) : GestureModelState()
    data class Error(val message: String) : GestureModelState()
}

data class GesturePerfMetrics(
    val modelInitMs: Long = 0L,
    val cameraStartupMs: Long = 0L,
    val framesProcessed: Long = 0L,
    val framesDropped: Long = 0L,
    val avgFrameMs: Double = 0.0,
    val lastFrameMs: Long = 0L
)

/**
 * Local MediaPipe 21-landmark classifier & debouncer for Android CameraX pipeline.
 * Mirrors src/lib/gestureClassifier.ts with 4-frame EMA velocity smoothing, minimum hold duration,
 * net displacement rejection, and explicit directional sector + manual fallback target resolution.
 * NEVER dispatches to an unintended random peer when no target is calibrated or explicitly locked.
 */
class HandGestureStateMachine(
    private val minConfidence: Float = 0.68f,
    private val grabLatchFrames: Int = 3,
    private val releaseLatchFrames: Int = 2,
    private val throwSpeedThreshold: Float = 0.42f,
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

    fun reset() {
        isGrabbing = false
        grabCount = 0
        releaseCount = 0
        grabStartMs = 0L
        grabStartX = 0f
        grabStartY = 0f
        prevPalmX = null
        prevPalmY = null
        prevTimeMs = 0L
        emaVx = 0f
        emaVy = 0f
        hasVelocitySample = false
    }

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
            avgCurl > 1.72f -> AndroidGesturePose.OPEN_PALM to 0.92f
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
        fun mirrorFrontCameraX(normalizedX: Float, isFrontCamera: Boolean): Float {
            return if (isFrontCamera) 1f - normalizedX else normalizedX
        }

        fun mapDirectionAngleToSector(angleDeg: Double): GestureSector {
            return when {
                angleDeg < -125.0 || angleDeg > 125.0 -> GestureSector.LEFT
                angleDeg in -125.0..-55.0 -> GestureSector.UP
                else -> GestureSector.RIGHT
            }
        }

        /**
         * Resolves target device strictly from calibrated directional sector OR explicitly locked peer.
         * Never selects an arbitrary first peer when uncertain.
         */
        fun resolveGestureTarget(
            angleDeg: Double,
            sectorAssignments: Map<GestureSector, String>,
            explicitManualDeviceId: String?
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
            if (!explicitManualDeviceId.isNullOrBlank()) {
                return ResolvedGestureTarget(
                    deviceId = explicitManualDeviceId,
                    sector = sector,
                    usedFallback = true,
                    reason = "Fallback Target Lock (Manual Selection)"
                )
            }
            return ResolvedGestureTarget(
                deviceId = null,
                sector = sector,
                usedFallback = false,
                reason = "No calibrated sector or manually selected target"
            )
        }
    }
}

/**
 * Lazily initializes and caches a single MediaPipe HandLandmarker instance on a background executor
 * so Gesture mode preview opens immediately and repeated toggles never reload the 7.8 MB model.
 */
class MediaPipeGestureModelHolder(private val appContext: Context) {
    private val _state = MutableStateFlow<GestureModelState>(GestureModelState.Idle)
    val state: StateFlow<GestureModelState> = _state

    @Volatile
    var landmarker: HandLandmarker? = null
        private set

    @Volatile
    var initDurationMs: Long = 0L
        private set

    private val isLoading = AtomicBoolean(false)

    fun ensureLoadedAsync(executor: ExecutorService) {
        if (landmarker != null) {
            if (_state.value !is GestureModelState.Ready) {
                _state.value = GestureModelState.Ready(initDurationMs)
            }
            return
        }
        if (!isLoading.compareAndSet(false, true)) return

        _state.value = GestureModelState.Loading
        executor.execute {
            val startMs = SystemClock.elapsedRealtime()
            val result = runCatching {
                val baseOptions = BaseOptions.builder()
                    .setModelAssetPath("hand_landmarker.task")
                    .build()
                val options = HandLandmarker.HandLandmarkerOptions.builder()
                    .setBaseOptions(baseOptions)
                    .setNumHands(1)
                    .setMinHandDetectionConfidence(0.55f)
                    .setMinHandPresenceConfidence(0.55f)
                    .setMinTrackingConfidence(0.55f)
                    .setRunningMode(RunningMode.VIDEO)
                    .build()
                HandLandmarker.createFromOptions(appContext, options)
            }
            isLoading.set(false)
            result.onSuccess { detector ->
                initDurationMs = SystemClock.elapsedRealtime() - startMs
                landmarker = detector
                _state.value = GestureModelState.Ready(initDurationMs)
            }.onFailure { err ->
                _state.value = GestureModelState.Error(
                    err.message ?: "Unable to initialize MediaPipe hand_landmarker.task"
                )
            }
        }
    }

    fun release() {
        runCatching { landmarker?.close() }
        landmarker = null
        isLoading.set(false)
        _state.value = GestureModelState.Idle
    }
}

/**
 * Low-latency CameraX ImageAnalysis.Analyzer:
 * - Reuses a single RGBA_8888 Bitmap buffer (zero per-frame allocations/JPEG roundtrips)
 * - Passes rotation degrees via MediaPipe ImageProcessingOptions (zero Bitmap rotation copies)
 * - Mirrors only normalized landmark X coordinates for front camera (zero Bitmap flip copies)
 * - Drops frames gracefully while the model is still loading or inference is busy
 * - Always closes ImageProxy in finally.
 */
class KShareCameraGestureAnalyzer(
    private val modelHolder: MediaPipeGestureModelHolder,
    private val isFrontCamera: Boolean = true,
    private val activationElapsedMs: Long = SystemClock.elapsedRealtime(),
    private val onAction: (GestureAction) -> Unit,
    private val onMetrics: (GesturePerfMetrics) -> Unit = {},
    private val onError: (String) -> Unit = {}
) : ImageAnalysis.Analyzer {

    private val stateMachine = HandGestureStateMachine()
    private var reusableBitmap: Bitmap? = null
    private val isProcessing = AtomicBoolean(false)
    private val framesProcessed = AtomicLong(0L)
    private val framesDropped = AtomicLong(0L)
    private val totalFrameMs = AtomicLong(0L)
    private val cameraStartupMs = AtomicLong(0L)
    private val lastTimestampMs = AtomicLong(0L)
    private val metricsEmitCounter = AtomicInteger(0)

    fun resetState() {
        stateMachine.reset()
    }

    override fun analyze(imageProxy: ImageProxy) {
        if (cameraStartupMs.get() == 0L) {
            val startup = maxOf(0L, SystemClock.elapsedRealtime() - activationElapsedMs)
            cameraStartupMs.compareAndSet(0L, startup)
        }
        val detector = modelHolder.landmarker
        if (detector == null || !isProcessing.compareAndSet(false, true)) {
            framesDropped.incrementAndGet()
            imageProxy.close()
            return
        }

        val frameStartMs = SystemClock.elapsedRealtime()
        try {
            val bitmap = copyRgbaFrameIntoReusableBitmap(imageProxy)
            if (bitmap == null) {
                framesDropped.incrementAndGet()
                return
            }

            val rotationDeg = imageProxy.imageInfo.rotationDegrees
            val mpImage = BitmapImageBuilder(bitmap).build()
            val procOptions = ImageProcessingOptions.builder()
                .setRotationDegrees(rotationDeg)
                .build()
            val nowUptime = SystemClock.uptimeMillis()
            val timestampMs = lastTimestampMs.updateAndGet { prev ->
                if (nowUptime > prev) nowUptime else prev + 1L
            }
            val result = detector.detectForVideo(mpImage, procOptions, timestampMs)
            val firstHand = result.landmarks().firstOrNull()
            if (firstHand != null && firstHand.size >= 21) {
                val points = firstHand.map { lm ->
                    LandmarkPoint(
                        x = HandGestureStateMachine.mirrorFrontCameraX(lm.x(), isFrontCamera),
                        y = lm.y(),
                        z = lm.z()
                    )
                }
                val action = stateMachine.processLandmarks(points, timestampMs)
                if (action != null) {
                    onAction(action)
                }
            }

            val elapsed = SystemClock.elapsedRealtime() - frameStartMs
            val count = framesProcessed.incrementAndGet()
            val sum = totalFrameMs.addAndGet(elapsed)
            if (count == 1L || metricsEmitCounter.incrementAndGet() % 10 == 0) {
                onMetrics(
                    GesturePerfMetrics(
                        modelInitMs = modelHolder.initDurationMs,
                        cameraStartupMs = cameraStartupMs.get(),
                        framesProcessed = count,
                        framesDropped = framesDropped.get(),
                        avgFrameMs = sum.toDouble() / count.toDouble(),
                        lastFrameMs = elapsed
                    )
                )
            }
        } catch (err: Exception) {
            onError(err.message ?: "Gesture frame analysis error")
        } finally {
            isProcessing.set(false)
            imageProxy.close()
        }
    }

    private fun copyRgbaFrameIntoReusableBitmap(imageProxy: ImageProxy): Bitmap? {
        val plane = imageProxy.planes.firstOrNull() ?: return null
        val buffer = plane.buffer
        val pixelStride = plane.pixelStride
        val rowStride = plane.rowStride
        val rowPadding = rowStride - pixelStride * imageProxy.width
        val targetWidth = imageProxy.width + if (pixelStride > 0) rowPadding / pixelStride else 0
        val height = imageProxy.height

        if (targetWidth <= 0 || height <= 0) return null
        val existing = reusableBitmap
        val bitmap = if (existing != null && existing.width == targetWidth && existing.height == height) {
            existing
        } else {
            existing?.recycle()
            Bitmap.createBitmap(targetWidth, height, Bitmap.Config.ARGB_8888).also {
                reusableBitmap = it
            }
        }
        buffer.rewind()
        bitmap.copyPixelsFromBuffer(buffer)
        return bitmap
    }

    fun releaseBuffers() {
        reusableBitmap?.recycle()
        reusableBitmap = null
    }
}
