/**
 * K-SHARE Local Camera & MediaPipe HandLandmarker Runtime
 * Runs 100% locally in-browser via WebGL/WASM. Never uploads camera frames.
 * Includes adaptive frame-rate throttling for low-power mode & battery preservation.
 */

import { FilesetResolver, HandLandmarker } from '@mediapipe/tasks-vision';
import {
  GestureInteractionStateMachine,
  type GestureEvent,
  type GestureFrameResult,
  type HandLandmark,
} from './gestureClassifier.ts';

const HAND_CONNECTIONS: Array<[number, number]> = [
  [0, 1], [1, 2], [2, 3], [3, 4],
  [0, 5], [5, 6], [6, 7], [7, 8],
  [5, 9], [9, 10], [10, 11], [11, 12],
  [9, 13], [13, 14], [14, 15], [15, 16],
  [13, 17], [17, 18], [18, 19], [19, 20],
  [0, 17],
];

export class MediaPipeGestureRunner {
  private handLandmarker: HandLandmarker | null = null;
  private stream: MediaStream | null = null;
  private rafId: number | null = null;
  private stateMachine = new GestureInteractionStateMachine();
  private lastProcessTime = 0;
  private lowPowerMode = false;
  private isRunning = false;

  setLowPowerMode(enabled: boolean): void {
    this.lowPowerMode = enabled;
  }

  async initialize(): Promise<void> {
    if (this.handLandmarker) return;
    const vision = await FilesetResolver.forVisionTasks(
      'https://cdn.jsdelivr.net/npm/@mediapipe/tasks-vision@0.10.22-rc.20250304/wasm'
    );
    this.handLandmarker = await HandLandmarker.createFromOptions(vision, {
      baseOptions: {
        modelAssetPath:
          'https://storage.googleapis.com/mediapipe-models/hand_landmarker/hand_landmarker/float16/1/hand_landmarker.task',
        delegate: 'GPU',
      },
      runningMode: 'VIDEO',
      numHands: 1,
      minHandDetectionConfidence: 0.6,
      minHandPresenceConfidence: 0.6,
      minTrackingConfidence: 0.6,
    });
  }

  async start(
    videoEl: HTMLVideoElement,
    canvasEl: HTMLCanvasElement,
    onFrame: (data: {
      frame: GestureFrameResult;
      event: GestureEvent | null;
      isGrabbing: boolean;
      hasHand: boolean;
    }) => void,
    onError: (message: string) => void
  ): Promise<void> {
    if (this.isRunning) return;
    try {
      if (!navigator.mediaDevices?.getUserMedia) {
        onError('Camera API (getUserMedia) is not supported in this browser.');
        return;
      }

      await this.initialize();

      this.stream = await navigator.mediaDevices.getUserMedia({
        video: {
          width: { ideal: 640 },
          height: { ideal: 480 },
          facingMode: 'user',
        },
        audio: false,
      });

      videoEl.srcObject = this.stream;
      await videoEl.play();

      this.isRunning = true;
      this.stateMachine.reset();

      const loop = (now: number) => {
        if (!this.isRunning) return;
        const targetIntervalMs = this.lowPowerMode ? 125 : 42; // 8 FPS low power vs ~24 FPS active
        if (now - this.lastProcessTime >= targetIntervalMs && videoEl.readyState >= 2 && this.handLandmarker) {
          this.lastProcessTime = now;
          const result = this.handLandmarker.detectForVideo(videoEl, now);
          const ctx = canvasEl.getContext('2d');
          if (ctx) {
            if (canvasEl.width !== videoEl.videoWidth || canvasEl.height !== videoEl.videoHeight) {
              canvasEl.width = videoEl.videoWidth || 640;
              canvasEl.height = videoEl.videoHeight || 480;
            }
            ctx.clearRect(0, 0, canvasEl.width, canvasEl.height);
          }

          if (result.landmarks && result.landmarks.length > 0) {
            // Mirror X for natural front-facing camera interaction
            const mirrored: HandLandmark[] = result.landmarks[0].map((lm) => ({
              x: 1 - lm.x,
              y: lm.y,
              z: lm.z,
            }));

            const processed = this.stateMachine.processFrame(mirrored, Date.now());
            if (ctx) {
              this.drawHandOverlay(ctx, mirrored, canvasEl.width, canvasEl.height, processed.isGrabbing);
            }
            onFrame({ ...processed, hasHand: true });
          } else {
            onFrame({
              frame: {
                pose: 'none',
                confidence: 0,
                palmCenter: { x: 0.5, y: 0.5 },
                pinchDistance: 1,
                extendedFingers: 0,
                velocity: { vx: 0, vy: 0, speed: 0 },
              },
              event: null,
              isGrabbing: false,
              hasHand: false,
            });
          }
        }
        this.rafId = requestAnimationFrame(loop);
      };

      this.rafId = requestAnimationFrame(loop);
    } catch (err) {
      const msg =
        err instanceof Error
          ? err.message
          : 'Unable to access camera or load local MediaPipe HandLandmarker model.';
      onError(msg);
      this.stop();
    }
  }

  private drawHandOverlay(
    ctx: CanvasRenderingContext2D,
    landmarks: HandLandmark[],
    w: number,
    h: number,
    isGrabbing: boolean
  ): void {
    ctx.save();
    ctx.strokeStyle = isGrabbing ? '#38BDF8' : 'rgba(148, 163, 184, 0.75)';
    ctx.lineWidth = isGrabbing ? 2.5 : 1.75;

    for (const [a, b] of HAND_CONNECTIONS) {
      const p1 = landmarks[a];
      const p2 = landmarks[b];
      if (!p1 || !p2) continue;
      ctx.beginPath();
      ctx.moveTo(p1.x * w, p1.y * h);
      ctx.lineTo(p2.x * w, p2.y * h);
      ctx.stroke();
    }

    for (let i = 0; i < landmarks.length; i++) {
      const lm = landmarks[i];
      const isTip = i === 4 || i === 8 || i === 12 || i === 16 || i === 20;
      ctx.beginPath();
      ctx.arc(lm.x * w, lm.y * h, isTip ? 4.5 : 2.5, 0, Math.PI * 2);
      ctx.fillStyle = isGrabbing ? '#60A5FA' : isTip ? '#F8FAFC' : '#94A3B8';
      ctx.fill();
    }
    ctx.restore();
  }

  stop(): void {
    this.isRunning = false;
    if (this.rafId !== null) {
      cancelAnimationFrame(this.rafId);
      this.rafId = null;
    }
    if (this.stream) {
      for (const track of this.stream.getTracks()) {
        track.stop();
      }
      this.stream = null;
    }
  }
}
