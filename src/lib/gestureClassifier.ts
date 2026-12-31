/**
 * K-SHARE Gesture Recognition & Debouncing Engine
 * Processes 21-point normalized 3D hand landmarks (MediaPipe HandLandmarker schema)
 * completely locally with confidence scoring, hysteresis debouncing, throw-vector
 * calculation, and false-positive rejection.
 */

export interface HandLandmark {
  x: number;
  y: number;
  z: number;
}

export type GesturePose = 'none' | 'open-palm' | 'pinch' | 'grab-fist' | 'pointing';

export interface GestureFrameResult {
  pose: GesturePose;
  confidence: number;
  palmCenter: { x: number; y: number };
  pinchDistance: number;
  extendedFingers: number;
  velocity: { vx: number; vy: number; speed: number };
}

export interface GestureEvent {
  type: 'grab-started' | 'holding' | 'released' | 'throw-triggered';
  pose: GesturePose;
  confidence: number;
  cursor: { x: number; y: number };
  throwDirectionAngleDeg?: number;
  throwSpeed?: number;
}

function dist2D(a: HandLandmark, b: HandLandmark): number {
  return Math.hypot(a.x - b.x, a.y - b.y);
}

/**
 * Evaluates a single frame of 21 MediaPipe hand landmarks into a normalized pose & confidence.
 * Landmark indices:
 * 0: wrist, 4: thumb tip, 5: index MCP, 8: index tip, 9: middle MCP, 12: middle tip,
 * 13: ring MCP, 16: ring tip, 17: pinky MCP, 20: pinky tip
 */
export function classifyHandLandmarks(
  landmarks: HandLandmark[],
  prevPalm?: { x: number; y: number; timestamp: number },
  timestamp = Date.now()
): GestureFrameResult {
  if (!landmarks || landmarks.length < 21) {
    return {
      pose: 'none',
      confidence: 0,
      palmCenter: { x: 0.5, y: 0.5 },
      pinchDistance: 1,
      extendedFingers: 0,
      velocity: { vx: 0, vy: 0, speed: 0 },
    };
  }

  const wrist = landmarks[0];
  const thumbTip = landmarks[4];
  const indexMcp = landmarks[5];
  const indexPip = landmarks[6];
  const indexTip = landmarks[8];
  const middleMcp = landmarks[9];
  const middlePip = landmarks[10];
  const middleTip = landmarks[12];
  const ringMcp = landmarks[13];
  const ringPip = landmarks[14];
  const ringTip = landmarks[16];
  const pinkyMcp = landmarks[17];
  const pinkyPip = landmarks[18];
  const pinkyTip = landmarks[20];

  // Scale-invariant reference: palm size from wrist to middle MCP
  const palmScale = Math.max(dist2D(wrist, middleMcp), 0.04);

  const palmCenter = {
    x: (wrist.x + indexMcp.x + middleMcp.x + ringMcp.x + pinkyMcp.x) / 5,
    y: (wrist.y + indexMcp.y + middleMcp.y + ringMcp.y + pinkyMcp.y) / 5,
  };

  let velocity = { vx: 0, vy: 0, speed: 0 };
  if (prevPalm && timestamp > prevPalm.timestamp) {
    const dt = Math.max((timestamp - prevPalm.timestamp) / 1000, 0.008);
    const vx = (palmCenter.x - prevPalm.x) / dt;
    const vy = (palmCenter.y - prevPalm.y) / dt;
    velocity = { vx, vy, speed: Math.hypot(vx, vy) };
  }

  const isExtended = (tip: HandLandmark, pip: HandLandmark, mcp: HandLandmark) => {
    const tipDist = dist2D(wrist, tip);
    const pipDist = dist2D(wrist, pip);
    const mcpDist = dist2D(wrist, mcp);
    return tipDist > pipDist * 1.08 && tipDist > mcpDist * 1.25;
  };

  const indexExt = isExtended(indexTip, indexPip, indexMcp);
  const middleExt = isExtended(middleTip, middlePip, middleMcp);
  const ringExt = isExtended(ringTip, ringPip, ringMcp);
  const pinkyExt = isExtended(pinkyTip, pinkyPip, pinkyMcp);
  const thumbExt = dist2D(thumbTip, pinkyMcp) > palmScale * 1.05;

  const extendedFingers =
    (indexExt ? 1 : 0) +
    (middleExt ? 1 : 0) +
    (ringExt ? 1 : 0) +
    (pinkyExt ? 1 : 0) +
    (thumbExt ? 1 : 0);

  const pinchDistance = dist2D(thumbTip, indexTip) / palmScale;

  // Determine pose + confidence
  let pose: GesturePose = 'none';
  let confidence = 0;

  if (pinchDistance < 0.38 && (middleExt || ringExt)) {
    pose = 'pinch';
    confidence = Math.min(0.99, Math.max(0.65, 1 - pinchDistance / 0.5));
  } else if (!indexExt && !middleExt && !ringExt && !pinkyExt) {
    const avgCurl =
      (dist2D(wrist, indexTip) +
        dist2D(wrist, middleTip) +
        dist2D(wrist, ringTip) +
        dist2D(wrist, pinkyTip)) /
      (4 * palmScale);
    if (avgCurl < 1.38) {
      pose = 'grab-fist';
      confidence = Math.min(0.98, Math.max(0.62, 1.5 - avgCurl * 0.4));
    }
  } else if (indexExt && middleExt && ringExt && pinkyExt) {
    pose = 'open-palm';
    confidence = thumbExt ? 0.96 : 0.86;
  } else if (indexExt && !middleExt && !ringExt && !pinkyExt) {
    pose = 'pointing';
    confidence = 0.84;
  }

  return {
    pose,
    confidence,
    palmCenter,
    pinchDistance,
    extendedFingers,
    velocity,
  };
}

/**
 * Stateful Gesture Debouncer & Grab-and-Throw State Machine
 * Prevents false positives by requiring consecutive high-confidence frames
 * before latching a grab and requiring intentional release or directional throw.
 */
export class GestureInteractionStateMachine {
  private isGrabbing = false;
  private grabHoldFrames = 0;
  private releaseFrames = 0;
  private lastThrowTime = 0;
  private prevPalm?: { x: number; y: number; timestamp: number };

  private readonly minConfidence: number;
  private readonly grabLatchFrames: number;
  private readonly releaseLatchFrames: number;
  private readonly cooldownMs: number;
  private readonly throwVelocityThreshold: number;

  constructor(options?: {
    minConfidence?: number;
    grabLatchFrames?: number;
    releaseLatchFrames?: number;
    cooldownMs?: number;
    throwVelocityThreshold?: number;
  }) {
    this.minConfidence = options?.minConfidence ?? 0.72;
    this.grabLatchFrames = options?.grabLatchFrames ?? 4;
    this.releaseLatchFrames = options?.releaseLatchFrames ?? 3;
    this.cooldownMs = options?.cooldownMs ?? 1200;
    this.throwVelocityThreshold = options?.throwVelocityThreshold ?? 0.45;
  }

  reset(): void {
    this.isGrabbing = false;
    this.grabHoldFrames = 0;
    this.releaseFrames = 0;
    this.prevPalm = undefined;
  }

  processFrame(landmarks: HandLandmark[], timestamp = Date.now()): {
    frame: GestureFrameResult;
    event: GestureEvent | null;
    isGrabbing: boolean;
  } {
    const frame = classifyHandLandmarks(landmarks, this.prevPalm, timestamp);
    this.prevPalm = { x: frame.palmCenter.x, y: frame.palmCenter.y, timestamp };

    if (frame.pose === 'none' || frame.confidence < this.minConfidence) {
      // Decay grab hold slightly on dropped frame without instantly losing lock
      this.grabHoldFrames = Math.max(0, this.grabHoldFrames - 1);
      return { frame, event: null, isGrabbing: this.isGrabbing };
    }

    const isGrabPose = frame.pose === 'grab-fist' || frame.pose === 'pinch';
    const isReleasePose = frame.pose === 'open-palm';
    let event: GestureEvent | null = null;

    if (!this.isGrabbing) {
      if (isGrabPose && timestamp - this.lastThrowTime >= this.cooldownMs) {
        this.grabHoldFrames += 1;
        if (this.grabHoldFrames >= this.grabLatchFrames) {
          this.isGrabbing = true;
          this.releaseFrames = 0;
          event = {
            type: 'grab-started',
            pose: frame.pose,
            confidence: frame.confidence,
            cursor: frame.palmCenter,
          };
        }
      } else {
        this.grabHoldFrames = 0;
      }
    } else {
      if (isReleasePose) {
        this.releaseFrames += 1;
        if (this.releaseFrames >= this.releaseLatchFrames) {
          this.isGrabbing = false;
          this.grabHoldFrames = 0;
          this.releaseFrames = 0;
          this.lastThrowTime = timestamp;

          if (frame.velocity.speed >= this.throwVelocityThreshold) {
            const angle = (Math.atan2(frame.velocity.vy, frame.velocity.vx) * 180) / Math.PI;
            event = {
              type: 'throw-triggered',
              pose: frame.pose,
              confidence: frame.confidence,
              cursor: frame.palmCenter,
              throwDirectionAngleDeg: angle,
              throwSpeed: frame.velocity.speed,
            };
          } else {
            event = {
              type: 'released',
              pose: frame.pose,
              confidence: frame.confidence,
              cursor: frame.palmCenter,
            };
          }
        }
      } else {
        this.releaseFrames = 0;
        event = {
          type: 'holding',
          pose: frame.pose,
          confidence: frame.confidence,
          cursor: frame.palmCenter,
        };
      }
    }

    return { frame, event, isGrabbing: this.isGrabbing };
  }
}
