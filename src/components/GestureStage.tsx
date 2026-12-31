import React, { useEffect, useRef, useState } from 'react';
import { Camera, CameraOff, Hand, Send, ShieldCheck } from 'lucide-react';
import type { DeviceIdentityDescriptor } from '../../shared/protocol/kshareProtocol.ts';
import type { GestureFrameResult } from '../lib/gestureClassifier.ts';
import { MediaPipeGestureRunner } from '../lib/mediaPipeGesture.ts';
import { formatBytes, PlatformIcon } from './Formatters.tsx';

interface GestureStageProps {
  selectedFiles: File[];
  peers: DeviceIdentityDescriptor[];
  selectedTargetIds: string[];
  lowPowerMode: boolean;
  onSelectSingleTarget: (deviceId: string) => void;
  onTriggerSend: (targetIds: string[], initiatedByGesture: boolean) => void;
}

export const GestureStage: React.FC<GestureStageProps> = ({
  selectedFiles,
  peers,
  selectedTargetIds,
  lowPowerMode,
  onSelectSingleTarget,
  onTriggerSend,
}) => {
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const runnerRef = useRef<MediaPipeGestureRunner | null>(null);

  const [cameraActive, setCameraActive] = useState(false);
  const [cameraError, setCameraError] = useState<string | null>(null);
  const [hasHand, setHasHand] = useState(false);
  const [isGrabbing, setIsGrabbing] = useState(false);
  const [frameInfo, setFrameInfo] = useState<GestureFrameResult | null>(null);
  const [lastGestureNotice, setLastGestureNotice] = useState<string>('Show open palm, then pinch or make a fist to grab selected files.');
  const [throwAnimationActive, setThrowAnimationActive] = useState(false);

  // Keep latest props in refs for requestAnimationFrame callback
  const selectedFilesRef = useRef(selectedFiles);
  selectedFilesRef.current = selectedFiles;
  const peersRef = useRef(peers);
  peersRef.current = peers;
  const selectedTargetIdsRef = useRef(selectedTargetIds);
  selectedTargetIdsRef.current = selectedTargetIds;
  const onTriggerSendRef = useRef(onTriggerSend);
  onTriggerSendRef.current = onTriggerSend;

  useEffect(() => {
    runnerRef.current?.setLowPowerMode(lowPowerMode);
  }, [lowPowerMode]);

  useEffect(() => {
    return () => {
      runnerRef.current?.stop();
    };
  }, []);

  const toggleCamera = async () => {
    if (cameraActive) {
      runnerRef.current?.stop();
      setCameraActive(false);
      setHasHand(false);
      setIsGrabbing(false);
      return;
    }

    if (!videoRef.current || !canvasRef.current) return;
    setCameraError(null);
    if (!runnerRef.current) {
      runnerRef.current = new MediaPipeGestureRunner();
    }
    runnerRef.current.setLowPowerMode(lowPowerMode);
    setCameraActive(true);

    await runnerRef.current.start(
      videoRef.current,
      canvasRef.current,
      ({ frame, event, isGrabbing: grabbing, hasHand: detected }) => {
        setHasHand(detected);
        setIsGrabbing(grabbing);
        setFrameInfo(frame);

        if (event?.type === 'grab-started') {
          setLastGestureNotice(
            selectedFilesRef.current.length > 0
              ? `Attached ${selectedFilesRef.current.length} item(s) to hand. Move towards target and open palm to release.`
              : 'Grab detected! Select files first to attach them.'
          );
        } else if (event?.type === 'throw-triggered' || event?.type === 'released') {
          const files = selectedFilesRef.current;
          const targets = selectedTargetIdsRef.current;
          const allPeers = peersRef.current;
          const resolvedTargets =
            targets.length > 0
              ? targets
              : allPeers.length > 0
                ? [allPeers[0].deviceId]
                : [];

          if (files.length > 0 && resolvedTargets.length > 0) {
            setThrowAnimationActive(true);
            setLastGestureNotice(
              `Gesture transfer initiated (${event.type === 'throw-triggered' ? 'throw motion' : 'open-palm release'}) to ${resolvedTargets.length} device(s).`
            );
            onTriggerSendRef.current(resolvedTargets, true);
            window.setTimeout(() => setThrowAnimationActive(false), 750);
          } else if (files.length === 0) {
            setLastGestureNotice('Release detected, but no files are queued.');
          } else {
            setLastGestureNotice('Release detected, but no target device is connected.');
          }
        }
      },
      (errMsg) => {
        setCameraError(errMsg);
        setCameraActive(false);
      }
    );
  };

  const totalSize = selectedFiles.reduce((sum, f) => sum + f.size, 0);

  return (
    <div className="rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-[#12151C] p-6">
      <div className="flex flex-wrap items-center justify-between gap-4 pb-5 border-b border-neutral-200 dark:border-neutral-800">
        <div>
          <h2 className="text-lg font-semibold tracking-tight text-neutral-900 dark:text-neutral-100">
            K-SHARE Gesture Engine
          </h2>
          <p className="text-sm text-neutral-500 dark:text-neutral-400 mt-0.5 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-500 shrink-0" />
            100% local MediaPipe hand tracking · Zero camera frames leave your device
          </p>
        </div>

        <button
          type="button"
          onClick={toggleCamera}
          className={`inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
            cameraActive
              ? 'bg-red-600 hover:bg-red-500 text-white'
              : 'bg-blue-600 hover:bg-blue-500 text-white'
          }`}
        >
          {cameraActive ? (
            <>
              <CameraOff className="w-4 h-4" />
              Stop Camera
            </>
          ) : (
            <>
              <Camera className="w-4 h-4" />
              Enable Gesture Camera
            </>
          )}
        </button>
      </div>

      <div className="mt-5 grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        {/* Camera + 21-point Skeleton Viewport */}
        <div className="lg:col-span-7 relative rounded-xl overflow-hidden bg-neutral-950 border border-neutral-800 min-h-[320px] flex items-center justify-center">
          <video
            ref={videoRef}
            playsInline
            muted
            className={`w-full h-full object-cover -scale-x-100 ${cameraActive ? 'block' : 'hidden'}`}
          />
          <canvas
            ref={canvasRef}
            className={`absolute inset-0 w-full h-full object-cover pointer-events-none ${cameraActive ? 'block' : 'hidden'}`}
          />

          {/* Attached Virtual File Card following hand palm cursor */}
          {cameraActive && isGrabbing && selectedFiles.length > 0 && frameInfo && (
            <div
              style={{
                transform: `translate(${(frameInfo.palmCenter.x - 0.5) * 260}px, ${(frameInfo.palmCenter.y - 0.5) * 180}px)`,
              }}
              className="pointer-events-none absolute z-20 px-4 py-3 rounded-xl bg-blue-600/90 text-white shadow-xl border border-sky-300/40 backdrop-blur-sm transition-transform duration-75"
            >
              <div className="text-xs font-semibold">
                {selectedFiles.length === 1
                  ? selectedFiles[0].name
                  : `${selectedFiles.length} files attached`}
              </div>
              <div className="text-[11px] font-mono text-sky-100 tabular-nums mt-0.5">
                {formatBytes(totalSize)} · Open palm to send
              </div>
            </div>
          )}

          {/* Throw fly-off animation */}
          {throwAnimationActive && (
            <div className="pointer-events-none absolute z-30 px-4 py-2 rounded-lg bg-emerald-600 text-white text-xs font-semibold animate-bounce">
              Dispatched via Gesture
            </div>
          )}

          {!cameraActive && (
            <div className="text-center p-8 max-w-sm">
              <div className="mx-auto w-12 h-12 rounded-xl bg-neutral-900 border border-neutral-800 flex items-center justify-center text-neutral-400 mb-3">
                <Hand className="w-6 h-6" />
              </div>
              <div className="text-sm font-medium text-neutral-200">
                Gesture Camera Standby
              </div>
              <p className="text-xs text-neutral-400 mt-1.5 leading-relaxed">
                Enable local camera tracking to grab files with a fist or pinch gesture and throw towards a connected device. Traditional tap & drag-and-drop remain active below.
              </p>
              {cameraError && (
                <p className="mt-3 text-xs text-red-400 bg-red-950/50 border border-red-900/60 rounded-lg p-2.5">
                  {cameraError}
                </p>
              )}
            </div>
          )}

          {/* Bottom live gesture readout overlay */}
          {cameraActive && (
            <div className="absolute inset-x-0 bottom-0 p-3 bg-gradient-to-t from-black/85 via-black/50 to-transparent flex items-center justify-between text-xs text-neutral-200">
              <span>
                Pose:{' '}
                <strong className="font-mono text-white">
                  {hasHand ? frameInfo?.pose || 'none' : 'no-hand'}
                </strong>
              </span>
              <span className="font-mono tabular-nums">
                Confidence: {hasHand && frameInfo ? `${Math.round(frameInfo.confidence * 100)}%` : '0%'}
              </span>
            </div>
          )}
        </div>

        {/* Target Device Calibration & Accessible Fallback */}
        <div className="lg:col-span-5 flex flex-col justify-between gap-4">
          <div className="rounded-xl border border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-[#0D1016] p-4 space-y-3">
            <div className="text-xs font-semibold text-neutral-700 dark:text-neutral-300">
              Target Device Calibrated Vector
            </div>
            <p className="text-xs text-neutral-500 dark:text-neutral-400 leading-relaxed">
              {lastGestureNotice}
            </p>

            <div className="space-y-2 pt-2">
              {peers.length === 0 ? (
                <div className="text-xs text-neutral-500 py-3">
                  Connect a peer device to calibrate spatial gesture targets.
                </div>
              ) : (
                peers.map((p) => {
                  const selected = selectedTargetIds.includes(p.deviceId);
                  return (
                    <button
                      key={p.deviceId}
                      type="button"
                      onClick={() => onSelectSingleTarget(p.deviceId)}
                      className={`w-full flex items-center justify-between p-3 rounded-lg border text-left transition-colors cursor-pointer ${
                        selected
                          ? 'border-blue-500 bg-blue-600/10 text-neutral-900 dark:text-white'
                          : 'border-neutral-200 dark:border-neutral-800 bg-white dark:bg-[#141820] text-neutral-700 dark:text-neutral-300'
                      }`}
                    >
                      <div className="flex items-center gap-2.5 min-w-0">
                        <PlatformIcon platform={p.platform} className="w-4 h-4 shrink-0" />
                        <span className="text-xs font-medium truncate">{p.deviceName}</span>
                      </div>
                      <span className="text-[11px] font-mono text-neutral-500 shrink-0">
                        {selected ? 'Active Target' : 'Select'}
                      </span>
                    </button>
                  );
                })
              )}
            </div>
          </div>

          {/* Accessible Fallback Action */}
          <button
            type="button"
            disabled={selectedFiles.length === 0 || (selectedTargetIds.length === 0 && peers.length === 0)}
            onClick={() => {
              const targets = selectedTargetIds.length > 0 ? selectedTargetIds : peers.slice(0, 1).map((p) => p.deviceId);
              onTriggerSend(targets, false);
            }}
            className="w-full inline-flex items-center justify-center gap-2 px-4 py-3 text-sm font-medium rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-40 disabled:cursor-not-allowed text-white transition-colors cursor-pointer"
          >
            <Send className="w-4 h-4" />
            Tap to Send ({selectedFiles.length} {selectedFiles.length === 1 ? 'file' : 'files'})
          </button>
        </div>
      </div>
    </div>
  );
};
