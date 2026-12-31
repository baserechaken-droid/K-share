import React, { useState } from 'react';
import { Check, Lock, QrCode, Radio, Send, ShieldAlert, Upload } from 'lucide-react';
import type { DeviceIdentityDescriptor } from '../../shared/protocol/kshareProtocol.ts';
import type { TrustedDeviceRecord } from '../lib/persistence.ts';
import { PlatformIcon } from './Formatters.tsx';

interface NearbyRadarProps {
  localDevice: DeviceIdentityDescriptor;
  peers: DeviceIdentityDescriptor[];
  trustedMap: Map<string, TrustedDeviceRecord>;
  selectedTargetIds: string[];
  onToggleTarget: (deviceId: string) => void;
  onDropFilesOnDevice: (deviceId: string, files: File[]) => void;
  onPairDevice: (deviceId: string) => void;
  onOpenQrModal: () => void;
}

export const NearbyRadar: React.FC<NearbyRadarProps> = ({
  localDevice,
  peers,
  trustedMap,
  selectedTargetIds,
  onToggleTarget,
  onDropFilesOnDevice,
  onPairDevice,
  onOpenQrModal,
}) => {
  const [dragHoverId, setDragHoverId] = useState<string | null>(null);

  return (
    <div className="rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-[#12151C] p-6">
      <div className="flex flex-wrap items-center justify-between gap-4 pb-5 border-b border-neutral-200 dark:border-neutral-800">
        <div>
          <h2 className="text-lg font-semibold tracking-tight text-neutral-900 dark:text-neutral-100">
            Nearby Device Radar
          </h2>
          <p className="text-sm text-neutral-500 dark:text-neutral-400 mt-0.5">
            Active room: <span className="font-mono text-neutral-700 dark:text-neutral-200">{localDevice.roomId}</span>
            <span className="mx-2" aria-hidden="true">·</span>
            Drop files onto a device or select targets to send
          </p>
        </div>

        <button
          type="button"
          onClick={onOpenQrModal}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 bg-neutral-50 dark:bg-[#181C24] text-neutral-800 dark:text-neutral-200 hover:bg-neutral-100 dark:hover:bg-neutral-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <QrCode className="w-4 h-4 text-blue-500" />
          Pair Another Device
        </button>
      </div>

      {/* Spatial Radar Canvas */}
      <div className="relative mt-6 min-h-[280px] rounded-xl bg-neutral-50 dark:bg-[#0D1016] border border-neutral-200/80 dark:border-neutral-800/80 p-6 flex flex-col items-center justify-center overflow-hidden">
        {/* Concentric calibrated signal rings */}
        <div
          className="pointer-events-none absolute inset-0 flex items-center justify-center"
          aria-hidden="true"
        >
          <div className="w-44 h-44 rounded-full border border-neutral-200/80 dark:border-neutral-800/90" />
          <div className="absolute w-76 h-76 rounded-full border border-neutral-200/60 dark:border-neutral-800/60" />
          <div className="absolute w-[28rem] h-[28rem] rounded-full border border-neutral-200/40 dark:border-neutral-800/35" />
        </div>

        {peers.length === 0 ? (
          <div className="relative z-10 text-center max-w-md py-6">
            <div className="mx-auto w-12 h-12 rounded-xl bg-blue-600/10 border border-blue-500/20 flex items-center justify-center text-blue-500 mb-4">
              <Radio className="w-6 h-6" />
            </div>
            <h3 className="text-base font-semibold text-neutral-900 dark:text-neutral-100">
              Listening for compatible devices
            </h3>
            <p className="text-sm text-neutral-500 dark:text-neutral-400 mt-1.5 leading-relaxed">
              No remote peers are currently connected in room{' '}
              <span className="font-mono text-neutral-700 dark:text-neutral-300">{localDevice.roomId}</span>.
              Open K-SHARE on another phone, laptop, or second browser tab using QR pairing to discover it live.
            </p>
            <div className="mt-5 flex items-center justify-center gap-3">
              <button
                type="button"
                onClick={onOpenQrModal}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <QrCode className="w-4 h-4" />
                Show Pairing QR Code
              </button>
              <button
                type="button"
                onClick={() => window.open(window.location.href, '_blank', 'noopener')}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 text-neutral-700 dark:text-neutral-200 hover:bg-neutral-100 dark:hover:bg-neutral-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                Open Second Local Tab
              </button>
            </div>
          </div>
        ) : (
          <div className="relative z-10 w-full grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
            {peers.map((peer) => {
              const trusted = trustedMap.get(peer.deviceId);
              const isTrusted = Boolean(trusted && !trusted.revoked);
              const isSelected = selectedTargetIds.includes(peer.deviceId);
              const isDragOver = dragHoverId === peer.deviceId;

              return (
                <div
                  key={peer.deviceId}
                  onDragOver={(e) => {
                    e.preventDefault();
                    setDragHoverId(peer.deviceId);
                  }}
                  onDragLeave={() => setDragHoverId(null)}
                  onDrop={(e) => {
                    e.preventDefault();
                    setDragHoverId(null);
                    const dropped = Array.from(e.dataTransfer.files || []);
                    if (dropped.length > 0) {
                      onDropFilesOnDevice(peer.deviceId, dropped);
                    }
                  }}
                  className={`rounded-xl p-4 border transition-colors ${
                    isDragOver
                      ? 'border-blue-500 bg-blue-500/10'
                      : isSelected
                        ? 'border-blue-500 bg-white dark:bg-[#161B24]'
                        : 'border-neutral-200 dark:border-neutral-800 bg-white dark:bg-[#141820] hover:border-neutral-300 dark:hover:border-neutral-700'
                  }`}
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex items-center gap-3 min-w-0">
                      <div
                        className={`w-10 h-10 rounded-lg flex items-center justify-center shrink-0 ${
                          isSelected
                            ? 'bg-blue-600 text-white'
                            : 'bg-neutral-100 dark:bg-neutral-800 text-neutral-700 dark:text-neutral-200'
                        }`}
                      >
                        <PlatformIcon platform={peer.platform} className="w-5 h-5" />
                      </div>
                      <div className="min-w-0">
                        <div className="text-sm font-semibold text-neutral-900 dark:text-neutral-100 truncate">
                          {peer.deviceName}
                        </div>
                        <div className="text-xs text-neutral-500 dark:text-neutral-400 truncate">
                          {peer.platform.toUpperCase()} · {peer.osVersion}
                        </div>
                      </div>
                    </div>

                    <button
                      type="button"
                      onClick={() => onToggleTarget(peer.deviceId)}
                      className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        isSelected
                          ? 'bg-blue-600 text-white'
                          : 'bg-neutral-100 dark:bg-neutral-800 text-neutral-700 dark:text-neutral-300 hover:bg-neutral-200 dark:hover:bg-neutral-700'
                      }`}
                    >
                      {isSelected ? (
                        <span className="inline-flex items-center gap-1">
                          <Check className="w-3.5 h-3.5" /> Selected
                        </span>
                      ) : (
                        'Select'
                      )}
                    </button>
                  </div>

                  <div className="mt-3 pt-3 border-t border-neutral-100 dark:border-neutral-800/80 flex items-center justify-between gap-2 text-xs">
                    <div className="flex items-center gap-1.5 text-neutral-600 dark:text-neutral-400 truncate">
                      {isTrusted ? (
                        <>
                          <Lock className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                          <span className="text-emerald-600 dark:text-emerald-400 font-medium">Trusted</span>
                        </>
                      ) : (
                        <>
                          <ShieldAlert className="w-3.5 h-3.5 text-amber-500 shrink-0" />
                          <span>Unpaired</span>
                        </>
                      )}
                      <span aria-hidden="true">·</span>
                      <span className="font-mono truncate">{peer.fingerprint.slice(0, 8)}</span>
                    </div>

                    {!isTrusted ? (
                      <button
                        type="button"
                        onClick={() => onPairDevice(peer.deviceId)}
                        className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        Pair Key
                      </button>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-neutral-500 dark:text-neutral-400 whitespace-nowrap shrink-0">
                        {isDragOver ? (
                          <>
                            <Upload className="w-3.5 h-3.5 text-blue-500" /> Drop to send
                          </>
                        ) : (
                          <>
                            <Send className="w-3 h-3" /> Drop ready
                          </>
                        )}
                      </span>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};
