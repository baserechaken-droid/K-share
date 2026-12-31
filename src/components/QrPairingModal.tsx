import React, { useEffect, useState } from 'react';
import { Check, Copy, Link2, QrCode, X } from 'lucide-react';
import QRCode from 'qrcode';
import type { DeviceIdentityDescriptor } from '../../shared/protocol/kshareProtocol.ts';

interface QrPairingModalProps {
  open: boolean;
  localDevice: DeviceIdentityDescriptor;
  onJoinRoom: (roomId: string) => void;
  onClose: () => void;
}

export const QrPairingModal: React.FC<QrPairingModalProps> = ({
  open,
  localDevice,
  onJoinRoom,
  onClose,
}) => {
  const [qrDataUrl, setQrDataUrl] = useState<string>('');
  const [pairUrl, setPairUrl] = useState<string>('');
  const [copied, setCopied] = useState(false);
  const [manualRoom, setManualRoom] = useState(localDevice.roomId);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setManualRoom(localDevice.roomId);
    setError(null);

    let cancelled = false;
    (async () => {
      try {
        const res = await fetch('/api/pairing/token', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            deviceId: localDevice.deviceId,
            deviceName: localDevice.deviceName,
            fingerprint: localDevice.fingerprint,
            roomId: localDevice.roomId,
          }),
        });
        if (!res.ok) throw new Error('Failed to issue pairing token');
        const data = (await res.json()) as { token: string };
        const url = `${window.location.origin}/?room=${encodeURIComponent(
          localDevice.roomId
        )}&pair=${encodeURIComponent(data.token)}`;
        const dataUrl = await QRCode.toDataURL(url, {
          width: 220,
          margin: 2,
          color: { dark: '#0F172A', light: '#FFFFFF' },
        });
        if (!cancelled) {
          setPairUrl(url);
          setQrDataUrl(dataUrl);
        }
      } catch (e) {
        if (!cancelled) {
          setError(e instanceof Error ? e.message : 'Unable to generate QR pairing code');
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [open, localDevice.deviceId, localDevice.deviceName, localDevice.fingerprint, localDevice.roomId]);

  if (!open) return null;

  const copyLink = async () => {
    if (!pairUrl) return;
    await navigator.clipboard.writeText(pairUrl);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Pair Device via QR Code"
    >
      <div className="w-full max-w-md rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-[#12151C] p-6 shadow-2xl">
        <div className="flex items-center justify-between pb-4 border-b border-neutral-200 dark:border-neutral-800">
          <div className="flex items-center gap-2.5">
            <QrCode className="w-5 h-5 text-blue-500" />
            <h3 className="text-base font-semibold text-neutral-900 dark:text-neutral-100">
              Pair & Connect Device
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="p-1.5 rounded-lg text-neutral-500 hover:bg-neutral-100 dark:hover:bg-neutral-800 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="mt-5 flex flex-col items-center text-center">
          {qrDataUrl ? (
            <div className="p-3 rounded-xl bg-white border border-neutral-200">
              <img
                src={qrDataUrl}
                alt="K-SHARE QR Pairing Code"
                className="w-48 h-48 block"
                referrerPolicy="no-referrer"
              />
            </div>
          ) : error ? (
            <div className="text-xs text-red-500 py-8">{error}</div>
          ) : (
            <div className="w-48 h-48 rounded-xl bg-neutral-100 dark:bg-neutral-800 animate-pulse" />
          )}

          <p className="text-xs text-neutral-500 dark:text-neutral-400 mt-3 leading-relaxed">
            Scan with another phone or copy the pairing link into another desktop browser. Both devices will verify cryptographic fingerprints before trusting.
          </p>

          {pairUrl && (
            <div className="mt-4 w-full flex items-center gap-2">
              <div className="flex-1 min-w-0 px-3 py-2 rounded-lg bg-neutral-100 dark:bg-[#0D1016] border border-neutral-200 dark:border-neutral-800 text-xs font-mono text-neutral-600 dark:text-neutral-300 truncate text-left">
                {pairUrl}
              </div>
              <button
                type="button"
                onClick={copyLink}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 text-white whitespace-nowrap shrink-0 cursor-pointer"
              >
                {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? 'Copied' : 'Copy'}
              </button>
            </div>
          )}
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (manualRoom.trim()) {
              onJoinRoom(manualRoom.trim());
              onClose();
            }
          }}
          className="mt-6 pt-5 border-t border-neutral-200 dark:border-neutral-800"
        >
          <label
            htmlFor="kshare-room-input"
            className="block text-xs font-medium text-neutral-700 dark:text-neutral-300 mb-2"
          >
            Or join a specific discovery room manually
          </label>
          <div className="flex items-center gap-2">
            <input
              id="kshare-room-input"
              type="text"
              value={manualRoom}
              onChange={(e) => setManualRoom(e.target.value)}
              placeholder="e.g., studio-lan"
              className="flex-1 px-3 py-2 text-xs font-mono rounded-lg bg-neutral-50 dark:bg-[#0D1016] border border-neutral-200 dark:border-neutral-700 text-neutral-900 dark:text-neutral-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
            <button
              type="submit"
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 text-neutral-800 dark:text-neutral-200 hover:bg-neutral-100 dark:hover:bg-neutral-800 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Link2 className="w-3.5 h-3.5" />
              Switch Room
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
