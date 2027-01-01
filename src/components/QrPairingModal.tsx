import React, { useEffect, useState } from 'react';
import { Check, Copy, Link2, QrCode, WifiOff, X } from 'lucide-react';
import QRCode from 'qrcode';
import type { DeviceIdentityDescriptor } from '../../shared/protocol/kshareProtocol.ts';

interface QrPairingModalProps {
  open: boolean;
  localDevice: DeviceIdentityDescriptor;
  onJoinRoom: (roomId: string) => void;
  onCreateDirectOffer?: () => Promise<{ offerId: string; token: string }>;
  onAcceptDirectOffer?: (offerToken: string) => Promise<string>;
  onCompleteDirectAnswer?: (offerId: string, answerToken: string) => Promise<void>;
  onClose: () => void;
}

export const QrPairingModal: React.FC<QrPairingModalProps> = ({
  open,
  localDevice,
  onJoinRoom,
  onCreateDirectOffer,
  onAcceptDirectOffer,
  onCompleteDirectAnswer,
  onClose,
}) => {
  const [tab, setTab] = useState<'room' | 'direct'>('room');
  const [qrDataUrl, setQrDataUrl] = useState<string>('');
  const [pairUrl, setPairUrl] = useState<string>('');
  const [copied, setCopied] = useState(false);
  const [manualRoom, setManualRoom] = useState(localDevice.roomId);
  const [error, setError] = useState<string | null>(null);

  // Serverless Direct WebRTC state
  const [directOfferId, setDirectOfferId] = useState<string | null>(null);
  const [directOfferToken, setDirectOfferToken] = useState('');
  const [directOfferQr, setDirectOfferQr] = useState('');
  const [incomingOfferInput, setIncomingOfferInput] = useState('');
  const [directAnswerToken, setDirectAnswerToken] = useState('');
  const [incomingAnswerInput, setIncomingAnswerInput] = useState('');
  const [directStatus, setDirectStatus] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setManualRoom(localDevice.roomId);
    setError(null);
    setDirectStatus(null);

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

  const copyText = async (value: string) => {
    if (!value) return;
    await navigator.clipboard.writeText(value);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  };

  const handleGenerateDirectOffer = async () => {
    if (!onCreateDirectOffer) return;
    setError(null);
    setDirectStatus(null);
    try {
      const res = await onCreateDirectOffer();
      setDirectOfferId(res.offerId);
      setDirectOfferToken(res.token);
      if (res.token.length < 2600) {
        const dataUrl = await QRCode.toDataURL(res.token, {
          width: 200,
          margin: 2,
          color: { dark: '#0F172A', light: '#FFFFFF' },
        });
        setDirectOfferQr(dataUrl);
      } else {
        setDirectOfferQr('');
      }
      setDirectStatus('Direct WebRTC Offer created. Copy it to the other device, then paste their Answer below.');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Unable to create Direct WebRTC offer');
    }
  };

  const handleAcceptDirectOffer = async () => {
    if (!onAcceptDirectOffer || !incomingOfferInput.trim()) return;
    setError(null);
    try {
      const answer = await onAcceptDirectOffer(incomingOfferInput.trim());
      setDirectAnswerToken(answer);
      setDirectStatus('Answer generated. Copy the Answer token back to the initiating device.');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Invalid Direct WebRTC offer token');
    }
  };

  const handleCompleteDirectAnswer = async () => {
    if (!onCompleteDirectAnswer || !directOfferId || !incomingAnswerInput.trim()) return;
    setError(null);
    try {
      await onCompleteDirectAnswer(directOfferId, incomingAnswerInput.trim());
      setDirectStatus('Direct offline WebRTC peer channel linked.');
      window.setTimeout(() => onClose(), 800);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Unable to complete Direct WebRTC handshake');
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Pair Device via QR Code"
    >
      <div className="w-full max-w-md max-h-[90vh] overflow-y-auto rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-[#12151C] p-6 shadow-2xl">
        <div className="flex items-center justify-between pb-4 border-b border-neutral-200 dark:border-neutral-800">
          <div className="flex items-center gap-2.5">
            <QrCode className="w-5 h-5 text-blue-500" />
            <h3 className="text-base font-semibold text-neutral-900 dark:text-neutral-100">
              Pair &amp; Connect Device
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

        {/* Mode Switch */}
        <div className="mt-4 grid grid-cols-2 gap-1 p-1 rounded-lg bg-neutral-100 dark:bg-[#0D1016]">
          <button
            type="button"
            onClick={() => setTab('room')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md cursor-pointer ${
              tab === 'room'
                ? 'bg-white dark:bg-[#181C24] text-neutral-900 dark:text-white shadow-sm'
                : 'text-neutral-500 hover:text-neutral-900 dark:hover:text-neutral-200'
            }`}
          >
            Room QR Pairing
          </button>
          <button
            type="button"
            onClick={() => setTab('direct')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md cursor-pointer flex items-center justify-center gap-1.5 ${
              tab === 'direct'
                ? 'bg-white dark:bg-[#181C24] text-neutral-900 dark:text-white shadow-sm'
                : 'text-neutral-500 hover:text-neutral-900 dark:hover:text-neutral-200'
            }`}
          >
            <WifiOff className="w-3.5 h-3.5" />
            Offline Direct P2P
          </button>
        </div>

        {error && <div className="mt-3 text-xs text-red-500">{error}</div>}
        {directStatus && <div className="mt-3 text-xs text-emerald-500">{directStatus}</div>}

        {tab === 'room' ? (
          <>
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
              ) : !error ? (
                <div className="w-48 h-48 rounded-xl bg-neutral-100 dark:bg-neutral-800 animate-pulse" />
              ) : null}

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
                    onClick={() => void copyText(pairUrl)}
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
          </>
        ) : (
          <div className="mt-4 space-y-4 text-left">
            <p className="text-xs text-neutral-500 dark:text-neutral-400 leading-relaxed">
              Establish a signed WebRTC peer connection over local Wi-Fi or hotspot without any signaling server.
            </p>

            {/* Step 1: Create Offer */}
            <div className="p-3.5 rounded-lg border border-neutral-200 dark:border-neutral-800 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold">1. Initiate Direct Link</span>
                <button
                  type="button"
                  onClick={() => void handleGenerateDirectOffer()}
                  className="px-3 py-1.5 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 text-white cursor-pointer"
                >
                  Create Offer Token
                </button>
              </div>
              {directOfferQr && (
                <div className="flex justify-center p-2 bg-white rounded-lg border border-neutral-200">
                  <img src={directOfferQr} alt="Direct WebRTC Offer QR" className="w-40 h-40" />
                </div>
              )}
              {directOfferToken && (
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    readOnly
                    value={directOfferToken}
                    aria-label="Direct offer token"
                    className="flex-1 px-2.5 py-1.5 text-[11px] font-mono rounded bg-neutral-100 dark:bg-[#0D1016] border border-neutral-200 dark:border-neutral-800"
                  />
                  <button
                    type="button"
                    onClick={() => void copyText(directOfferToken)}
                    className="px-2.5 py-1.5 text-xs rounded border border-neutral-200 dark:border-neutral-700 cursor-pointer"
                  >
                    Copy
                  </button>
                </div>
              )}
              {directOfferId && (
                <div className="pt-2 flex items-center gap-2">
                  <input
                    type="text"
                    value={incomingAnswerInput}
                    onChange={(e) => setIncomingAnswerInput(e.target.value)}
                    placeholder="Paste peer's Answer token here..."
                    className="flex-1 px-2.5 py-1.5 text-[11px] font-mono rounded bg-neutral-50 dark:bg-[#0D1016] border border-neutral-200 dark:border-neutral-700"
                  />
                  <button
                    type="button"
                    onClick={() => void handleCompleteDirectAnswer()}
                    className="px-3 py-1.5 text-xs font-medium rounded bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer"
                  >
                    Connect
                  </button>
                </div>
              )}
            </div>

            {/* Step 2: Accept Offer */}
            <div className="p-3.5 rounded-lg border border-neutral-200 dark:border-neutral-800 space-y-2">
              <div className="text-xs font-semibold">2. Join from Offer Token</div>
              <div className="flex items-center gap-2">
                <input
                  type="text"
                  value={incomingOfferInput}
                  onChange={(e) => setIncomingOfferInput(e.target.value)}
                  placeholder="Paste initiator's Offer token..."
                  className="flex-1 px-2.5 py-1.5 text-[11px] font-mono rounded bg-neutral-50 dark:bg-[#0D1016] border border-neutral-200 dark:border-neutral-700"
                />
                <button
                  type="button"
                  onClick={() => void handleAcceptDirectOffer()}
                  className="px-3 py-1.5 text-xs font-medium rounded border border-neutral-200 dark:border-neutral-700 hover:bg-neutral-100 dark:hover:bg-neutral-800 cursor-pointer"
                >
                  Generate Answer
                </button>
              </div>
              {directAnswerToken && (
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    readOnly
                    value={directAnswerToken}
                    aria-label="Direct answer token"
                    className="flex-1 px-2.5 py-1.5 text-[11px] font-mono rounded bg-neutral-100 dark:bg-[#0D1016] border border-neutral-200 dark:border-neutral-800"
                  />
                  <button
                    type="button"
                    onClick={() => void copyText(directAnswerToken)}
                    className="px-2.5 py-1.5 text-xs rounded border border-neutral-200 dark:border-neutral-700 cursor-pointer"
                  >
                    Copy Answer
                  </button>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
