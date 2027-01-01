import React, { useEffect, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  Laptop,
  QrCode,
  Smartphone,
  X,
} from 'lucide-react';
import QRCode from 'qrcode';
import { usePWAInstall } from '../lib/pwaShare.ts';

export const PwaInstallButton: React.FC<{ variant?: 'sidebar' | 'compact' | 'header' }> = ({
  variant = 'sidebar',
}) => {
  const { isInstallable, isInstalled, isIOS, install } = usePWAInstall();
  const [showGuide, setShowGuide] = useState(false);
  const [copied, setCopied] = useState(false);
  const [targetUrl, setTargetUrl] = useState<string>('');
  const [qrDataUrl, setQrDataUrl] = useState<string>('');

  const isInIframe =
    typeof window !== 'undefined' && window.self !== window.top;

  useEffect(() => {
    if (!showGuide) return;
    let cancelled = false;

    (async () => {
      let url = window.location.origin;
      const isLocalhost =
        window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1';
      if (isLocalhost) {
        try {
          const res = await fetch('/api/health');
          if (res.ok) {
            const data = (await res.json()) as { appUrl?: string };
            if (data.appUrl && /^https?:\/\//i.test(data.appUrl) && !data.appUrl.includes('MY_APP_URL')) {
              url = data.appUrl;
            }
          }
        } catch {
          // Fallback to window.location.origin
        }
      }

      try {
        const dataUrl = await QRCode.toDataURL(url, {
          width: 196,
          margin: 2,
          color: { dark: '#0F172A', light: '#FFFFFF' },
        });
        if (!cancelled) {
          setTargetUrl(url);
          setQrDataUrl(dataUrl);
        }
      } catch {
        if (!cancelled) setTargetUrl(url);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [showGuide]);

  const handleClick = async () => {
    if (isInstallable) {
      const ok = await install();
      if (ok) return;
    }
    setShowGuide(true);
  };

  const copyAppUrl = async () => {
    const urlToCopy = targetUrl || window.location.origin;
    try {
      await navigator.clipboard.writeText(urlToCopy);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Ignore clipboard permission failure
    }
  };

  if (isInstalled && variant === 'header') {
    return null;
  }

  return (
    <>
      {isInstalled ? (
        <button
          type="button"
          onClick={() => setShowGuide(true)}
          className={
            variant === 'sidebar'
              ? 'w-full inline-flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 cursor-pointer whitespace-nowrap'
              : 'inline-flex items-center gap-2 px-4 py-2.5 text-xs font-medium rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 cursor-pointer whitespace-nowrap shrink-0'
          }
        >
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          Installed · Phone QR
        </button>
      ) : (
        <button
          type="button"
          onClick={() => void handleClick()}
          className={
            variant === 'sidebar'
              ? 'w-full inline-flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 text-white transition-colors cursor-pointer whitespace-nowrap'
              : variant === 'header'
                ? 'inline-flex items-center gap-1.5 px-2.5 sm:px-3 py-2 text-xs font-medium rounded-lg border border-blue-500/50 bg-blue-600/15 text-blue-600 dark:text-blue-400 hover:bg-blue-600/25 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
                : 'inline-flex items-center gap-2 px-4 py-2.5 text-xs font-medium rounded-lg border border-blue-500/50 bg-blue-600/15 text-blue-600 dark:text-blue-400 hover:bg-blue-600/25 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
          }
        >
          <Download className="w-3.5 h-3.5 shrink-0" />
          {variant === 'header' ? (
            <>
              <span className="sm:hidden">Install</span>
              <span className="hidden sm:inline">Install App</span>
            </>
          ) : (
            <span>Install App</span>
          )}
        </button>
      )}

      {showGuide && (
        <div
          className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-label="Install K-SHARE on Phone or Desktop"
        >
          <div className="w-full max-w-md rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-[#12151C] p-6 shadow-2xl space-y-4 max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between pb-3 border-b border-neutral-200 dark:border-neutral-800">
              <div className="flex items-center gap-2.5">
                <QrCode className="w-5 h-5 text-blue-500" />
                <h3 className="text-base font-semibold text-neutral-900 dark:text-neutral-100">
                  Install K-SHARE on Your Phone
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setShowGuide(false)}
                aria-label="Close"
                className="p-1.5 rounded-lg text-neutral-500 hover:bg-neutral-100 dark:hover:bg-neutral-800 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {isInstallable && (
              <button
                type="button"
                onClick={async () => {
                  const ok = await install();
                  if (ok) setShowGuide(false);
                }}
                className="w-full inline-flex items-center justify-center gap-2 py-2.5 px-4 text-xs font-semibold rounded-lg bg-blue-600 hover:bg-blue-500 text-white cursor-pointer"
              >
                <Download className="w-4 h-4" />
                Install App on This Device Now
              </button>
            )}

            {/* Scannable Phone QR */}
            <div className="flex flex-col items-center text-center gap-3 p-4 rounded-xl bg-neutral-50 dark:bg-[#0D1016] border border-neutral-200 dark:border-neutral-800">
              {qrDataUrl ? (
                <div className="p-2.5 rounded-xl bg-white border border-neutral-200">
                  <img
                    src={qrDataUrl}
                    alt="Scan to open and install K-SHARE on your phone"
                    className="w-44 h-44 block"
                    referrerPolicy="no-referrer"
                  />
                </div>
              ) : (
                <div className="w-44 h-44 rounded-xl bg-neutral-200 dark:bg-neutral-800 animate-pulse" />
              )}

              <p className="text-xs text-neutral-600 dark:text-neutral-300 leading-relaxed">
                Scan this QR code with your phone camera to open K-SHARE directly in Chrome or Safari, then tap{' '}
                <strong>Install App</strong> (Android) or <strong>Share → Add to Home Screen</strong> (iPhone).
              </p>

              {targetUrl && (
                <div className="w-full px-2.5 py-1.5 rounded-md bg-white dark:bg-[#12151C] border border-neutral-200 dark:border-neutral-800 text-[11px] font-mono text-neutral-500 truncate">
                  {targetUrl}
                </div>
              )}

              <div className="w-full flex flex-wrap items-center justify-center gap-2 pt-1">
                {isInIframe && (
                  <a
                    href={targetUrl || window.location.origin}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 text-white"
                  >
                    <ExternalLink className="w-3.5 h-3.5" />
                    Open Standalone Tab
                  </a>
                )}
                <button
                  type="button"
                  onClick={() => void copyAppUrl()}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-neutral-300 dark:border-neutral-700 text-neutral-700 dark:text-neutral-200 cursor-pointer"
                >
                  {copied ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                  {copied ? 'Copied URL' : 'Copy Install Link'}
                </button>
              </div>
            </div>

            <div className="space-y-2.5 text-xs text-neutral-700 dark:text-neutral-300">
              {isIOS ? (
                <div className="p-3.5 rounded-lg bg-neutral-50 dark:bg-[#0D1016] border border-neutral-200 dark:border-neutral-800 space-y-1">
                  <div className="font-semibold flex items-center gap-2 text-neutral-900 dark:text-neutral-100">
                    <Smartphone className="w-4 h-4 text-blue-500" />
                    iPhone &amp; iPad (Safari)
                  </div>
                  <p className="text-neutral-600 dark:text-neutral-400">
                    Tap the Safari <strong>Share</strong> icon, then tap <strong>Add to Home Screen</strong>.
                  </p>
                </div>
              ) : (
                <div className="p-3.5 rounded-lg bg-neutral-50 dark:bg-[#0D1016] border border-neutral-200 dark:border-neutral-800 space-y-1.5">
                  <div className="font-semibold flex items-center gap-2 text-neutral-900 dark:text-neutral-100">
                    <Laptop className="w-4 h-4 text-blue-500" />
                    Android Chrome &amp; Desktop
                  </div>
                  <p className="text-neutral-600 dark:text-neutral-400">
                    Open the standalone tab in Chrome or Edge, then tap <strong>Install App</strong> or open the browser menu (<strong>⋮ → Install app</strong> or <strong>Add to Home screen</strong>).
                  </p>
                  {typeof window !== 'undefined' && window.location.hostname.startsWith('ais-dev-') && (
                    <p className="text-amber-600 dark:text-amber-400">
                      Note: Android&apos;s WebAPK installer cannot access private <span className="font-mono">ais-dev-</span> preview links behind Google login. If Android Chrome says the app cannot be installed here, open the published <strong>Shared App URL</strong> (<span className="font-mono">ais-pre-...</span>) or choose <strong>Add to Home screen → Create shortcut</strong>.
                    </p>
                  )}
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={() => setShowGuide(false)}
              className="w-full py-2.5 text-xs font-medium rounded-lg bg-neutral-900 dark:bg-neutral-800 text-white hover:opacity-90 cursor-pointer"
            >
              Close
            </button>
          </div>
        </div>
      )}
    </>
  );
};
