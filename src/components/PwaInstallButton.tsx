import React, { useState } from 'react';
import { Check, Copy, Download, ExternalLink, Laptop, Smartphone, X } from 'lucide-react';
import { usePWAInstall } from '../lib/pwaShare.ts';

export const PwaInstallButton: React.FC<{ variant?: 'sidebar' | 'compact' }> = ({
  variant = 'sidebar',
}) => {
  const { isInstallable, isInstalled, isIOS, install } = usePWAInstall();
  const [showGuide, setShowGuide] = useState(false);
  const [copied, setCopied] = useState(false);

  // Hide once already running as an installed standalone PWA
  if (isInstalled) return null;

  const isInIframe =
    typeof window !== 'undefined' && window.self !== window.top;

  const handleClick = async () => {
    if (isInstallable) {
      const ok = await install();
      if (ok) return;
    }
    setShowGuide(true);
  };

  const copyAppUrl = async () => {
    try {
      await navigator.clipboard.writeText(window.location.href);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Ignore clipboard permission failure
    }
  };

  return (
    <>
      <button
        type="button"
        onClick={() => void handleClick()}
        className={
          variant === 'sidebar'
            ? 'w-full inline-flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium rounded-lg bg-blue-600/15 text-blue-600 dark:text-blue-400 hover:bg-blue-600/25 transition-colors cursor-pointer whitespace-nowrap'
            : 'inline-flex items-center gap-2 px-4 py-2.5 text-xs font-medium rounded-lg border border-blue-500/40 bg-blue-600/10 text-blue-600 dark:text-blue-400 hover:bg-blue-600/20 transition-colors whitespace-nowrap shrink-0 cursor-pointer'
        }
      >
        <Download className="w-4 h-4 shrink-0" />
        Install App
      </button>

      {showGuide && (
        <div
          className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-label="Install K-SHARE App"
        >
          <div className="w-full max-w-md rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-[#12151C] p-6 shadow-2xl space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-neutral-200 dark:border-neutral-800">
              <div className="flex items-center gap-2.5">
                <Download className="w-5 h-5 text-blue-500" />
                <h3 className="text-base font-semibold text-neutral-900 dark:text-neutral-100">
                  Install K-SHARE App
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

            <p className="text-xs text-neutral-600 dark:text-neutral-400 leading-relaxed">
              Installing K-SHARE adds it to your Home Screen or Desktop and registers it in your device&apos;s Share menu for sending documents, photos, and videos from any app.
            </p>

            {isInIframe && (
              <div className="p-3.5 rounded-xl bg-blue-600/10 border border-blue-500/30 space-y-2.5">
                <div className="text-xs font-medium text-neutral-900 dark:text-neutral-100">
                  Open in a standalone browser tab to trigger one-click install
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <a
                    href={window.location.href}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 text-white"
                  >
                    <ExternalLink className="w-3.5 h-3.5" />
                    Open Standalone Tab
                  </a>
                  <button
                    type="button"
                    onClick={() => void copyAppUrl()}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-neutral-300 dark:border-neutral-700 text-neutral-700 dark:text-neutral-200 cursor-pointer"
                  >
                    {copied ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                    {copied ? 'Copied URL' : 'Copy Link'}
                  </button>
                </div>
              </div>
            )}

            <div className="space-y-3 text-xs text-neutral-700 dark:text-neutral-300">
              {isIOS ? (
                <div className="p-3.5 rounded-lg bg-neutral-50 dark:bg-[#0D1016] border border-neutral-200 dark:border-neutral-800 space-y-1.5">
                  <div className="font-semibold flex items-center gap-2 text-neutral-900 dark:text-neutral-100">
                    <Smartphone className="w-4 h-4 text-blue-500" />
                    iPhone &amp; iPad (Safari)
                  </div>
                  <ol className="list-decimal list-inside space-y-1 text-neutral-600 dark:text-neutral-400">
                    <li>Tap the Safari <strong>Share</strong> button in the toolbar.</li>
                    <li>Scroll and tap <strong>Add to Home Screen</strong>.</li>
                  </ol>
                </div>
              ) : (
                <div className="p-3.5 rounded-lg bg-neutral-50 dark:bg-[#0D1016] border border-neutral-200 dark:border-neutral-800 space-y-1.5">
                  <div className="font-semibold flex items-center gap-2 text-neutral-900 dark:text-neutral-100">
                    <Laptop className="w-4 h-4 text-blue-500" />
                    Android, Windows, macOS &amp; Linux
                  </div>
                  <ol className="list-decimal list-inside space-y-1 text-neutral-600 dark:text-neutral-400">
                    <li>Open K-SHARE in Chrome or Edge outside embedded frames.</li>
                    <li>Click the <strong>Install K-SHARE</strong> icon in the address bar or browser menu (<strong>⋮ → Install app</strong>).</li>
                  </ol>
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
