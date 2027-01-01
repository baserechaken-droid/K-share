import { useEffect, useState } from 'react';
import { registerSW } from 'virtual:pwa-register';

interface BeforeInstallPromptEvent extends Event {
  prompt: () => Promise<void>;
  userChoice: Promise<{ outcome: 'accepted' | 'dismissed'; platform: string }>;
}

const SHARED_DB_NAME = 'kshare_shared_inbox_v1';
const SHARED_STORE = 'pendingShares';

export function initPwaServiceWorker(): void {
  if (typeof window !== 'undefined' && 'serviceWorker' in navigator) {
    registerSW({
      immediate: true,
      onRegisterError(err) {
        console.warn('[K-SHARE PWA] Service worker registration failed:', err);
      },
    });
  }
}

export function usePWAInstall() {
  const [deferredPrompt, setDeferredPrompt] = useState<BeforeInstallPromptEvent | null>(null);
  const [isInstalled, setIsInstalled] = useState(false);
  const [isIOS, setIsIOS] = useState(false);

  useEffect(() => {
    const isStandalone =
      window.matchMedia('(display-mode: standalone)').matches ||
      (window.navigator as unknown as { standalone?: boolean }).standalone === true;
    setIsInstalled(isStandalone);

    const ua = window.navigator.userAgent.toLowerCase();
    setIsIOS(/iphone|ipad|ipod/.test(ua));

    const onBeforeInstall = (e: Event) => {
      e.preventDefault();
      setDeferredPrompt(e as BeforeInstallPromptEvent);
    };
    const onInstalled = () => {
      setIsInstalled(true);
      setDeferredPrompt(null);
    };

    window.addEventListener('beforeinstallprompt', onBeforeInstall);
    window.addEventListener('appinstalled', onInstalled);
    return () => {
      window.removeEventListener('beforeinstallprompt', onBeforeInstall);
      window.removeEventListener('appinstalled', onInstalled);
    };
  }, []);

  const install = async (): Promise<boolean> => {
    if (!deferredPrompt) return false;
    await deferredPrompt.prompt();
    const { outcome } = await deferredPrompt.userChoice;
    if (outcome === 'accepted') {
      setIsInstalled(true);
      setDeferredPrompt(null);
      return true;
    }
    return false;
  };

  return {
    isInstallable: Boolean(deferredPrompt),
    isInstalled,
    isIOS,
    install,
  };
}

export interface IncomingSharedPayload {
  files: File[];
  textItems: string[];
}

/**
 * Reads & clears any files or links shared into K-SHARE via the OS Share Sheet
 * (handled by public/share-target-sw.js).
 */
export async function consumePendingSystemShares(): Promise<IncomingSharedPayload> {
  if (typeof indexedDB === 'undefined') return { files: [], textItems: [] };
  return new Promise((resolve) => {
    const req = indexedDB.open(SHARED_DB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(SHARED_STORE)) {
        db.createObjectStore(SHARED_STORE, { keyPath: 'id' });
      }
    };
    req.onerror = () => resolve({ files: [], textItems: [] });
    req.onsuccess = () => {
      const db = req.result;
      const tx = db.transaction(SHARED_STORE, 'readwrite');
      const store = tx.objectStore(SHARED_STORE);
      const getAll = store.getAll();
      getAll.onsuccess = () => {
        const records = (getAll.result || []) as Array<{
          id: string;
          title?: string;
          text?: string;
          url?: string;
          files?: Array<{ name: string; type: string; lastModified: number; buffer: ArrayBuffer }>;
        }>;
        const files: File[] = [];
        const textItems: string[] = [];

        for (const rec of records) {
          if (rec.files) {
            for (const f of rec.files) {
              files.push(
                new File([f.buffer], f.name, {
                  type: f.type,
                  lastModified: f.lastModified,
                })
              );
            }
          }
          const combined = [rec.title, rec.text, rec.url].filter(Boolean).join(' — ').trim();
          if (combined) textItems.push(combined);
          store.delete(rec.id);
        }
        resolve({ files, textItems });
      };
      getAll.onerror = () => resolve({ files: [], textItems: [] });
    };
  });
}

/**
 * Invokes the native OS Share Sheet (Web Share API Level 2) so users can send
 * queued or received files directly to any other installed app on Android, iOS, macOS, or Windows.
 */
export async function shareOutViaSystemSheet(
  files: File[],
  title = 'Shared via K-SHARE',
  text?: string
): Promise<{ ok: boolean; reason?: string }> {
  if (typeof navigator === 'undefined' || typeof navigator.share !== 'function') {
    return {
      ok: false,
      reason: 'System Share Sheet is unavailable in this browser; use QR Link or K-SHARE Direct instead.',
    };
  }
  try {
    if (files.length > 0 && typeof navigator.canShare === 'function' && navigator.canShare({ files })) {
      await navigator.share({ files, title, text });
      return { ok: true };
    }
    if (text || title) {
      await navigator.share({ title, text, url: window.location.href });
      return { ok: true };
    }
    return {
      ok: false,
      reason: 'This browser cannot share raw file objects to external apps; download or use QR pairing instead.',
    };
  } catch (err) {
    if (err instanceof Error && err.name === 'AbortError') {
      return { ok: false };
    }
    return {
      ok: false,
      reason: err instanceof Error ? err.message : 'Unable to open system Share Sheet.',
    };
  }
}
