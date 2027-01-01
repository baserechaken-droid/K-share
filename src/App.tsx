/**
 * K-SHARE Universal Wireless File Transfer Workspace
 * Local-first React UI orchestrating discovery, gesture engine, chunked transfers,
 * universal clipboard sync, trusted-device management, and privacy dashboard.
 */

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { zipSync } from 'fflate';
import {
  AlertTriangle,
  Archive,
  Check,
  CheckCircle2,
  Clipboard,
  Copy,
  Download,
  Eye,
  File as FileIcon,
  FolderOpen,
  Hand,
  History,
  Home,
  Inbox,
  Laptop,
  Lock,
  Menu,
  Moon,
  Plus,
  QrCode,
  Send,
  Settings,
  Share2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Sun,
  Trash2,
  Upload,
  Wifi,
  WifiOff,
  X,
} from 'lucide-react';
import {
  DEFAULT_CHUNK_SIZE_BYTES,
  KSHARE_PROTOCOL_VERSION,
  type AcceptanceMode,
  type DeviceIdentityDescriptor,
  type ProtocolErrorPayload,
  type VisibilityMode,
} from '../shared/protocol/kshareProtocol.ts';
import {
  arrayBufferToBase64,
  generateDeviceIdentityKeys,
  inspectClipboardSensitivity,
  rotateDeviceIdentityKeys,
  type StoredDeviceKeyPair,
} from './lib/cryptoEngine.ts';
import {
  clearClipboardHistory,
  deleteReceivedFile,
  getClipboardHistory,
  getReceivedFiles,
  getTransferHistory,
  getTrustedDevices,
  loadDeviceKeyPair,
  loadSettings,
  removeTrustedDevice,
  saveClipboardItem,
  saveDeviceKeyPair,
  saveSettings,
  upsertTrustedDevice,
  type LocalClipboardItem,
  type LocalSettingsRecord,
  type ReceivedFileRecord,
  type TransferHistoryRecord,
  type TrustedDeviceRecord,
} from './lib/persistence.ts';
import {
  detectBrowserPlatform,
  KShareTransferEngine,
  type ActiveTransferSession,
  type IncomingPairingPrompt,
  type IncomingTransferRequest,
} from './lib/transferEngine.ts';
import { FilePreviewModal } from './components/FilePreviewModal.tsx';
import {
  formatBytes,
  formatRelativeTime,
  formatTransportLabel,
  KShareLogo,
  PlatformIcon,
} from './components/Formatters.tsx';
import { GestureStage } from './components/GestureStage.tsx';
import { MixedQueueList } from './components/MixedQueueList.tsx';
import { NearbyRadar } from './components/NearbyRadar.tsx';
import { PwaInstallButton } from './components/PwaInstallButton.tsx';
import { QrPairingModal } from './components/QrPairingModal.tsx';
import { TransferRow } from './components/TransferRow.tsx';
import { consumePendingSystemShares, shareOutViaSystemSheet } from './lib/pwaShare.ts';

type NavSection =
  | 'home'
  | 'send'
  | 'receive'
  | 'devices'
  | 'transfers'
  | 'clipboard'
  | 'history'
  | 'settings';

const NAV_ITEMS: Array<{ id: NavSection; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'home', label: 'Home', icon: Home },
  { id: 'send', label: 'Send', icon: Send },
  { id: 'receive', label: 'Receive', icon: Inbox },
  { id: 'devices', label: 'Devices', icon: Laptop },
  { id: 'transfers', label: 'Transfers', icon: Sliders },
  { id: 'clipboard', label: 'Clipboard', icon: Clipboard },
  { id: 'history', label: 'History', icon: History },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export default function App() {
  const [activeNav, setActiveNav] = useState<NavSection>('home');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  // Identity, Settings, Engine State
  const [keys, setKeys] = useState<StoredDeviceKeyPair | null>(null);
  const [settings, setSettings] = useState<LocalSettingsRecord>({
    id: 'user-settings',
    deviceName: `${detectBrowserPlatform().osVersion} Node`,
    roomId: 'kshare-local-mesh',
    visibility: 'everyone',
    acceptanceMode: 'always-ask',
    theme: 'dark',
    lowPowerMode: false,
    gestureEnabled: true,
    clipboardSyncEnabled: true,
    autoDeleteClipboardMinutes: 30,
    chunkSizeBytes: DEFAULT_CHUNK_SIZE_BYTES,
  });

  const engineRef = useRef<KShareTransferEngine | null>(null);
  const [relayConnected, setRelayConnected] = useState(false);
  const [peers, setPeers] = useState<DeviceIdentityDescriptor[]>([]);
  const [trustedDevices, setTrustedDevices] = useState<TrustedDeviceRecord[]>([]);
  const [activeTransfers, setActiveTransfers] = useState<ActiveTransferSession[]>([]);
  const [receivedFiles, setReceivedFiles] = useState<ReceivedFileRecord[]>([]);
  const [transferHistory, setTransferHistory] = useState<TransferHistoryRecord[]>([]);
  const [clipboardItems, setClipboardItems] = useState<LocalClipboardItem[]>([]);

  // Selection & Send Queue
  const [selectedFiles, setSelectedFiles] = useState<File[]>([]);
  const [selectedTargetIds, setSelectedTargetIds] = useState<string[]>([]);
  const [encryptE2EE, setEncryptE2EE] = useState(true);
  const [gesturePanelOpen, setGesturePanelOpen] = useState(false);

  // Modals & Notifications
  const [qrModalOpen, setQrModalOpen] = useState(false);
  const [incomingOffer, setIncomingOffer] = useState<IncomingTransferRequest | null>(null);
  const [conflictPolicy, setConflictPolicy] = useState<'replace' | 'rename' | 'skip'>('rename');
  const [pairingPrompt, setPairingPrompt] = useState<IncomingPairingPrompt | null>(null);
  const [previewFile, setPreviewFile] = useState<{
    name: string;
    mimeType: string;
    size: number;
    sha256?: string;
    blob: Blob;
  } | null>(null);
  const [bannerError, setBannerError] = useState<string | null>(null);

  // Clipboard UI state
  const [clipInput, setClipInput] = useState('');
  const [clipImageBase64, setClipImageBase64] = useState<string | null>(null);
  const [sensitiveWarning, setSensitiveWarning] = useState<string[] | null>(null);
  const [clipboardSearch, setClipboardSearch] = useState('');
  const clipImageInputRef = useRef<HTMLInputElement | null>(null);

  // Receive & History search/filter
  const [receiveSearch, setReceiveSearch] = useState('');
  const [historyFilter, setHistoryFilter] = useState<'all' | 'send' | 'receive'>('all');

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const folderInputRef = useRef<HTMLInputElement | null>(null);

  const trustedMap = useMemo(() => {
    const m = new Map<string, TrustedDeviceRecord>();
    for (const d of trustedDevices) m.set(d.deviceId, d);
    return m;
  }, [trustedDevices]);

  // Apply theme to <html>
  useEffect(() => {
    const root = document.documentElement;
    if (settings.theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  }, [settings.theme]);

  // Initialize local cryptographic keys, IndexedDB state, URL pairing params, and Transfer Engine
  useEffect(() => {
    let mounted = true;

    (async () => {
      let storedKeys = await loadDeviceKeyPair();
      if (!storedKeys) {
        storedKeys = await generateDeviceIdentityKeys();
        await saveDeviceKeyPair(storedKeys);
      }

      let tabId = sessionStorage.getItem('kshare_tab_id');
      if (!tabId) {
        tabId = crypto.randomUUID().slice(0, 4);
        sessionStorage.setItem('kshare_tab_id', tabId);
      }
      const sessionKeys: StoredDeviceKeyPair = {
        ...storedKeys,
        deviceId: `${storedKeys.deviceId}-${tabId}`,
      };

      const savedSettings = await loadSettings();
      let initialSettings: LocalSettingsRecord = savedSettings || {
        id: 'user-settings',
        deviceName: `${detectBrowserPlatform().osVersion} (${tabId})`,
        roomId: 'kshare-local-mesh',
        visibility: 'everyone',
        acceptanceMode: 'always-ask',
        theme: 'dark',
        lowPowerMode: false,
        gestureEnabled: true,
        clipboardSyncEnabled: true,
        autoDeleteClipboardMinutes: 30,
        chunkSizeBytes: DEFAULT_CHUNK_SIZE_BYTES,
      };

      // Check URL query for QR pairing room / token / custom LAN coordinator
      const params = new URLSearchParams(window.location.search);
      const urlRoom = params.get('room');
      const urlCoordinator = params.get('coordinator');
      const pairToken = params.get('pair');
      if (urlRoom) {
        initialSettings = { ...initialSettings, roomId: urlRoom };
      }
      if (urlCoordinator && /^wss?:\/\//i.test(urlCoordinator)) {
        initialSettings = { ...initialSettings, customCoordinatorUrl: urlCoordinator };
      }

      const [td, recFiles, hist, clips] = await Promise.all([
        getTrustedDevices(),
        getReceivedFiles(),
        getTransferHistory(),
        getClipboardHistory(),
      ]);

      if (!mounted) return;
      setKeys(sessionKeys);
      setSettings(initialSettings);
      await saveSettings(initialSettings);
      setTrustedDevices(td);
      setReceivedFiles(recFiles);
      setTransferHistory(hist);
      setClipboardItems(clips);

      const { platform, osVersion } = detectBrowserPlatform();
      const engine = new KShareTransferEngine(
        sessionKeys,
        {
          deviceName: initialSettings.deviceName,
          platform,
          osVersion,
          capabilities: [
            'file-transfer',
            'folder-transfer',
            'chunk-resume',
            'webrtc-p2p',
            'ws-relay',
            'e2ee-aes-gcm',
            'hkdf-sha256',
            'gesture-mediapipe',
            'clipboard-sync',
            'broadcast-multi',
          ],
          transports: ['webrtc-datachannel', 'websocket-relay'],
          visibility: initialSettings.visibility,
          roomId: initialSettings.roomId,
        },
        {
          onConnectionChange: (connected, err) => {
            setRelayConnected(connected);
            if (err) setBannerError(err);
          },
          onPeersUpdated: (peerList) => {
            setPeers(peerList);
          },
          onTransfersUpdated: (list) => {
            setActiveTransfers(list);
          },
          onIncomingOffer: (req) => {
            setConflictPolicy(req.hasDuplicateConflict ? 'rename' : 'replace');
            setIncomingOffer(req);
          },
          onIncomingPairing: (prompt) => {
            setPairingPrompt(prompt);
          },
          onPairingCompleted: async (device) => {
            await upsertTrustedDevice(device);
            const updated = await getTrustedDevices();
            setTrustedDevices(updated);
            setPairingPrompt(null);
          },
          onFileReceived: async () => {
            const all = await getReceivedFiles();
            setReceivedFiles(all);
          },
          onClipboardReceived: async (item) => {
            await saveClipboardItem(item);
            const updated = await getClipboardHistory();
            setClipboardItems(updated);
          },
          onProtocolError: (err: ProtocolErrorPayload) => {
            setBannerError(`${err.code}: ${err.message}`);
          },
          onHistoryUpdated: async () => {
            const updated = await getTransferHistory();
            setTransferHistory(updated);
          },
          onTrustRevoked: async (deviceId) => {
            const all = await getTrustedDevices();
            const match = all.find((d) => d.deviceId === deviceId);
            if (match) {
              await upsertTrustedDevice({ ...match, revoked: true });
              setTrustedDevices(await getTrustedDevices());
            }
          },
          onTrustedPeerRotated: async (rotatedDevice) => {
            await upsertTrustedDevice(rotatedDevice);
            setTrustedDevices(await getTrustedDevices());
          },
        }
      );

      engine.updateConfig({
        trustedDevices: td,
        autoAcceptTrusted: initialSettings.acceptanceMode === 'auto-trusted',
        existingFileNames: recFiles.map((r) => r.name),
        customCoordinatorUrl: initialSettings.customCoordinatorUrl || '',
      });

      engineRef.current = engine;
      engine.connect();

      // Check for incoming files/links received from the OS Share Sheet (/share-target)
      const incomingShare = await consumePendingSystemShares();
      if (incomingShare.files.length > 0) {
        setSelectedFiles((prev) => [...prev, ...incomingShare.files]);
        setActiveNav('send');
      } else if (incomingShare.textItems.length > 0) {
        setClipInput(incomingShare.textItems.join('\n'));
        setActiveNav('clipboard');
      }

      // If opened via QR pairing link, validate token and prompt SAS pairing once peer appears
      if (pairToken) {
        try {
          const res = await fetch(`/api/pairing/token/${encodeURIComponent(pairToken)}`);
          if (res.ok) {
            const tokenInfo = (await res.json()) as { deviceId: string };
            window.setTimeout(() => {
              engine.initiatePairing(tokenInfo.deviceId).catch(() => {});
            }, 1200);
          }
        } catch {
          // Ignore expired token
        }
      }
    })();

    return () => {
      mounted = false;
      engineRef.current?.dispose();
      engineRef.current = null;
    };
  }, []);

  // Keep engine synced with settings, trusted devices, and existing file names
  useEffect(() => {
    engineRef.current?.updateConfig({
      deviceName: settings.deviceName,
      roomId: settings.roomId,
      visibility: settings.visibility,
      trustedDevices,
      autoAcceptTrusted: settings.acceptanceMode === 'auto-trusted',
      existingFileNames: receivedFiles.map((f) => f.name),
      customCoordinatorUrl: settings.customCoordinatorUrl || '',
    });
  }, [settings, trustedDevices, receivedFiles]);

  // Keyboard shortcut Ctrl/Cmd+Enter in Send view
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'Enter' && activeNav === 'send') {
        if (selectedFiles.length > 0 && selectedTargetIds.length > 0) {
          e.preventDefault();
          void handleSendFiles(selectedTargetIds, false);
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  });

  const updateSettings = useCallback((patch: Partial<LocalSettingsRecord>) => {
    setSettings((prev) => {
      const next = { ...prev, ...patch };
      void saveSettings(next);
      return next;
    });
  }, []);

  const handleToggleTarget = useCallback((deviceId: string) => {
    setSelectedTargetIds((prev) =>
      prev.includes(deviceId) ? prev.filter((id) => id !== deviceId) : [...prev, deviceId]
    );
  }, []);

  const handleSelectSingleTarget = useCallback((deviceId: string) => {
    setSelectedTargetIds([deviceId]);
  }, []);

  const handleAddFiles = (newFiles: FileList | File[] | null) => {
    if (!newFiles) return;
    const arr = Array.from(newFiles);
    if (arr.length === 0) return;
    setSelectedFiles((prev) => [...prev, ...arr]);
  };

  const handleDropMixedDataTransfer = async (dt: DataTransfer) => {
    const items = Array.from(dt.items || []);
    const collected: File[] = [];

    const readEntry = async (entry: FileSystemEntry, prefix = ''): Promise<void> => {
      if (entry.isFile) {
        await new Promise<void>((resolve) => {
          (entry as FileSystemFileEntry).file(
            (f) => {
              const rel = prefix ? `${prefix}/${f.name}` : f.name;
              try {
                Object.defineProperty(f, 'webkitRelativePath', { value: rel });
              } catch {
                // Ignore if read-only in strict browser
              }
              collected.push(f);
              resolve();
            },
            () => resolve()
          );
        });
      } else if (entry.isDirectory) {
        const dirReader = (entry as FileSystemDirectoryEntry).createReader();
        const readAll = async (): Promise<FileSystemEntry[]> => {
          const batch = await new Promise<FileSystemEntry[]>((res) =>
            dirReader.readEntries(res, () => res([]))
          );
          if (batch.length === 0) return [];
          return batch.concat(await readAll());
        };
        const entries = await readAll();
        const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
        for (const child of entries) {
          await readEntry(child, nextPrefix);
        }
      }
    };

    let usedEntries = false;
    for (const item of items) {
      const entry = item.webkitGetAsEntry?.();
      if (entry) {
        usedEntries = true;
        await readEntry(entry);
      }
    }

    if (usedEntries && collected.length > 0) {
      setSelectedFiles((prev) => [...prev, ...collected]);
    } else if (dt.files?.length > 0) {
      handleAddFiles(dt.files);
    }
  };

  const handleSendFiles = async (targetIds: string[], initiatedByGesture: boolean, overrideFiles?: File[]) => {
    const filesToSend = overrideFiles || selectedFiles;
    if (!engineRef.current || filesToSend.length === 0 || targetIds.length === 0) return;
    setBannerError(null);
    try {
      await engineRef.current.sendFilesToTargets(filesToSend, targetIds, {
        initiatedByGesture,
        chunkSize: settings.chunkSizeBytes,
        encryptE2EE,
      });
      setActiveNav('transfers');
    } catch (e) {
      setBannerError(e instanceof Error ? e.message : 'Unable to start file transfer');
    }
  };

  const handleDropFilesOnDevice = (deviceId: string, droppedFiles: File[]) => {
    void handleSendFiles([deviceId], false, droppedFiles);
  };

  const handleSyncClipboard = async (forceSensitive = false) => {
    if (!engineRef.current || (!clipInput.trim() && !clipImageBase64)) return;
    if (!settings.clipboardSyncEnabled) {
      setBannerError('Clipboard synchronization is paused in Settings/Clipboard.');
      return;
    }

    const check = clipInput.trim()
      ? inspectClipboardSensitivity(clipInput)
      : { isSensitive: false, reasons: [] };
    if (check.isSensitive && !forceSensitive) {
      setSensitiveWarning(check.reasons);
      return;
    }

    setSensitiveWarning(null);
    const count = await engineRef.current.sendClipboardToTrustedDevices(
      clipInput,
      forceSensitive || !check.isSensitive,
      settings.autoDeleteClipboardMinutes,
      clipImageBase64 || undefined
    );

    const localItem: LocalClipboardItem = {
      clipId: crypto.randomUUID(),
      contentType: clipImageBase64
        ? 'image/png'
        : /^https?:\/\//i.test(clipInput.trim())
          ? 'text/uri-list'
          : 'text/plain',
      text: clipInput.trim() || undefined,
      imageBase64: clipImageBase64 || undefined,
      encrypted: true,
      sensitiveAuthorized: forceSensitive,
      expiresAt: Date.now() + settings.autoDeleteClipboardMinutes * 60 * 1000,
      createdAt: Date.now(),
      senderDeviceId: keys?.deviceId || 'local',
      senderDeviceName: settings.deviceName,
      direction: 'local',
    };
    await saveClipboardItem(localItem);
    setClipboardItems(await getClipboardHistory());
    setClipInput('');
    setClipImageBase64(null);
    if (count === 0) {
      setBannerError('Saved to local clipboard history. Pair a trusted device to sync remotely.');
    }
  };

  const handlePasteFromSystemClipboard = async () => {
    try {
      if (navigator.clipboard?.read) {
        try {
          const items = await navigator.clipboard.read();
          for (const item of items) {
            if (item.types.includes('image/png')) {
              const blob = await item.getType('image/png');
              const buf = new Uint8Array(await blob.arrayBuffer());
              setClipImageBase64(arrayBufferToBase64(buf));
              return;
            }
          }
        } catch {
          // Fall through to readText
        }
      }
      const text = await navigator.clipboard.readText();
      if (text) setClipInput(text);
    } catch {
      setBannerError('Clipboard read permission was denied by the browser. Paste manually into the box.');
    }
  };

  const handleClipboardImageSelected = async (file: File | undefined) => {
    if (!file) return;
    const buf = new Uint8Array(await file.arrayBuffer());
    setClipImageBase64(arrayBufferToBase64(buf));
  };

  const handleRotateIdentityKeys = async () => {
    if (!keys || !engineRef.current) return;
    const nextPrimary = await rotateDeviceIdentityKeys(keys);
    await saveDeviceKeyPair(nextPrimary);
    const tabId = sessionStorage.getItem('kshare_tab_id') || crypto.randomUUID().slice(0, 4);
    const nextSessionKeys: StoredDeviceKeyPair = {
      ...nextPrimary,
      deviceId: `${nextPrimary.deviceId}-${tabId}`,
    };
    await engineRef.current.rotateIdentity(nextSessionKeys);
    setKeys(nextSessionKeys);
  };

  const handleDownloadReceivedZip = async (items: ReceivedFileRecord[], bundleName: string) => {
    const fileMap: Record<string, Uint8Array> = {};
    for (const item of items) {
      const buf = new Uint8Array(await item.blob.arrayBuffer());
      const pathKey = item.relativePath || item.name;
      fileMap[pathKey] = buf;
    }
    const zipped = zipSync(fileMap);
    const blob = new Blob([zipped as BlobPart], { type: 'application/zip' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${bundleName}.zip`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const localDescriptor: DeviceIdentityDescriptor = engineRef.current?.getLocalDescriptor() || {
    deviceId: keys?.deviceId || 'initializing',
    deviceName: settings.deviceName,
    platform: detectBrowserPlatform().platform,
    osVersion: detectBrowserPlatform().osVersion,
    protocolVersion: KSHARE_PROTOCOL_VERSION,
    minProtocolVersion: KSHARE_PROTOCOL_VERSION,
    publicKeySpki: keys?.signingPublicKeySpki || '',
    ecdhPublicKeySpki: keys?.ecdhPublicKeySpki || '',
    fingerprint: keys?.fingerprint || '',
    capabilities: ['file-transfer', 'folder-transfer', 'gesture-mediapipe'],
    transports: ['webrtc-datachannel', 'websocket-relay'],
    visibility: settings.visibility,
    roomId: settings.roomId,
    lastSeenAt: Date.now(),
  };

  const activeCount = activeTransfers.filter(
    (t) =>
      t.state === 'transferring' ||
      t.state === 'awaiting-acceptance' ||
      t.state === 'paused' ||
      t.state === 'verifying'
  ).length;

  const filteredReceived = useMemo(() => {
    const q = receiveSearch.trim().toLowerCase();
    if (!q) return receivedFiles;
    return receivedFiles.filter(
      (f) =>
        f.name.toLowerCase().includes(q) ||
        f.relativePath.toLowerCase().includes(q) ||
        f.senderDeviceName.toLowerCase().includes(q)
    );
  }, [receivedFiles, receiveSearch]);

  const filteredHistory = useMemo(() => {
    if (historyFilter === 'all') return transferHistory;
    return transferHistory.filter((h) => h.direction === historyFilter);
  }, [transferHistory, historyFilter]);

  const currentNavLabel = NAV_ITEMS.find((n) => n.id === activeNav)?.label || 'Home';

  return (
    <div className="min-h-screen flex bg-neutral-50 text-neutral-900 dark:bg-[#0B0D11] dark:text-neutral-100">
      {/* Hidden File & Folder Pickers */}
      <input
        ref={fileInputRef}
        type="file"
        multiple
        className="hidden"
        onChange={(e) => {
          handleAddFiles(e.target.files);
          e.target.value = '';
        }}
      />
      <input
        ref={folderInputRef}
        type="file"
        multiple
        webkitdirectory=""
        className="hidden"
        onChange={(e) => {
          handleAddFiles(e.target.files);
          e.target.value = '';
        }}
      />

      {/* Sidebar Navigation (Desktop) */}
      <aside className="hidden lg:flex w-64 shrink-0 flex-col border-r border-neutral-200 dark:border-neutral-800 bg-white dark:bg-[#101319]">
        <div className="h-16 px-5 flex items-center gap-3 border-b border-neutral-200 dark:border-neutral-800">
          <KShareLogo className="w-7 h-7 shrink-0" />
          <span className="font-display text-lg font-bold tracking-tight text-neutral-900 dark:text-white whitespace-nowrap">
            K-SHARE
          </span>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-1" aria-label="Main navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeNav === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveNav(item.id)}
                className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-sm font-medium transition-colors cursor-pointer whitespace-nowrap ${
                  active
                    ? 'bg-blue-600/10 text-blue-600 dark:text-blue-400'
                    : 'text-neutral-600 dark:text-neutral-400 hover:bg-neutral-100 dark:hover:bg-neutral-800/60 hover:text-neutral-900 dark:hover:text-neutral-100'
                }`}
              >
                <span className="flex items-center gap-3">
                  <Icon className="w-4 h-4 shrink-0" />
                  <span>{item.label}</span>
                </span>
                {item.id === 'transfers' && activeCount > 0 && (
                  <span className="text-xs font-mono tabular-nums text-blue-500">
                    {activeCount}
                  </span>
                )}
                {item.id === 'devices' && peers.length > 0 && (
                  <span className="text-xs font-mono tabular-nums text-neutral-400">
                    {peers.length}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Local Device Identity & Install Footer */}
        <div className="p-4 border-t border-neutral-200 dark:border-neutral-800 text-xs space-y-3">
          <PwaInstallButton variant="sidebar" />
          <div>
            <div className="font-medium text-neutral-900 dark:text-neutral-100 truncate">
              {settings.deviceName}
            </div>
            <div className="text-neutral-500 dark:text-neutral-400 mt-1 flex items-center gap-1.5">
              {relayConnected ? (
                <>
                  <Wifi className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                  <span>Relay Connected</span>
                </>
              ) : (
                <>
                  <WifiOff className="w-3.5 h-3.5 text-amber-500 shrink-0" />
                  <span>Reconnecting</span>
                </>
              )}
            </div>
            {keys && (
              <div className="mt-1.5 font-mono text-[11px] text-neutral-500 truncate">
                Key {keys.fingerprint.slice(0, 12)}
              </div>
            )}
          </div>
        </div>
      </aside>

      {/* Mobile Navigation Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/60"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative z-10 w-64 bg-white dark:bg-[#101319] border-r border-neutral-200 dark:border-neutral-800 flex flex-col">
            <div className="h-16 px-5 flex items-center justify-between border-b border-neutral-200 dark:border-neutral-800">
              <div className="flex items-center gap-2.5">
                <KShareLogo className="w-6 h-6" />
                <span className="font-display text-base font-bold">K-SHARE</span>
              </div>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                className="p-2 rounded-lg text-neutral-500 cursor-pointer"
                aria-label="Close navigation"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <nav className="flex-1 p-3 space-y-1">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = activeNav === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setActiveNav(item.id);
                      setMobileMenuOpen(false);
                    }}
                    className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium cursor-pointer ${
                      active
                        ? 'bg-blue-600/10 text-blue-600 dark:text-blue-400'
                        : 'text-neutral-600 dark:text-neutral-400'
                    }`}
                  >
                    <Icon className="w-4 h-4" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
            <div className="p-4 border-t border-neutral-200 dark:border-neutral-800">
              <PwaInstallButton variant="sidebar" />
            </div>
          </aside>
        </div>
      )}

      {/* Main Content Shell */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar Contract: Breadcrumb on left, 1 primary action + theme toggle on right */}
        <header className="h-16 px-3 sm:px-6 border-b border-neutral-200 dark:border-neutral-800 bg-white/80 dark:bg-[#0B0D11]/90 backdrop-blur-sm flex items-center justify-between gap-2 sm:gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-2 sm:gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open menu"
              className="lg:hidden p-2 rounded-lg border border-neutral-200 dark:border-neutral-800 text-neutral-600 dark:text-neutral-300 cursor-pointer shrink-0"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="flex items-center gap-1.5 sm:gap-2 text-sm truncate">
              <span className="font-display font-semibold text-neutral-900 dark:text-white lg:hidden">
                K-SHARE
              </span>
              <span className="text-neutral-400 hidden sm:inline lg:hidden">/</span>
              <span className="font-medium text-neutral-600 dark:text-neutral-400 hidden lg:inline">
                Workspace
              </span>
              <span className="text-neutral-400 hidden lg:inline">/</span>
              <span className="font-semibold text-neutral-900 dark:text-neutral-100 truncate hidden sm:inline">
                {currentNavLabel}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2 sm:gap-2.5 shrink-0">
            <PwaInstallButton variant="header" />
            <button
              type="button"
              onClick={() =>
                updateSettings({ theme: settings.theme === 'dark' ? 'light' : 'dark' })
              }
              aria-label="Toggle color theme"
              className="p-2 rounded-lg border border-neutral-200 dark:border-neutral-800 text-neutral-600 dark:text-neutral-300 hover:bg-neutral-100 dark:hover:bg-neutral-800 transition-colors cursor-pointer"
            >
              {settings.theme === 'dark' ? (
                <Sun className="w-4 h-4" />
              ) : (
                <Moon className="w-4 h-4" />
              )}
            </button>
            <button
              type="button"
              onClick={() => setActiveNav('send')}
              className="inline-flex items-center gap-1.5 sm:gap-2 px-3 sm:px-4 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Send className="w-3.5 h-3.5" />
              <span className="sm:hidden">Send</span>
              <span className="hidden sm:inline">Quick Send</span>
            </button>
          </div>
        </header>

        {/* Error / Protocol Notice Banner */}
        {bannerError && (
          <div className="mx-4 sm:mx-6 mt-4 px-4 py-3 rounded-xl border border-amber-500/40 bg-amber-500/10 flex items-center justify-between gap-3 text-xs text-amber-700 dark:text-amber-300">
            <div className="flex items-center gap-2 min-w-0">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span className="truncate">{bannerError}</span>
            </div>
            <button
              type="button"
              onClick={() => setBannerError(null)}
              className="p-1 hover:opacity-75 cursor-pointer shrink-0"
              aria-label="Dismiss notice"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        )}

        <main className="flex-1 p-4 sm:p-6 max-w-[1240px] w-full mx-auto space-y-6">
          {/* ================= HOME ================= */}
          {activeNav === 'home' && (
            <>
              <section className="rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-[#12151C] p-6">
                <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-6">
                  <div className="space-y-2 max-w-2xl">
                    <h1 className="font-display text-2xl sm:text-3xl font-bold tracking-tight text-neutral-900 dark:text-white [text-wrap:balance]">
                      See a nearby device. Grab a file. Share instantly.
                    </h1>
                    <p className="text-sm text-neutral-600 dark:text-neutral-400 leading-relaxed">
                      Local-first encrypted file sharing across Android, iOS, Windows, macOS, Linux, and Web using WebRTC direct data channels, SHA-256 integrity checks, and optional local hand-gesture control.
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2.5 shrink-0">
                    <button
                      type="button"
                      onClick={() => {
                        setActiveNav('send');
                        setGesturePanelOpen(true);
                      }}
                      className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <Hand className="w-4 h-4" />
                      Gesture Mode
                    </button>
                    <button
                      type="button"
                      onClick={() => setActiveNav('receive')}
                      className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 text-neutral-800 dark:text-neutral-200 hover:bg-neutral-100 dark:hover:bg-neutral-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <Inbox className="w-4 h-4" />
                      Receive ({receivedFiles.length})
                    </button>
                    <button
                      type="button"
                      onClick={() => setActiveNav('clipboard')}
                      className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 text-neutral-800 dark:text-neutral-200 hover:bg-neutral-100 dark:hover:bg-neutral-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <Clipboard className="w-4 h-4" />
                      Clipboard
                    </button>
                    <PwaInstallButton variant="compact" />
                  </div>
                </div>

                {/* Summary Strip */}
                <div className="mt-6 pt-5 border-t border-neutral-200 dark:border-neutral-800 grid grid-cols-2 sm:grid-cols-4 gap-4">
                  <div>
                    <div className="text-xs text-neutral-500 dark:text-neutral-400">Discovery</div>
                    <div className="text-lg font-semibold font-mono tabular-nums mt-0.5">
                      {peers.length} {peers.length === 1 ? 'Peer' : 'Peers'}
                    </div>
                  </div>
                  <div>
                    <div className="text-xs text-neutral-500 dark:text-neutral-400">Trusted Keys</div>
                    <div className="text-lg font-semibold font-mono tabular-nums mt-0.5">
                      {trustedDevices.filter((d) => !d.revoked).length}
                    </div>
                  </div>
                  <div>
                    <div className="text-xs text-neutral-500 dark:text-neutral-400">Active Transfers</div>
                    <div className="text-lg font-semibold font-mono tabular-nums mt-0.5">
                      {activeCount}
                    </div>
                  </div>
                  <div>
                    <div className="text-xs text-neutral-500 dark:text-neutral-400">Protocol</div>
                    <div className="text-lg font-semibold font-mono tabular-nums mt-0.5">
                      v{KSHARE_PROTOCOL_VERSION}
                    </div>
                  </div>
                </div>
              </section>

              <NearbyRadar
                localDevice={localDescriptor}
                peers={peers}
                trustedMap={trustedMap}
                selectedTargetIds={selectedTargetIds}
                onToggleTarget={handleToggleTarget}
                onDropFilesOnDevice={handleDropFilesOnDevice}
                onPairDevice={(id) => engineRef.current?.initiatePairing(id)}
                onOpenQrModal={() => setQrModalOpen(true)}
              />

              {/* Active & Recent Transfers */}
              <section className="rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-[#12151C] p-6">
                <div className="flex items-center justify-between pb-4 border-b border-neutral-200 dark:border-neutral-800">
                  <h2 className="text-base font-semibold text-neutral-900 dark:text-neutral-100">
                    Active & Recent Transfers
                  </h2>
                  <button
                    type="button"
                    onClick={() => setActiveNav('transfers')}
                    className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
                  >
                    View all
                  </button>
                </div>

                {activeTransfers.length === 0 ? (
                  <div className="py-10 text-center text-sm text-neutral-500 dark:text-neutral-400">
                    No active transfer sessions yet. Select files in Send or drop files directly onto any device above.
                  </div>
                ) : (
                  <div>
                    {activeTransfers.slice(0, 4).map((t) => (
                      <TransferRow
                        key={t.transferId}
                        session={t}
                        onPause={(id) => engineRef.current?.pauseTransfer(id)}
                        onResume={(id) => engineRef.current?.resumeTransfer(id)}
                        onCancel={(id) => engineRef.current?.cancelTransfer(id)}
                      />
                    ))}
                  </div>
                )}
              </section>
            </>
          )}

          {/* ================= SEND & GESTURE ================= */}
          {activeNav === 'send' && (
            <div className="space-y-6">
              {/* File & Folder Selection Dropzone */}
              <section
                onDragOver={(e) => e.preventDefault()}
                onDrop={(e) => {
                  e.preventDefault();
                  void handleDropMixedDataTransfer(e.dataTransfer);
                }}
                className="rounded-xl border border-dashed border-neutral-300 dark:border-neutral-700 bg-white dark:bg-[#12151C] p-6"
              >
                <div className="flex flex-wrap items-center justify-between gap-4">
                  <div>
                    <h2 className="text-lg font-semibold text-neutral-900 dark:text-neutral-100">
                      Select Mixed Files or Entire Folders
                    </h2>
                    <p className="text-sm text-neutral-500 dark:text-neutral-400 mt-0.5">
                      Mix videos, photos, documents, archives, or folders together in one batch. Hierarchy is preserved automatically.
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2.5">
                    <button
                      type="button"
                      onClick={() => fileInputRef.current?.click()}
                      className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 text-white cursor-pointer whitespace-nowrap shrink-0"
                    >
                      <Plus className="w-4 h-4" />
                      Add Files / Media
                    </button>
                    <button
                      type="button"
                      onClick={() => folderInputRef.current?.click()}
                      className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 text-neutral-800 dark:text-neutral-200 hover:bg-neutral-100 dark:hover:bg-neutral-800 cursor-pointer whitespace-nowrap shrink-0"
                    >
                      <FolderOpen className="w-4 h-4" />
                      Add Folder
                    </button>
                    {selectedFiles.length > 0 && (
                      <button
                        type="button"
                        onClick={async () => {
                          const res = await shareOutViaSystemSheet(selectedFiles, 'Shared via K-SHARE');
                          if (!res.ok && res.reason) setBannerError(res.reason);
                        }}
                        className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 text-neutral-800 dark:text-neutral-200 hover:bg-neutral-100 dark:hover:bg-neutral-800 cursor-pointer whitespace-nowrap shrink-0"
                      >
                        <Share2 className="w-4 h-4" />
                        Share to Other Apps
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => setGesturePanelOpen((v) => !v)}
                      className={`inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg border transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                        gesturePanelOpen
                          ? 'border-blue-500 bg-blue-600/10 text-blue-600 dark:text-blue-400'
                          : 'border-neutral-200 dark:border-neutral-700 text-neutral-800 dark:text-neutral-200'
                      }`}
                    >
                      <Hand className="w-4 h-4" />
                      {gesturePanelOpen ? 'Hide Gesture Mode' : 'Gesture Mode'}
                    </button>
                  </div>
                </div>

                <MixedQueueList
                  files={selectedFiles}
                  onPreview={(file) =>
                    setPreviewFile({
                      name: file.name,
                      mimeType: file.type,
                      size: file.size,
                      blob: file,
                    })
                  }
                  onRemove={(idx) =>
                    setSelectedFiles((prev) => prev.filter((_, i) => i !== idx))
                  }
                  onClear={() => setSelectedFiles([])}
                />
              </section>

              {/* Gesture Stage (Local MediaPipe) */}
              {gesturePanelOpen && (
                <GestureStage
                  selectedFiles={selectedFiles}
                  peers={peers}
                  selectedTargetIds={selectedTargetIds}
                  lowPowerMode={settings.lowPowerMode}
                  onSelectSingleTarget={handleSelectSingleTarget}
                  onTriggerSend={(ids, byGesture) => void handleSendFiles(ids, byGesture)}
                />
              )}

              {/* Multi-Recipient Broadcast & Send Controls */}
              <section className="rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-[#12151C] p-6">
                <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-neutral-200 dark:border-neutral-800">
                  <div>
                    <h3 className="text-base font-semibold text-neutral-900 dark:text-neutral-100">
                      Recipients & Multi-Device Broadcast
                    </h3>
                    <p className="text-xs text-neutral-500 dark:text-neutral-400 mt-0.5">
                      Select one or multiple devices. Each recipient runs an isolated stream so slower connections never block others.
                    </p>
                  </div>

                  <div className="flex items-center gap-4">
                    <label className="inline-flex items-center gap-2 text-xs text-neutral-700 dark:text-neutral-300 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={encryptE2EE}
                        onChange={(e) => setEncryptE2EE(e.target.checked)}
                        className="rounded border-neutral-300 dark:border-neutral-700 text-blue-600 focus:ring-blue-500"
                      />
                      AES-256-GCM E2EE
                    </label>
                    <button
                      type="button"
                      disabled={selectedFiles.length === 0 || selectedTargetIds.length === 0}
                      onClick={() => void handleSendFiles(selectedTargetIds, false)}
                      className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-40 disabled:cursor-not-allowed text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <Upload className="w-3.5 h-3.5" />
                      Send to {selectedTargetIds.length} Device(s)
                    </button>
                  </div>
                </div>

                {peers.length === 0 ? (
                  <div className="py-8 text-center text-sm text-neutral-500">
                    No target devices connected in room <span className="font-mono">{settings.roomId}</span>.{' '}
                    <button
                      type="button"
                      onClick={() => setQrModalOpen(true)}
                      className="text-blue-500 hover:underline cursor-pointer"
                    >
                      Pair a device
                    </button>
                  </div>
                ) : (
                  <div className="mt-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                    {peers.map((peer) => {
                      const selected = selectedTargetIds.includes(peer.deviceId);
                      return (
                        <button
                          key={peer.deviceId}
                          type="button"
                          onClick={() => handleToggleTarget(peer.deviceId)}
                          className={`flex items-center justify-between p-3.5 rounded-xl border text-left transition-colors cursor-pointer ${
                            selected
                              ? 'border-blue-500 bg-blue-600/10'
                              : 'border-neutral-200 dark:border-neutral-800 hover:border-neutral-300 dark:hover:border-neutral-700'
                          }`}
                        >
                          <div className="flex items-center gap-3 min-w-0">
                            <PlatformIcon platform={peer.platform} className="w-5 h-5 text-blue-500 shrink-0" />
                            <div className="min-w-0">
                              <div className="text-sm font-medium truncate">{peer.deviceName}</div>
                              <div className="text-xs text-neutral-500 truncate">
                                {peer.platform.toUpperCase()} · {peer.fingerprint.slice(0, 8)}
                              </div>
                            </div>
                          </div>
                          {selected && <Check className="w-4 h-4 text-blue-500 shrink-0" />}
                        </button>
                      );
                    })}
                  </div>
                )}
              </section>
            </div>
          )}

          {/* ================= RECEIVE ================= */}
          {activeNav === 'receive' && (
            <section className="rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-[#12151C] p-6 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-neutral-200 dark:border-neutral-800">
                <div>
                  <h2 className="text-lg font-semibold text-neutral-900 dark:text-neutral-100">
                    Received Files Vault
                  </h2>
                  <p className="text-sm text-neutral-500 dark:text-neutral-400 mt-0.5">
                    Stored locally in IndexedDB after SHA-256 verification. Never uploaded to a cloud server.
                  </p>
                </div>

                <div className="flex items-center gap-3">
                  <input
                    type="search"
                    value={receiveSearch}
                    onChange={(e) => setReceiveSearch(e.target.value)}
                    placeholder="Filter files..."
                    className="px-3 py-2 text-xs rounded-lg bg-neutral-50 dark:bg-[#0D1016] border border-neutral-200 dark:border-neutral-700 focus:outline-none focus:ring-2 focus:ring-blue-500"
                  />
                  {filteredReceived.length > 0 && (
                    <button
                      type="button"
                      onClick={() => void handleDownloadReceivedZip(filteredReceived, 'kshare-bundle')}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 hover:bg-neutral-100 dark:hover:bg-neutral-800 whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <Archive className="w-3.5 h-3.5" />
                      Download All (.zip)
                    </button>
                  )}
                </div>
              </div>

              {filteredReceived.length === 0 ? (
                <div className="py-12 text-center text-sm text-neutral-500 dark:text-neutral-400">
                  No received files match your filter yet. Incoming transfers will appear here once verified.
                </div>
              ) : (
                <div className="divide-y divide-neutral-200 dark:divide-neutral-800">
                  {filteredReceived.map((file) => (
                    <div
                      key={file.id}
                      className="py-3.5 flex flex-wrap items-center justify-between gap-4"
                    >
                      <div className="min-w-0">
                        <div className="text-sm font-medium text-neutral-900 dark:text-neutral-100 truncate">
                          {file.relativePath || file.name}
                        </div>
                        <div className="text-xs text-neutral-500 mt-0.5 flex flex-wrap items-center gap-2 font-mono tabular-nums">
                          <span>{formatBytes(file.size)}</span>
                          <span aria-hidden="true">·</span>
                          <span>From {file.senderDeviceName}</span>
                          <span aria-hidden="true">·</span>
                          <span className={file.verified ? 'text-emerald-500' : 'text-red-500'}>
                            {file.verified ? 'SHA-256 Verified' : 'Integrity Warning'}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span>{formatRelativeTime(file.receivedAt)}</span>
                        </div>
                      </div>

                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          onClick={() =>
                            setPreviewFile({
                              name: file.name,
                              mimeType: file.mimeType,
                              size: file.size,
                              sha256: file.sha256,
                              blob: file.blob,
                            })
                          }
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 hover:bg-neutral-100 dark:hover:bg-neutral-800 cursor-pointer"
                        >
                          <Eye className="w-3.5 h-3.5" />
                          Preview
                        </button>
                        <button
                          type="button"
                          onClick={async () => {
                            const f = new File([file.blob], file.name, { type: file.mimeType });
                            const res = await shareOutViaSystemSheet([f], file.name);
                            if (!res.ok && res.reason) setBannerError(res.reason);
                          }}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 hover:bg-neutral-100 dark:hover:bg-neutral-800 cursor-pointer"
                        >
                          <Share2 className="w-3.5 h-3.5" />
                          Share
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            const url = URL.createObjectURL(file.blob);
                            const a = document.createElement('a');
                            a.href = url;
                            a.download = file.name;
                            a.click();
                            URL.revokeObjectURL(url);
                          }}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 text-white cursor-pointer"
                        >
                          <Download className="w-3.5 h-3.5" />
                          Save
                        </button>
                        <button
                          type="button"
                          onClick={async () => {
                            await deleteReceivedFile(file.id);
                            setReceivedFiles(await getReceivedFiles());
                          }}
                          aria-label={`Delete ${file.name}`}
                          className="p-2 rounded-lg text-neutral-500 hover:text-red-500 cursor-pointer"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>
          )}

          {/* ================= DEVICES & PRIVACY DASHBOARD ================= */}
          {activeNav === 'devices' && (
            <div className="space-y-6">
              <NearbyRadar
                localDevice={localDescriptor}
                peers={peers}
                trustedMap={trustedMap}
                selectedTargetIds={selectedTargetIds}
                onToggleTarget={handleToggleTarget}
                onDropFilesOnDevice={handleDropFilesOnDevice}
                onPairDevice={(id) => engineRef.current?.initiatePairing(id)}
                onOpenQrModal={() => setQrModalOpen(true)}
              />

              {/* Trusted Devices Registry */}
              <section className="rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-[#12151C] p-6">
                <div className="flex items-center justify-between pb-4 border-b border-neutral-200 dark:border-neutral-800">
                  <div>
                    <h2 className="text-base font-semibold text-neutral-900 dark:text-neutral-100">
                      Trusted Devices Registry
                    </h2>
                    <p className="text-xs text-neutral-500 dark:text-neutral-400 mt-0.5">
                      New devices are never auto-trusted. Manage ECDSA key fingerprints and revocation below.
                    </p>
                  </div>
                </div>

                {trustedDevices.length === 0 ? (
                  <div className="py-8 text-center text-sm text-neutral-500">
                    No paired trusted devices yet. Click Pair Key on a discovered peer to establish cryptographic trust.
                  </div>
                ) : (
                  <div className="divide-y divide-neutral-200 dark:divide-neutral-800">
                    {trustedDevices.map((td) => (
                      <div
                        key={td.deviceId}
                        className="py-3.5 flex flex-wrap items-center justify-between gap-4"
                      >
                        <div className="flex items-center gap-3 min-w-0">
                          <PlatformIcon platform={td.platform} className="w-5 h-5 text-blue-500 shrink-0" />
                          <div className="min-w-0">
                            <div className="text-sm font-medium text-neutral-900 dark:text-neutral-100 truncate">
                              {td.deviceName}
                            </div>
                            <div className="text-xs font-mono text-neutral-500 truncate">
                              Fingerprint: {td.fingerprint.slice(0, 16)} · Paired {formatRelativeTime(td.pairedAt)}
                            </div>
                          </div>
                        </div>

                        <div className="flex items-center gap-3 shrink-0">
                          <label className="inline-flex items-center gap-2 text-xs text-neutral-600 dark:text-neutral-300 cursor-pointer">
                            <input
                              type="checkbox"
                              checked={td.autoAccept}
                              onChange={async (e) => {
                                await upsertTrustedDevice({ ...td, autoAccept: e.target.checked });
                                setTrustedDevices(await getTrustedDevices());
                              }}
                              className="rounded border-neutral-300 dark:border-neutral-700 text-blue-600"
                            />
                            Auto-accept files
                          </label>
                          <button
                            type="button"
                            onClick={async () => {
                              await engineRef.current?.revokeTrustedDevice(td.deviceId);
                              await removeTrustedDevice(td.deviceId);
                              setTrustedDevices(await getTrustedDevices());
                            }}
                            className="px-3 py-1.5 text-xs font-medium rounded-lg border border-red-500/30 text-red-500 hover:bg-red-500/10 cursor-pointer"
                          >
                            Revoke
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </section>

              {/* Privacy Dashboard */}
              <section className="rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-[#12151C] p-6">
                <div className="flex items-center gap-2 pb-4 border-b border-neutral-200 dark:border-neutral-800">
                  <Shield className="w-4 h-4 text-emerald-500" />
                  <h2 className="text-base font-semibold text-neutral-900 dark:text-neutral-100">
                    Privacy & Security Posture
                  </h2>
                </div>
                <div className="mt-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
                  <div className="p-4 rounded-lg bg-neutral-50 dark:bg-[#0D1016] border border-neutral-200/80 dark:border-neutral-800">
                    <div className="text-neutral-500">Camera Footage</div>
                    <div className="font-semibold text-neutral-900 dark:text-neutral-100 mt-1">
                      Local Memory Only
                    </div>
                    <div className="text-neutral-500 mt-1">Never recorded or uploaded</div>
                  </div>
                  <div className="p-4 rounded-lg bg-neutral-50 dark:bg-[#0D1016] border border-neutral-200/80 dark:border-neutral-800">
                    <div className="text-neutral-500">File Storage Policy</div>
                    <div className="font-semibold text-neutral-900 dark:text-neutral-100 mt-1">
                      Zero Cloud Persistence
                    </div>
                    <div className="text-neutral-500 mt-1">Streamed P2P / zero-disk relay</div>
                  </div>
                  <div className="p-4 rounded-lg bg-neutral-50 dark:bg-[#0D1016] border border-neutral-200/80 dark:border-neutral-800">
                    <div className="text-neutral-500">Identity Algorithm</div>
                    <div className="font-semibold text-neutral-900 dark:text-neutral-100 mt-1">
                      ECDSA + ECDH P-256
                    </div>
                    <div className="text-neutral-500 mt-1">AES-256-GCM session keys</div>
                  </div>
                  <div className="p-4 rounded-lg bg-neutral-50 dark:bg-[#0D1016] border border-neutral-200/80 dark:border-neutral-800">
                    <div className="text-neutral-500">Clipboard Sync</div>
                    <div className="font-semibold text-neutral-900 dark:text-neutral-100 mt-1">
                      {settings.clipboardSyncEnabled ? 'Trusted Peers Only' : 'Paused'}
                    </div>
                    <div className="text-neutral-500 mt-1">OTP/secret guard enabled</div>
                  </div>
                </div>
              </section>
            </div>
          )}

          {/* ================= TRANSFERS ================= */}
          {activeNav === 'transfers' && (
            <section className="rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-[#12151C] p-6">
              <div className="flex items-center justify-between pb-4 border-b border-neutral-200 dark:border-neutral-800">
                <div>
                  <h2 className="text-lg font-semibold text-neutral-900 dark:text-neutral-100">
                    Transfer Queue & Telemetry
                  </h2>
                  <p className="text-sm text-neutral-500 dark:text-neutral-400 mt-0.5">
                    Real-time measured throughput, chunk integrity, and pause/resume controls.
                  </p>
                </div>
              </div>

              {activeTransfers.length === 0 ? (
                <div className="py-12 text-center text-sm text-neutral-500">
                  No transfers in this session.
                </div>
              ) : (
                <div>
                  {activeTransfers.map((t) => (
                    <TransferRow
                      key={t.transferId}
                      session={t}
                      onPause={(id) => engineRef.current?.pauseTransfer(id)}
                      onResume={(id) => engineRef.current?.resumeTransfer(id)}
                      onCancel={(id) => engineRef.current?.cancelTransfer(id)}
                    />
                  ))}
                </div>
              )}
            </section>
          )}

          {/* ================= CLIPBOARD ================= */}
          {activeNav === 'clipboard' && (
            <div className="space-y-6">
              <section className="rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-[#12151C] p-6 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-neutral-200 dark:border-neutral-800">
                  <div>
                    <h2 className="text-lg font-semibold text-neutral-900 dark:text-neutral-100">
                      Universal Clipboard Sync
                    </h2>
                    <p className="text-sm text-neutral-500 dark:text-neutral-400 mt-0.5">
                      Encrypted end-to-end between explicitly trusted devices. Sensitive tokens & OTPs require manual confirmation.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() =>
                      updateSettings({ clipboardSyncEnabled: !settings.clipboardSyncEnabled })
                    }
                    className={`px-3.5 py-2 text-xs font-medium rounded-lg border cursor-pointer whitespace-nowrap shrink-0 ${
                      settings.clipboardSyncEnabled
                        ? 'border-emerald-500/40 text-emerald-600 dark:text-emerald-400 bg-emerald-500/10'
                        : 'border-amber-500/40 text-amber-600 dark:text-amber-400 bg-amber-500/10'
                    }`}
                  >
                    {settings.clipboardSyncEnabled ? 'Sync Active' : 'Sync Paused'}
                  </button>
                </div>

                <textarea
                  rows={3}
                  value={clipInput}
                  onChange={(e) => {
                    setClipInput(e.target.value);
                    setSensitiveWarning(null);
                  }}
                  placeholder="Paste text or URL to synchronize across trusted devices..."
                  className="w-full p-3.5 text-sm rounded-xl bg-neutral-50 dark:bg-[#0D1016] border border-neutral-200 dark:border-neutral-700 text-neutral-900 dark:text-neutral-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />

                {sensitiveWarning && (
                  <div className="p-4 rounded-xl border border-amber-500/40 bg-amber-500/10 space-y-2">
                    <div className="flex items-center gap-2 text-xs font-semibold text-amber-700 dark:text-amber-300">
                      <ShieldAlert className="w-4 h-4 shrink-0" />
                      Sensitive Content Guard Triggered
                    </div>
                    <ul className="text-xs text-amber-700 dark:text-amber-300 list-disc list-inside space-y-0.5">
                      {sensitiveWarning.map((r) => (
                        <li key={r}>{r}</li>
                      ))}
                    </ul>
                    <div className="pt-1 flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => void handleSyncClipboard(true)}
                        className="px-3 py-1.5 text-xs font-medium rounded-lg bg-amber-600 hover:bg-amber-500 text-white cursor-pointer"
                      >
                        Authorize & Send Anyway
                      </button>
                      <button
                        type="button"
                        onClick={() => setSensitiveWarning(null)}
                        className="px-3 py-1.5 text-xs font-medium rounded-lg border border-neutral-300 dark:border-neutral-700 cursor-pointer"
                      >
                        Cancel
                      </button>
                    </div>
                  </div>
                )}

                <input
                  ref={clipImageInputRef}
                  type="file"
                  accept="image/png"
                  className="hidden"
                  onChange={(e) => {
                    void handleClipboardImageSelected(e.target.files?.[0]);
                    e.target.value = '';
                  }}
                />

                {clipImageBase64 && (
                  <div className="flex items-center justify-between gap-3 p-3 rounded-xl border border-blue-500/30 bg-blue-500/5">
                    <div className="flex items-center gap-3 min-w-0">
                      <img
                        src={`data:image/png;base64,${clipImageBase64}`}
                        alt="Queued clipboard PNG"
                        className="w-12 h-12 rounded-lg object-cover border border-neutral-200 dark:border-neutral-700"
                      />
                      <span className="text-xs font-medium text-neutral-700 dark:text-neutral-200">
                        PNG image attached (will encrypt via HKDF + AES-256-GCM)
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => setClipImageBase64(null)}
                      className="p-1.5 rounded-lg text-neutral-500 hover:text-red-500 cursor-pointer"
                      aria-label="Remove clipboard image"
                    >
                      <X className="w-4 h-4" />
                    </button>
                  </div>
                )}

                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => void handlePasteFromSystemClipboard()}
                      className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 hover:bg-neutral-100 dark:hover:bg-neutral-800 cursor-pointer"
                    >
                      <Clipboard className="w-3.5 h-3.5" />
                      Read System Clipboard
                    </button>
                    <button
                      type="button"
                      onClick={() => clipImageInputRef.current?.click()}
                      className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 hover:bg-neutral-100 dark:hover:bg-neutral-800 cursor-pointer"
                    >
                      <FileIcon className="w-3.5 h-3.5" />
                      Attach PNG Image
                    </button>
                  </div>

                  <button
                    type="button"
                    disabled={!clipInput.trim() && !clipImageBase64}
                    onClick={() => void handleSyncClipboard(false)}
                    className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-40 text-white cursor-pointer"
                  >
                    <Send className="w-3.5 h-3.5" />
                    Sync to Trusted Devices
                  </button>
                </div>
              </section>

              <section className="rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-[#12151C] p-6">
                <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-neutral-200 dark:border-neutral-800">
                  <h3 className="text-base font-semibold">Clipboard History</h3>
                  <div className="flex items-center gap-2">
                    <input
                      type="search"
                      value={clipboardSearch}
                      onChange={(e) => setClipboardSearch(e.target.value)}
                      placeholder="Search clips..."
                      className="px-3 py-1.5 text-xs rounded-lg bg-neutral-50 dark:bg-[#0D1016] border border-neutral-200 dark:border-neutral-700"
                    />
                    {clipboardItems.length > 0 && (
                      <button
                        type="button"
                        onClick={async () => {
                          await clearClipboardHistory();
                          setClipboardItems([]);
                        }}
                        className="px-3 py-1.5 text-xs font-medium rounded-lg border border-red-500/30 text-red-500 hover:bg-red-500/10 cursor-pointer"
                      >
                        Clear History
                      </button>
                    )}
                  </div>
                </div>

                {clipboardItems.length === 0 ? (
                  <div className="py-10 text-center text-sm text-neutral-500">
                    No active clipboard items. Items expire automatically after {settings.autoDeleteClipboardMinutes} minutes.
                  </div>
                ) : (
                  <div className="divide-y divide-neutral-200 dark:divide-neutral-800">
                    {clipboardItems
                      .filter((c) =>
                        !clipboardSearch.trim()
                          ? true
                          : (c.text || '').toLowerCase().includes(clipboardSearch.toLowerCase()) ||
                            (c.contentType === 'image/png' && 'image png'.includes(clipboardSearch.toLowerCase()))
                      )
                      .map((item) => (
                        <div key={item.clipId} className="py-3.5 flex items-start justify-between gap-4">
                          <div className="min-w-0 space-y-2">
                            {item.contentType === 'image/png' && item.imageBase64 && (
                              <img
                                src={`data:image/png;base64,${item.imageBase64}`}
                                alt="Synced clipboard image"
                                className="max-h-40 rounded-lg border border-neutral-200 dark:border-neutral-700"
                              />
                            )}
                            {item.text && (
                              <p className="text-sm text-neutral-900 dark:text-neutral-100 break-words whitespace-pre-wrap">
                                {item.text}
                              </p>
                            )}
                            <div className="text-xs text-neutral-500 mt-1 font-mono">
                              {item.direction === 'local' ? 'Sent by this device' : `From ${item.senderDeviceName}`}
                              <span className="mx-2">·</span>
                              {item.contentType}
                              <span className="mx-2">·</span>
                              {formatRelativeTime(item.createdAt)}
                            </div>
                          </div>
                          {item.contentType === 'image/png' && item.imageBase64 ? (
                            <a
                              href={`data:image/png;base64,${item.imageBase64}`}
                              download={`kshare-clip-${item.clipId.slice(0, 8)}.png`}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 hover:bg-neutral-100 dark:hover:bg-neutral-800 shrink-0 cursor-pointer"
                            >
                              <Download className="w-3.5 h-3.5" />
                              Save PNG
                            </a>
                          ) : (
                            <button
                              type="button"
                              onClick={() => item.text && void navigator.clipboard.writeText(item.text)}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 hover:bg-neutral-100 dark:hover:bg-neutral-800 shrink-0 cursor-pointer"
                            >
                              <Copy className="w-3.5 h-3.5" />
                              Copy
                            </button>
                          )}
                        </div>
                      ))}
                  </div>
                )}
              </section>
            </div>
          )}

          {/* ================= HISTORY ================= */}
          {activeNav === 'history' && (
            <section className="rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-[#12151C] p-6">
              <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-neutral-200 dark:border-neutral-800">
                <h2 className="text-lg font-semibold text-neutral-900 dark:text-neutral-100">
                  Transfer History
                </h2>

                <div className="flex items-center gap-1 p-1 bg-neutral-100 dark:bg-[#0D1016] rounded-lg">
                  {(['all', 'send', 'receive'] as const).map((f) => (
                    <button
                      key={f}
                      type="button"
                      onClick={() => setHistoryFilter(f)}
                      className={`px-3 py-1.5 text-xs font-medium rounded-md capitalize cursor-pointer ${
                        historyFilter === f
                          ? 'bg-white dark:bg-[#181C24] text-neutral-900 dark:text-white shadow-sm'
                          : 'text-neutral-500 hover:text-neutral-900 dark:hover:text-neutral-200'
                      }`}
                    >
                      {f}
                    </button>
                  ))}
                </div>
              </div>

              {filteredHistory.length === 0 ? (
                <div className="py-12 text-center text-sm text-neutral-500">
                  No completed or past transfer records found.
                </div>
              ) : (
                <div className="divide-y divide-neutral-200 dark:divide-neutral-800">
                  {filteredHistory.map((h) => (
                    <div key={h.transferId} className="py-3.5 flex flex-wrap items-center justify-between gap-4">
                      <div className="min-w-0">
                        <div className="text-sm font-medium text-neutral-900 dark:text-neutral-100 truncate">
                          {h.files.length === 1 ? h.files[0].name : `${h.files.length} files`}
                        </div>
                        <div className="text-xs text-neutral-500 mt-0.5 flex flex-wrap items-center gap-2 font-mono tabular-nums">
                          <span>{h.direction === 'send' ? `To ${h.peerDeviceName}` : `From ${h.peerDeviceName}`}</span>
                          <span aria-hidden="true">·</span>
                          <span>{formatBytes(h.totalBytes)}</span>
                          <span aria-hidden="true">·</span>
                          <span>{formatTransportLabel(h.transport)}</span>
                          <span aria-hidden="true">·</span>
                          <span>{formatRelativeTime(h.createdAt)}</span>
                        </div>
                      </div>
                      <div className="flex items-center gap-2 text-xs font-medium shrink-0">
                        {h.verifiedSha256 ? (
                          <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                            <CheckCircle2 className="w-4 h-4" /> Verified
                          </span>
                        ) : (
                          <span className="text-neutral-500 capitalize">{h.state}</span>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>
          )}

          {/* ================= SETTINGS ================= */}
          {activeNav === 'settings' && (
            <section className="rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-[#12151C] p-6 space-y-6">
              <div className="pb-4 border-b border-neutral-200 dark:border-neutral-800">
                <h2 className="text-lg font-semibold text-neutral-900 dark:text-neutral-100">
                  Node Configuration & Performance
                </h2>
                <p className="text-sm text-neutral-500 dark:text-neutral-400 mt-0.5">
                  All settings persist locally in IndexedDB. No account is required for local transfers.
                </p>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                <div>
                  <label className="block text-xs font-medium text-neutral-600 dark:text-neutral-400 mb-1.5">
                    Device Display Name
                  </label>
                  <input
                    type="text"
                    value={settings.deviceName}
                    onChange={(e) => updateSettings({ deviceName: e.target.value })}
                    className="w-full px-3.5 py-2 text-sm rounded-lg bg-neutral-50 dark:bg-[#0D1016] border border-neutral-200 dark:border-neutral-700"
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-neutral-600 dark:text-neutral-400 mb-1.5">
                    Discovery Room / Mesh Group
                  </label>
                  <input
                    type="text"
                    value={settings.roomId}
                    onChange={(e) => updateSettings({ roomId: e.target.value })}
                    className="w-full px-3.5 py-2 text-sm font-mono rounded-lg bg-neutral-50 dark:bg-[#0D1016] border border-neutral-200 dark:border-neutral-700"
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-neutral-600 dark:text-neutral-400 mb-1.5">
                    Device Visibility
                  </label>
                  <select
                    value={settings.visibility}
                    onChange={(e) => updateSettings({ visibility: e.target.value as VisibilityMode })}
                    className="w-full px-3.5 py-2 text-sm rounded-lg bg-neutral-50 dark:bg-[#0D1016] border border-neutral-200 dark:border-neutral-700"
                  >
                    <option value="everyone">Visible to Everyone in Room</option>
                    <option value="trusted-only">Trusted Devices Only</option>
                    <option value="hidden">Hidden (Send Only)</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-neutral-600 dark:text-neutral-400 mb-1.5">
                    Incoming Transfer Acceptance Mode
                  </label>
                  <select
                    value={settings.acceptanceMode}
                    onChange={(e) =>
                      updateSettings({ acceptanceMode: e.target.value as AcceptanceMode })
                    }
                    className="w-full px-3.5 py-2 text-sm rounded-lg bg-neutral-50 dark:bg-[#0D1016] border border-neutral-200 dark:border-neutral-700"
                  >
                    <option value="always-ask">Always Ask Before Receiving</option>
                    <option value="auto-trusted">Auto-Accept from Explicitly Trusted Devices</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-neutral-600 dark:text-neutral-400 mb-1.5">
                    Stream Chunk Size
                  </label>
                  <select
                    value={settings.chunkSizeBytes}
                    onChange={(e) => updateSettings({ chunkSizeBytes: Number(e.target.value) })}
                    className="w-full px-3.5 py-2 text-sm font-mono rounded-lg bg-neutral-50 dark:bg-[#0D1016] border border-neutral-200 dark:border-neutral-700"
                  >
                    <option value={65536}>64 KiB (Low Memory / Mobile)</option>
                    <option value={262144}>256 KiB (Fast Pipelined Default)</option>
                    <option value={524288}>512 KiB (High-Speed LAN)</option>
                    <option value={1048576}>1 MiB (Maximum Bulk Throughput)</option>
                  </select>
                </div>

                <div className="md:col-span-2">
                  <label className="block text-xs font-medium text-neutral-600 dark:text-neutral-400 mb-1.5">
                    Custom Offline LAN / Desktop Coordinator URL (optional)
                  </label>
                  <input
                    type="text"
                    value={settings.customCoordinatorUrl || ''}
                    onChange={(e) => updateSettings({ customCoordinatorUrl: e.target.value })}
                    placeholder="Leave blank for default relay, or enter e.g. ws://192.168.1.42:3737/ws/kshare"
                    className="w-full px-3.5 py-2 text-sm font-mono rounded-lg bg-neutral-50 dark:bg-[#0D1016] border border-neutral-200 dark:border-neutral-700"
                  />
                  <p className="text-[11px] text-neutral-500 mt-1">
                    Point directly to a local K-SHARE Desktop Agent running with <code className="font-mono">--coordinator</code> to discover and stream offline over Wi-Fi / hotspot without internet access.
                  </p>
                </div>

                <div className="flex items-center justify-between p-4 rounded-xl bg-neutral-50 dark:bg-[#0D1016] border border-neutral-200 dark:border-neutral-800 md:col-span-2">
                  <div>
                    <div className="text-sm font-medium">Low-Power Mode</div>
                    <div className="text-xs text-neutral-500 mt-0.5">
                      Throttles gesture camera tracking to 8 FPS to conserve battery.
                    </div>
                  </div>
                  <input
                    type="checkbox"
                    checked={settings.lowPowerMode}
                    onChange={(e) => updateSettings({ lowPowerMode: e.target.checked })}
                    className="w-4 h-4 rounded text-blue-600 cursor-pointer"
                  />
                </div>
              </div>

              {/* Identity Key Rotation */}
              <div className="pt-5 border-t border-neutral-200 dark:border-neutral-800 flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h3 className="text-sm font-semibold text-neutral-900 dark:text-neutral-100">
                    Cryptographic Identity &amp; Key Rotation
                  </h3>
                  <p className="text-xs text-neutral-500 dark:text-neutral-400 mt-0.5 font-mono">
                    Epoch {keys?.keyEpoch || 1} · Fingerprint {keys?.fingerprint.slice(0, 16) || '...'} · HKDF-SHA256 / AES-256-GCM
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => void handleRotateIdentityKeys()}
                  className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 hover:bg-neutral-100 dark:hover:bg-neutral-800 cursor-pointer"
                >
                  <Lock className="w-3.5 h-3.5" />
                  Rotate Device Keys
                </button>
              </div>

              {/* App Installation & Share Sheet */}
              <div className="pt-5 border-t border-neutral-200 dark:border-neutral-800 flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h3 className="text-sm font-semibold text-neutral-900 dark:text-neutral-100">
                    App Installation &amp; System Share Sheet
                  </h3>
                  <p className="text-xs text-neutral-500 dark:text-neutral-400 mt-0.5">
                    Install K-SHARE onto your device to share documents, photos, and videos directly from other apps.
                  </p>
                </div>
                <PwaInstallButton variant="compact" />
              </div>

              {/* Native Platform Reference Status */}
              <div className="pt-5 border-t border-neutral-200 dark:border-neutral-800">
                <h3 className="text-sm font-semibold text-neutral-900 dark:text-neutral-100 mb-3">
                  Cross-Platform Ecosystem Targets
                </h3>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
                  <div className="p-3.5 rounded-lg border border-neutral-200 dark:border-neutral-800">
                    <div className="font-semibold">Web / Progressive Client</div>
                    <div className="text-emerald-500 mt-0.5">Active Runtime (WebRTC + WS + MediaPipe)</div>
                  </div>
                  <div className="p-3.5 rounded-lg border border-neutral-200 dark:border-neutral-800">
                    <div className="font-semibold">Android (Kotlin + Jetpack Compose)</div>
                    <div className="text-neutral-500 mt-0.5">Reference codebase in /android (BLE, Wi-Fi Direct, NSD, CameraX)</div>
                  </div>
                  <div className="p-3.5 rounded-lg border border-neutral-200 dark:border-neutral-800">
                    <div className="font-semibold">Desktop Daemon (Win / macOS / Linux)</div>
                    <div className="text-neutral-500 mt-0.5">Node daemon in /desktop + Swift/iOS specification in docs</div>
                  </div>
                </div>
              </div>
            </section>
          )}
        </main>
      </div>

      {/* ================= MODALS ================= */}
      <QrPairingModal
        open={qrModalOpen}
        localDevice={localDescriptor}
        onJoinRoom={(roomId) => updateSettings({ roomId })}
        onCreateDirectOffer={() => {
          if (!engineRef.current) throw new Error('Transfer engine initializing');
          return engineRef.current.createManualDirectOffer();
        }}
        onAcceptDirectOffer={(offerToken) => {
          if (!engineRef.current) throw new Error('Transfer engine initializing');
          return engineRef.current.acceptManualDirectOffer(offerToken);
        }}
        onCompleteDirectAnswer={(offerId, answerToken) => {
          if (!engineRef.current) throw new Error('Transfer engine initializing');
          return engineRef.current.completeManualDirectAnswer(offerId, answerToken);
        }}
        onClose={() => setQrModalOpen(false)}
      />

      <FilePreviewModal file={previewFile} onClose={() => setPreviewFile(null)} />

      {/* Incoming Transfer Request Modal (with Duplicate Conflict Resolution) */}
      {incomingOffer && (
        <div
          className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-label="Incoming Transfer Request"
        >
          <div className="w-full max-w-md rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-[#12151C] p-6 shadow-2xl space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 className="text-base font-semibold text-neutral-900 dark:text-neutral-100">
                  Incoming Transfer Request
                </h3>
                <p className="text-xs text-neutral-500 mt-0.5">
                  From <strong className="text-neutral-800 dark:text-neutral-200">{incomingOffer.senderName}</strong>
                  {' · '}
                  {incomingOffer.isTrusted ? 'Trusted Device' : 'Unpaired Device'}
                </p>
              </div>
              {incomingOffer.isTrusted ? (
                <ShieldCheck className="w-5 h-5 text-emerald-500 shrink-0" />
              ) : (
                <ShieldAlert className="w-5 h-5 text-amber-500 shrink-0" />
              )}
            </div>

            <div className="rounded-lg bg-neutral-50 dark:bg-[#0D1016] border border-neutral-200 dark:border-neutral-800 p-3.5 text-xs space-y-1.5">
              <div className="flex justify-between">
                <span className="text-neutral-500">Items</span>
                <span className="font-mono font-medium tabular-nums">
                  {incomingOffer.offer.files.length} ({formatBytes(incomingOffer.offer.totalBytes)})
                </span>
              </div>
              <div className="max-h-28 overflow-auto space-y-1 pt-1 border-t border-neutral-200 dark:border-neutral-800">
                {incomingOffer.offer.files.map((f) => (
                  <div key={f.fileId} className="truncate text-neutral-700 dark:text-neutral-300">
                    {f.relativePath || f.name}
                  </div>
                ))}
              </div>
            </div>

            {incomingOffer.hasDuplicateConflict && (
              <div className="p-3 rounded-lg border border-amber-500/40 bg-amber-500/10 text-xs space-y-2">
                <div className="font-semibold text-amber-700 dark:text-amber-300">
                  Duplicate filename conflict ({incomingOffer.conflictingNames.join(', ')})
                </div>
                <div className="flex items-center gap-2">
                  {(['rename', 'replace', 'skip'] as const).map((policy) => (
                    <button
                      key={policy}
                      type="button"
                      onClick={() => setConflictPolicy(policy)}
                      className={`px-2.5 py-1 rounded capitalize cursor-pointer ${
                        conflictPolicy === policy
                          ? 'bg-amber-600 text-white'
                          : 'bg-white dark:bg-neutral-800 text-neutral-700 dark:text-neutral-300'
                      }`}
                    >
                      {policy}
                    </button>
                  ))}
                </div>
              </div>
            )}

            <div className="flex items-center justify-end gap-2.5 pt-2">
              <button
                type="button"
                onClick={async () => {
                  await engineRef.current?.rejectIncomingOffer(incomingOffer.offer.transferId);
                  setIncomingOffer(null);
                }}
                className="px-4 py-2 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 hover:bg-neutral-100 dark:hover:bg-neutral-800 cursor-pointer"
              >
                Decline
              </button>
              <button
                type="button"
                onClick={async () => {
                  await engineRef.current?.acceptIncomingOffer(
                    incomingOffer.offer.transferId,
                    conflictPolicy
                  );
                  setIncomingOffer(null);
                  setActiveNav('transfers');
                }}
                className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 text-white cursor-pointer"
              >
                Accept & Receive
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Cryptographic SAS 6-Digit Pairing Verification Modal */}
      {pairingPrompt && (
        <div
          className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-label="Verify Device Pairing Code"
        >
          <div className="w-full max-w-sm rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-[#12151C] p-6 shadow-2xl space-y-4 text-center">
            <div className="mx-auto w-11 h-11 rounded-xl bg-blue-600/10 text-blue-500 flex items-center justify-center">
              <Lock className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-base font-semibold">Verify Pairing Code</h3>
              <p className="text-xs text-neutral-500 mt-1">
                Confirm this 6-digit SAS code matches on{' '}
                <strong className="text-neutral-800 dark:text-neutral-200">
                  {pairingPrompt.peer.deviceName}
                </strong>
                .
              </p>
            </div>

            <div className="py-3 px-4 rounded-xl bg-neutral-100 dark:bg-[#0D1016] border border-neutral-200 dark:border-neutral-800 font-mono text-2xl font-bold tracking-[0.25em] tabular-nums text-blue-600 dark:text-blue-400">
              {pairingPrompt.sasCode}
            </div>

            <div className="text-[11px] font-mono text-neutral-500 break-all">
              Key: {pairingPrompt.peer.fingerprint.slice(0, 24)}...
            </div>

            <div className="flex items-center justify-center gap-3 pt-2">
              <button
                type="button"
                onClick={async () => {
                  await engineRef.current?.confirmPairing(pairingPrompt.peer, false);
                  setPairingPrompt(null);
                }}
                className="px-4 py-2 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 cursor-pointer"
              >
                Reject
              </button>
              <button
                type="button"
                onClick={async () => {
                  await engineRef.current?.confirmPairing(pairingPrompt.peer, true);
                  setPairingPrompt(null);
                }}
                className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 text-white cursor-pointer"
              >
                Codes Match — Trust Device
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
