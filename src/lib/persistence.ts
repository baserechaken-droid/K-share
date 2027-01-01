/**
 * K-SHARE Local-First IndexedDB Persistence Layer
 * Stores cryptographic device identity, trusted device registry,
 * persistent transfer manifests & received chunks (for interrupted transfer recovery),
 * transfer history, and local clipboard history—completely offline-capable.
 */

import type {
  AcceptanceMode,
  ClipboardSyncPayload,
  DevicePlatform,
  FileEntryManifest,
  TransferState,
  TransportType,
  VisibilityMode,
} from '../../shared/protocol/kshareProtocol.ts';
import type { StoredDeviceKeyPair } from './cryptoEngine.ts';

const DB_NAME = 'kshare_local_store_v1';
const DB_VERSION = 2;

export interface TrustedDeviceRecord {
  deviceId: string;
  deviceName: string;
  platform: DevicePlatform;
  fingerprint: string;
  publicKeySpki: string;
  ecdhPublicKeySpki: string;
  pairedAt: number;
  lastConnectedAt: number;
  autoAccept: boolean;
  revoked: boolean;
}

export interface TransferHistoryRecord {
  transferId: string;
  direction: 'send' | 'receive';
  peerDeviceId: string;
  peerDeviceName: string;
  files: FileEntryManifest[];
  totalBytes: number;
  transferredBytes: number;
  state: TransferState;
  transport: TransportType;
  initiatedByGesture: boolean;
  verifiedSha256: boolean;
  createdAt: number;
  updatedAt: number;
  completedAt?: number;
  errorMessage?: string;
}

export interface ResumableChunkRecord {
  id: string; // `${transferId}:${fileId}:${chunkIndex}`
  transferId: string;
  fileId: string;
  chunkIndex: number;
  data: Uint8Array;
  chunkSha256: string;
}

export interface ReceivedFileRecord {
  id: string; // `${transferId}:${fileId}`
  transferId: string;
  fileId: string;
  name: string;
  relativePath: string;
  mimeType: string;
  size: number;
  sha256: string;
  verified: boolean;
  senderDeviceName: string;
  receivedAt: number;
  blob: Blob;
}

export interface LocalSettingsRecord {
  id: 'user-settings';
  deviceName: string;
  roomId: string;
  visibility: VisibilityMode;
  acceptanceMode: AcceptanceMode;
  theme: 'dark' | 'light';
  lowPowerMode: boolean;
  gestureEnabled: boolean;
  clipboardSyncEnabled: boolean;
  autoDeleteClipboardMinutes: number;
  chunkSizeBytes: number;
  customCoordinatorUrl?: string;
}

export interface PendingReceiveRecord {
  transferId: string;
  senderDeviceId: string;
  conflictPolicy: 'ask' | 'replace' | 'rename' | 'skip';
  offer: import('../../shared/protocol/kshareProtocol.ts').TransferOfferPayload;
  updatedAt: number;
}

export type LocalClipboardItem = ClipboardSyncPayload & {
  senderDeviceId: string;
  senderDeviceName: string;
  direction: 'local' | 'remote';
};

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains('identity')) {
        db.createObjectStore('identity', { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains('settings')) {
        db.createObjectStore('settings', { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains('trustedDevices')) {
        db.createObjectStore('trustedDevices', { keyPath: 'deviceId' });
      }
      if (!db.objectStoreNames.contains('transferHistory')) {
        db.createObjectStore('transferHistory', { keyPath: 'transferId' });
      }
      if (!db.objectStoreNames.contains('resumableChunks')) {
        const store = db.createObjectStore('resumableChunks', { keyPath: 'id' });
        store.createIndex('byTransferFile', ['transferId', 'fileId'], { unique: false });
      }
      if (!db.objectStoreNames.contains('receivedFiles')) {
        db.createObjectStore('receivedFiles', { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains('clipboardHistory')) {
        db.createObjectStore('clipboardHistory', { keyPath: 'clipId' });
      }
      if (!db.objectStoreNames.contains('pendingReceiveOffers')) {
        db.createObjectStore('pendingReceiveOffers', { keyPath: 'transferId' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbGet<T>(storeName: string, key: IDBValidKey): Promise<T | undefined> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readonly');
    const req = tx.objectStore(storeName).get(key);
    req.onsuccess = () => resolve(req.result as T | undefined);
    req.onerror = () => reject(req.error);
  });
}

async function idbPut<T>(storeName: string, value: T): Promise<void> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readwrite');
    tx.objectStore(storeName).put(value);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

async function idbGetAll<T>(storeName: string): Promise<T[]> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readonly');
    const req = tx.objectStore(storeName).getAll();
    req.onsuccess = () => resolve((req.result as T[]) || []);
    req.onerror = () => reject(req.error);
  });
}

async function idbDelete(storeName: string, key: IDBValidKey): Promise<void> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readwrite');
    tx.objectStore(storeName).delete(key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function loadDeviceKeyPair(): Promise<StoredDeviceKeyPair | undefined> {
  const rec = await idbGet<{ id: string; keys: StoredDeviceKeyPair }>('identity', 'primary');
  return rec?.keys;
}

export async function saveDeviceKeyPair(keys: StoredDeviceKeyPair): Promise<void> {
  await idbPut('identity', { id: 'primary', keys });
}

export async function loadSettings(): Promise<LocalSettingsRecord | undefined> {
  return await idbGet<LocalSettingsRecord>('settings', 'user-settings');
}

export async function saveSettings(settings: LocalSettingsRecord): Promise<void> {
  await idbPut('settings', settings);
}

export async function getTrustedDevices(): Promise<TrustedDeviceRecord[]> {
  return await idbGetAll<TrustedDeviceRecord>('trustedDevices');
}

export async function upsertTrustedDevice(device: TrustedDeviceRecord): Promise<void> {
  await idbPut('trustedDevices', device);
}

export async function removeTrustedDevice(deviceId: string): Promise<void> {
  await idbDelete('trustedDevices', deviceId);
}

export async function getTransferHistory(): Promise<TransferHistoryRecord[]> {
  const list = await idbGetAll<TransferHistoryRecord>('transferHistory');
  return list.sort((a, b) => b.createdAt - a.createdAt);
}

export async function saveTransferRecord(record: TransferHistoryRecord): Promise<void> {
  await idbPut('transferHistory', record);
}

export async function saveChunkForResume(chunk: ResumableChunkRecord): Promise<void> {
  await idbPut('resumableChunks', chunk);
}

export async function getChunksForTransferFile(
  transferId: string,
  fileId: string
): Promise<ResumableChunkRecord[]> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction('resumableChunks', 'readonly');
    const idx = tx.objectStore('resumableChunks').index('byTransferFile');
    const req = idx.getAll([transferId, fileId]);
    req.onsuccess = () => {
      const list = (req.result as ResumableChunkRecord[]) || [];
      resolve(list.sort((a, b) => a.chunkIndex - b.chunkIndex));
    };
    req.onerror = () => reject(req.error);
  });
}

export async function clearChunksForTransfer(transferId: string): Promise<void> {
  const all = await idbGetAll<ResumableChunkRecord>('resumableChunks');
  const db = await openDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction('resumableChunks', 'readwrite');
    const store = tx.objectStore('resumableChunks');
    for (const item of all) {
      if (item.transferId === transferId) {
        store.delete(item.id);
      }
    }
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function saveReceivedFile(file: ReceivedFileRecord): Promise<void> {
  await idbPut('receivedFiles', file);
}

export async function getReceivedFiles(): Promise<ReceivedFileRecord[]> {
  const list = await idbGetAll<ReceivedFileRecord>('receivedFiles');
  return list.sort((a, b) => b.receivedAt - a.receivedAt);
}

export async function deleteReceivedFile(id: string): Promise<void> {
  await idbDelete('receivedFiles', id);
}

export async function saveClipboardItem(item: LocalClipboardItem): Promise<void> {
  await idbPut('clipboardHistory', item);
}

export async function getClipboardHistory(): Promise<LocalClipboardItem[]> {
  const list = await idbGetAll<LocalClipboardItem>('clipboardHistory');
  const now = Date.now();
  return list
    .filter((i) => i.expiresAt > now)
    .sort((a, b) => b.createdAt - a.createdAt);
}

export async function clearClipboardHistory(): Promise<void> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction('clipboardHistory', 'readwrite');
    tx.objectStore('clipboardHistory').clear();
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function savePendingReceiveOffer(rec: PendingReceiveRecord): Promise<void> {
  await idbPut('pendingReceiveOffers', rec);
}

export async function getPendingReceiveOffers(): Promise<PendingReceiveRecord[]> {
  return await idbGetAll<PendingReceiveRecord>('pendingReceiveOffers');
}

export async function deletePendingReceiveOffer(transferId: string): Promise<void> {
  await idbDelete('pendingReceiveOffers', transferId);
}

