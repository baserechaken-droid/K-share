/**
 * K-SHARE Service Worker Share Target Handler
 * Intercepts OS Share Sheet POST requests (/share-target) containing any shared
 * documents, images, videos, audio, archives, or links, stores them locally in
 * IndexedDB, and opens K-SHARE directly into the Send queue.
 */

const SHARED_DB_NAME = 'kshare_shared_inbox_v1';
const SHARED_STORE = 'pendingShares';

function openSharedDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(SHARED_DB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(SHARED_STORE)) {
        db.createObjectStore(SHARED_STORE, { keyPath: 'id' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function savePendingShare(record) {
  const db = await openSharedDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(SHARED_STORE, 'readwrite');
    tx.objectStore(SHARED_STORE).put(record);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (event.request.method === 'POST' && url.pathname === '/share-target') {
    event.respondWith(
      (async () => {
        try {
          const formData = await event.request.formData();
          const files = formData.getAll('shared_files').filter((f) => f && typeof f.arrayBuffer === 'function' && f.size > 0);
          const title = String(formData.get('title') || '');
          const text = String(formData.get('text') || '');
          const sharedUrl = String(formData.get('url') || '');

          const serializedFiles = [];
          for (const f of files) {
            const buf = await f.arrayBuffer();
            serializedFiles.push({
              name: f.name || 'shared-file',
              type: f.type || 'application/octet-stream',
              lastModified: f.lastModified || Date.now(),
              buffer: buf,
            });
          }

          await savePendingShare({
            id: `share-${Date.now()}`,
            createdAt: Date.now(),
            title,
            text,
            url: sharedUrl,
            files: serializedFiles,
          });
        } catch (err) {
          console.error('[K-SHARE SW] Share target error:', err);
        }
        return Response.redirect('/?shared=1', 303);
      })()
    );
  }
});
