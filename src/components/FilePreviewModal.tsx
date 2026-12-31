import React, { useEffect, useState } from 'react';
import { Download, FileCode, FileText, Image as ImageIcon, X } from 'lucide-react';
import { formatBytes } from './Formatters.tsx';

interface FilePreviewModalProps {
  file: {
    name: string;
    mimeType: string;
    size: number;
    sha256?: string;
    blob: Blob;
  } | null;
  onClose: () => void;
}

export const FilePreviewModal: React.FC<FilePreviewModalProps> = ({ file, onClose }) => {
  const [objectUrl, setObjectUrl] = useState<string | null>(null);
  const [textPreview, setTextPreview] = useState<string | null>(null);

  useEffect(() => {
    if (!file) {
      setObjectUrl(null);
      setTextPreview(null);
      return;
    }
    const isImage = file.mimeType.startsWith('image/');
    const isText =
      file.mimeType.startsWith('text/') ||
      /\.(json|ts|tsx|js|jsx|kt|swift|md|txt|csv|xml|yml|yaml|py|rs|go|css|html)$/i.test(file.name);

    if (isImage) {
      const url = URL.createObjectURL(file.blob);
      setObjectUrl(url);
      return () => URL.revokeObjectURL(url);
    }

    if (isText && file.size <= 512 * 1024) {
      file.blob.text().then((t) => setTextPreview(t.slice(0, 16_000)));
    }
  }, [file]);

  if (!file) return null;

  const triggerDownload = () => {
    const url = URL.createObjectURL(file.blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = file.name;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label={`Preview ${file.name}`}
    >
      <div className="w-full max-w-2xl rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-[#12151C] overflow-hidden shadow-2xl">
        <div className="flex items-center justify-between gap-4 px-5 py-4 border-b border-neutral-200 dark:border-neutral-800">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-9 h-9 rounded-lg bg-blue-600/10 text-blue-500 flex items-center justify-center shrink-0">
              {file.mimeType.startsWith('image/') ? (
                <ImageIcon className="w-4 h-4" />
              ) : textPreview !== null ? (
                <FileCode className="w-4 h-4" />
              ) : (
                <FileText className="w-4 h-4" />
              )}
            </div>
            <div className="min-w-0">
              <div className="text-sm font-semibold text-neutral-900 dark:text-neutral-100 truncate">
                {file.name}
              </div>
              <div className="text-xs text-neutral-500 font-mono tabular-nums truncate">
                {formatBytes(file.size)} · {file.mimeType || 'application/octet-stream'}
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={triggerDownload}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 text-white cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              Save
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close preview"
              className="p-2 rounded-lg text-neutral-500 hover:bg-neutral-100 dark:hover:bg-neutral-800 cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        <div className="p-5 max-h-[65vh] overflow-auto bg-neutral-50 dark:bg-[#0B0D11]">
          {objectUrl ? (
            <img
              src={objectUrl}
              alt={file.name}
              className="max-h-[55vh] mx-auto rounded-lg object-contain"
            />
          ) : textPreview !== null ? (
            <pre className="text-xs font-mono text-neutral-800 dark:text-neutral-200 whitespace-pre-wrap break-words leading-relaxed">
              {textPreview}
            </pre>
          ) : (
            <div className="py-12 text-center text-sm text-neutral-500">
              Binary file preview is unavailable for this format. Use Save to open locally.
            </div>
          )}

          {file.sha256 && (
            <div className="mt-4 pt-3 border-t border-neutral-200 dark:border-neutral-800 text-[11px] font-mono text-neutral-500 break-all">
              SHA-256: {file.sha256}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
