import React, { useEffect, useMemo, useState } from 'react';
import {
  Archive,
  Eye,
  File as FileIcon,
  FileCode,
  FileText,
  Film,
  Image as ImageIcon,
  Music,
  X,
} from 'lucide-react';
import { formatBytes } from './Formatters.tsx';

interface MixedQueueListProps {
  files: File[];
  onPreview: (file: File) => void;
  onRemove: (index: number) => void;
  onClear: () => void;
}

function classifyFileCategory(file: File): 'image' | 'video' | 'audio' | 'archive' | 'code' | 'document' | 'other' {
  const t = file.type.toLowerCase();
  const n = file.name.toLowerCase();
  if (t.startsWith('image/') || /\.(png|jpe?g|webp|gif|svg|heic|avif)$/.test(n)) return 'image';
  if (t.startsWith('video/') || /\.(mp4|mov|mkv|webm|avi|m4v)$/.test(n)) return 'video';
  if (t.startsWith('audio/') || /\.(mp3|wav|flac|aac|ogg|m4a)$/.test(n)) return 'audio';
  if (/\.(zip|tar|gz|7z|rar)$/.test(n)) return 'archive';
  if (/\.(ts|tsx|js|jsx|kt|swift|py|rs|go|java|cpp|c|json|yml|yaml|xml|html|css|md)$/.test(n)) return 'code';
  if (/\.(pdf|docx?|xlsx?|pptx?|txt|csv|rtf)$/.test(n) || t.includes('pdf')) return 'document';
  return 'other';
}

const FileThumbnail: React.FC<{ file: File }> = ({ file }) => {
  const category = classifyFileCategory(file);
  const [thumbUrl, setThumbUrl] = useState<string | null>(null);

  useEffect(() => {
    if (category !== 'image' || file.size > 20 * 1024 * 1024) {
      setThumbUrl(null);
      return;
    }
    const url = URL.createObjectURL(file);
    setThumbUrl(url);
    return () => URL.revokeObjectURL(url);
  }, [file, category]);

  if (thumbUrl) {
    return (
      <img
        src={thumbUrl}
        alt={file.name}
        className="w-9 h-9 rounded-lg object-cover border border-neutral-200 dark:border-neutral-700 shrink-0"
      />
    );
  }

  return (
    <div className="w-9 h-9 rounded-lg bg-neutral-100 dark:bg-[#181C24] border border-neutral-200 dark:border-neutral-800 flex items-center justify-center text-blue-500 shrink-0">
      {category === 'image' ? (
        <ImageIcon className="w-4 h-4" />
      ) : category === 'video' ? (
        <Film className="w-4 h-4" />
      ) : category === 'audio' ? (
        <Music className="w-4 h-4" />
      ) : category === 'archive' ? (
        <Archive className="w-4 h-4" />
      ) : category === 'code' ? (
        <FileCode className="w-4 h-4" />
      ) : category === 'document' ? (
        <FileText className="w-4 h-4" />
      ) : (
        <FileIcon className="w-4 h-4" />
      )}
    </div>
  );
};

export const MixedQueueList: React.FC<MixedQueueListProps> = ({
  files,
  onPreview,
  onRemove,
  onClear,
}) => {
  const summary = useMemo(() => {
    const counts: Record<string, number> = {};
    let totalBytes = 0;
    for (const f of files) {
      totalBytes += f.size;
      const cat = classifyFileCategory(f);
      counts[cat] = (counts[cat] || 0) + 1;
    }
    const parts: string[] = [];
    if (counts.video) parts.push(`${counts.video} Video${counts.video > 1 ? 's' : ''}`);
    if (counts.image) parts.push(`${counts.image} Photo${counts.image > 1 ? 's' : ''}`);
    if (counts.document) parts.push(`${counts.document} Doc${counts.document > 1 ? 's' : ''}`);
    if (counts.audio) parts.push(`${counts.audio} Audio`);
    if (counts.archive) parts.push(`${counts.archive} Archive${counts.archive > 1 ? 's' : ''}`);
    if (counts.code) parts.push(`${counts.code} Code`);
    if (counts.other) parts.push(`${counts.other} Other`);
    return {
      totalBytes,
      breakdown: parts.join(' · '),
    };
  }, [files]);

  if (files.length === 0) return null;

  return (
    <div className="mt-5 pt-4 border-t border-neutral-200 dark:border-neutral-800 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-neutral-500">
        <div className="font-mono tabular-nums">
          <strong className="text-neutral-800 dark:text-neutral-200">{files.length} queued</strong>
          <span className="mx-2">·</span>
          <span>{formatBytes(summary.totalBytes)}</span>
          {summary.breakdown && (
            <>
              <span className="mx-2">·</span>
              <span className="font-sans">{summary.breakdown}</span>
            </>
          )}
        </div>
        <button
          type="button"
          onClick={onClear}
          className="text-red-500 hover:underline cursor-pointer"
        >
          Clear Queue
        </button>
      </div>

      <div className="divide-y divide-neutral-200 dark:divide-neutral-800 max-h-64 overflow-auto">
        {files.map((file, idx) => {
          const rel =
            (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
          return (
            <div
              key={`${rel}-${file.size}-${idx}`}
              className="py-2.5 flex items-center justify-between gap-3"
            >
              <div className="flex items-center gap-3 min-w-0">
                <FileThumbnail file={file} />
                <div className="min-w-0">
                  <div className="text-xs font-medium text-neutral-800 dark:text-neutral-200 truncate">
                    {rel}
                  </div>
                  <div className="text-[11px] font-mono tabular-nums text-neutral-500">
                    {formatBytes(file.size)} · {file.type || 'binary'}
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-1.5 shrink-0">
                <button
                  type="button"
                  onClick={() => onPreview(file)}
                  aria-label={`Preview ${file.name}`}
                  className="p-2 rounded-lg text-neutral-500 hover:text-blue-500 hover:bg-neutral-100 dark:hover:bg-neutral-800 cursor-pointer"
                >
                  <Eye className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => onRemove(idx)}
                  aria-label={`Remove ${file.name}`}
                  className="p-2 rounded-lg text-neutral-500 hover:text-red-500 hover:bg-neutral-100 dark:hover:bg-neutral-800 cursor-pointer"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
