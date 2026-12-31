import React from 'react';
import {
  ArrowDownLeft,
  ArrowUpRight,
  CheckCircle2,
  Folder,
  Pause,
  Play,
  ShieldCheck,
  X,
  XCircle,
} from 'lucide-react';
import type { ActiveTransferSession } from '../lib/transferEngine.ts';
import {
  formatBytes,
  formatEta,
  formatSpeed,
  formatTransportLabel,
} from './Formatters.tsx';

interface TransferRowProps {
  session: ActiveTransferSession;
  onPause: (id: string) => void;
  onResume: (id: string) => void;
  onCancel: (id: string) => void;
}

export const TransferRow: React.FC<TransferRowProps> = ({
  session,
  onPause,
  onResume,
  onCancel,
}) => {
  const pct =
    session.totalBytes > 0
      ? Math.min(100, Math.round((session.transferredBytes / session.totalBytes) * 100))
      : 0;
  const remainingBytes = Math.max(0, session.totalBytes - session.transferredBytes);
  const isActive =
    session.state === 'transferring' ||
    session.state === 'paused' ||
    session.state === 'awaiting-acceptance' ||
    session.state === 'verifying';

  return (
    <div className="py-4 border-b border-neutral-200 dark:border-neutral-800 last:border-b-0">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3 min-w-0">
          <div className="w-10 h-10 rounded-lg bg-neutral-100 dark:bg-[#181C24] border border-neutral-200 dark:border-neutral-800 flex items-center justify-center shrink-0 text-blue-500">
            {session.isFolderBundle ? (
              <Folder className="w-5 h-5" />
            ) : session.direction === 'send' ? (
              <ArrowUpRight className="w-5 h-5" />
            ) : (
              <ArrowDownLeft className="w-5 h-5" />
            )}
          </div>

          <div className="min-w-0">
            <div className="text-sm font-semibold text-neutral-900 dark:text-neutral-100 truncate">
              {session.folderName ||
                (session.files.length === 1
                  ? session.files[0].name
                  : `${session.files.length} files`)}
            </div>
            <div className="text-xs text-neutral-500 dark:text-neutral-400 mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5">
              <span>
                {session.direction === 'send' ? 'To' : 'From'}{' '}
                <strong className="font-medium text-neutral-700 dark:text-neutral-200">
                  {session.peerDeviceName}
                </strong>
              </span>
              <span aria-hidden="true">·</span>
              <span>{formatTransportLabel(session.transport)}</span>
              {session.encrypted && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                    <ShieldCheck className="w-3 h-3" /> E2EE
                  </span>
                </>
              )}
              {session.initiatedByGesture && (
                <>
                  <span aria-hidden="true">·</span>
                  <span>Gesture initiated</span>
                </>
              )}
            </div>
          </div>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          <div className="text-right font-mono tabular-nums">
            <div className="text-xs font-medium text-neutral-900 dark:text-neutral-100">
              {session.state === 'completed'
                ? 'Verified Complete'
                : session.state === 'failed'
                  ? 'Failed'
                  : session.state === 'cancelled'
                    ? 'Cancelled'
                    : session.state === 'rejected'
                      ? 'Declined'
                      : session.state === 'awaiting-acceptance'
                        ? 'Awaiting Approval'
                        : session.state === 'verifying'
                          ? 'Verifying SHA-256'
                          : formatSpeed(session.measuredBytesPerSec)}
            </div>
            <div className="text-[11px] text-neutral-500">
              {formatBytes(session.transferredBytes)} / {formatBytes(session.totalBytes)}
              {session.state === 'transferring' && (
                <> · {formatBytes(remainingBytes)} left · {formatEta(session.estimatedSecondsRemaining)}</>
              )}
            </div>
          </div>

          {isActive ? (
            <div className="flex items-center gap-1.5">
              {session.state === 'transferring' && (
                <button
                  type="button"
                  onClick={() => onPause(session.transferId)}
                  aria-label="Pause transfer"
                  className="p-2 rounded-lg border border-neutral-200 dark:border-neutral-700 text-neutral-700 dark:text-neutral-200 hover:bg-neutral-100 dark:hover:bg-neutral-800 cursor-pointer"
                >
                  <Pause className="w-3.5 h-3.5" />
                </button>
              )}
              {session.state === 'paused' && (
                <button
                  type="button"
                  onClick={() => onResume(session.transferId)}
                  aria-label="Resume transfer"
                  className="p-2 rounded-lg border border-neutral-200 dark:border-neutral-700 text-blue-500 hover:bg-neutral-100 dark:hover:bg-neutral-800 cursor-pointer"
                >
                  <Play className="w-3.5 h-3.5" />
                </button>
              )}
              <button
                type="button"
                onClick={() => onCancel(session.transferId)}
                aria-label="Cancel transfer"
                className="p-2 rounded-lg border border-neutral-200 dark:border-neutral-700 text-red-500 hover:bg-red-50 dark:hover:bg-red-950/40 cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          ) : session.state === 'completed' ? (
            <CheckCircle2 className="w-5 h-5 text-emerald-500 shrink-0" />
          ) : (
            <XCircle className="w-5 h-5 text-red-500 shrink-0" />
          )}
        </div>
      </div>

      {/* Progress Track */}
      <div className="mt-3 flex items-center gap-3">
        <div className="flex-1 h-1.5 rounded-full bg-neutral-200 dark:bg-neutral-800 overflow-hidden">
          <div
            className={`h-full transition-[width] duration-150 ${
              session.state === 'completed'
                ? 'bg-emerald-500'
                : session.state === 'failed' || session.state === 'cancelled' || session.state === 'rejected'
                  ? 'bg-red-500'
                  : session.state === 'paused'
                    ? 'bg-amber-500'
                    : 'bg-blue-600'
            }`}
            style={{ width: `${pct}%` }}
          />
        </div>
        <span className="text-xs font-mono tabular-nums text-neutral-500 w-10 text-right">
          {pct}%
        </span>
      </div>

      {session.errorMessage && (
        <div className="mt-2 text-xs text-red-500">{session.errorMessage}</div>
      )}
    </div>
  );
};
