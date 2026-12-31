import React from 'react';
import {
  Globe,
  Laptop,
  Monitor,
  Smartphone,
  Tablet,
  Terminal,
} from 'lucide-react';
import type { DevicePlatform, TransportType } from '../../shared/protocol/kshareProtocol.ts';

export function KShareLogo({ className = 'w-7 h-7' }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 36 36"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <rect
        x="2"
        y="2"
        width="32"
        height="32"
        rx="8"
        className="fill-blue-600/15 stroke-blue-500"
        strokeWidth="1.75"
      />
      <path
        d="M12 10V26M12 18L22 10M15.5 15.2L23.5 26"
        className="stroke-blue-500 dark:stroke-blue-400"
        strokeWidth="2.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="24" cy="10" r="2.2" className="fill-sky-400" />
    </svg>
  );
}

export function PlatformIcon({
  platform,
  className = 'w-4 h-4',
}: {
  platform: DevicePlatform;
  className?: string;
}) {
  switch (platform) {
    case 'android':
    case 'ios':
      return <Smartphone className={className} />;
    case 'ipados':
      return <Tablet className={className} />;
    case 'macos':
      return <Laptop className={className} />;
    case 'windows':
      return <Monitor className={className} />;
    case 'linux':
      return <Terminal className={className} />;
    default:
      return <Globe className={className} />;
  }
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  const val = bytes / Math.pow(1024, i);
  return `${val >= 100 || i === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[i]}`;
}

export function formatSpeed(bytesPerSec: number): string {
  if (!Number.isFinite(bytesPerSec) || bytesPerSec <= 0) return 'Measuring...';
  return `${formatBytes(bytesPerSec)}/s`;
}

export function formatEta(seconds: number | null): string {
  if (seconds === null || !Number.isFinite(seconds) || seconds < 0) return 'Calculating';
  if (seconds < 1) return '< 1s';
  if (seconds < 60) return `${Math.ceil(seconds)}s`;
  const mins = Math.floor(seconds / 60);
  const rem = Math.ceil(seconds % 60);
  return `${mins}m ${rem}s`;
}

export function formatTransportLabel(transport: TransportType): string {
  switch (transport) {
    case 'webrtc-datachannel':
      return 'WebRTC Direct P2P';
    case 'wifi-p2p-direct':
      return 'Wi-Fi Direct';
    case 'local-wifi-quic':
      return 'Local QUIC / TLS 1.3';
    case 'local-wifi-tcp':
      return 'Local TCP / TLS';
    case 'websocket-relay':
      return 'Encrypted WS Relay';
    case 'ble-discovery':
      return 'BLE Discovery';
  }
}

export function formatRelativeTime(ts: number): string {
  const diff = Math.max(0, Date.now() - ts);
  if (diff < 60_000) return 'Just now';
  if (diff < 3_600_000) return `${Math.floor(diff / 60_000)}m ago`;
  if (diff < 86_400_000) return `${Math.floor(diff / 3_600_000)}h ago`;
  return new Date(ts).toLocaleDateString();
}
