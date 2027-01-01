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
      <defs>
        <radialGradient id="kshareLogoBg" cx="50%" cy="46%" r="65%">
          <stop offset="0%" stopColor="#163A84" />
          <stop offset="65%" stopColor="#0C1B3D" />
          <stop offset="100%" stopColor="#070D1D" />
        </radialGradient>
        <linearGradient id="kshareLogoMark" x1="9" y1="10" x2="27" y2="26" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#FFFFFF" />
          <stop offset="60%" stopColor="#67E8F9" />
          <stop offset="100%" stopColor="#3B82F6" />
        </linearGradient>
      </defs>
      <rect width="36" height="36" rx="9" fill="url(#kshareLogoBg)" />
      <rect x="0.75" y="0.75" width="34.5" height="34.5" rx="8.25" stroke="#38BDF8" strokeOpacity="0.28" strokeWidth="1" />
      <path d="M13 8.8C15.8 6.4 20.2 6.4 23 8.8" stroke="#67E8F9" strokeWidth="1.6" strokeLinecap="round" opacity="0.9" />
      <path d="M13 27.2C15.8 29.6 20.2 29.6 23 27.2" stroke="#38BDF8" strokeWidth="1.6" strokeLinecap="round" opacity="0.82" />
      <path
        d="M11.5 12V24M11.5 18L19.2 12M14.8 15.4L19.6 24"
        stroke="url(#kshareLogoMark)"
        strokeWidth="2.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M17.4 18H25M22.2 14.8L25.4 18L22.2 21.2"
        stroke="#38BDF8"
        strokeWidth="2.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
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
