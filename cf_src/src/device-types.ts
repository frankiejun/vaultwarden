/**
 * Device type ids and display names, mirroring upstream's `DeviceType`
 * (src/db/models/device.rs). Clients send the numeric id as `deviceType`.
 *
 * Unknown values fall back to "Unknown Browser", as upstream's `from_i32` does.
 */
const DEVICE_TYPE_NAMES: Record<number, string> = {
  0: 'Android',
  1: 'iOS',
  2: 'Chrome Extension',
  3: 'Firefox Extension',
  4: 'Opera Extension',
  5: 'Edge Extension',
  6: 'Windows',
  7: 'macOS',
  8: 'Linux',
  9: 'Chrome',
  10: 'Firefox',
  11: 'Opera',
  12: 'Edge',
  13: 'Internet Explorer',
  14: 'Unknown Browser',
  15: 'Android',
  16: 'UWP',
  17: 'Safari',
  18: 'Vivaldi',
  19: 'Vivaldi Extension',
  20: 'Safari Extension',
  21: 'SDK',
  22: 'Server',
  23: 'Windows CLI',
  24: 'macOS CLI',
  25: 'Linux CLI',
  26: 'DuckDuckGo',
};

const UNKNOWN_BROWSER = 'Unknown Browser';

/** The display name for a device type id, for use in user-facing mail. */
export function deviceTypeName(value: number | null | undefined): string {
  if (value === null || value === undefined) return UNKNOWN_BROWSER;
  return DEVICE_TYPE_NAMES[value] ?? UNKNOWN_BROWSER;
}
