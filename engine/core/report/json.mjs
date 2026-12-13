/**
 * JSON formatter for V2 `ScanResult`.
 */

export function formatJsonReport(scanResult, { pretty = true } = {}) {
  return `${JSON.stringify(scanResult, null, pretty ? 2 : 0)}\n`;
}
