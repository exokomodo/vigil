// Who can release a device, and whether that still works after somebody loses their key.

import { escapeHtml, timeHtml } from "./readable.js";

/** Who can release a device, as the device last reported it. */
export interface ReleaseKeys {
  device_id: string;
  reported_at: number | null;
  version: number;
  threshold: number;
  holders: string[];
  release_not_before: number;
}

/** Whether a device could never be released again once one of its key holders lost their key. */
export function oneLostKeyLocks(holders: number, threshold: number): boolean {
  return holders <= threshold;
}

/** `known` is `undefined` if the device has not reported its key holders. Whoever left alone was not released by them. */
export function releaseKeysHtml(known: ReleaseKeys | undefined, isReleased: boolean, hasLeftAlone = false): string {
  if (isReleased && hasLeftAlone) return `<span class="badge badge-warn">Not released by key holders</span>`;
  if (isReleased) return `<span class="badge badge-info">Released</span>`;
  if (!known || known.holders.length === 0) {
    return `<span class="badge badge-warn">Release keys not reported</span>`;
  }
  const { holders, threshold, release_not_before: notBefore } = known;
  if (holders.length < threshold) {
    return `<span class="badge badge-bad">Cannot be released: only one key holder</span>`;
  }
  const needed = escapeHtml(`Release needs ${threshold} of ${holders.length} key holders`);
  const isWaiting = notBefore * 1000 > Date.now();
  const locks = oneLostKeyLocks(holders.length, threshold);
  const from = isWaiting ? `, from ${timeHtml(notBefore)}` : "";
  const badge = `<span class="badge ${isWaiting || locks ? "badge-warn" : "badge-ok"}">${needed}${from}</span>`;
  if (!locks) return badge;
  return `${badge}<div class="muted">If one of them loses their key, nobody can ever release this device. One more key holder prevents that. Until then, each of them needs a second copy of their key.</div>`;
}
