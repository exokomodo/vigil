// Who can release a device, and whether that still works after somebody loses their key.

import { escapeHtml, timeHtml } from "./readable.js";
import { oneLostKeyLocks } from "./sign-holders.js";

/** Who can release a device, as the device last reported it. */
export interface ReleaseKeys {
  device_id: string;
  reported_at: number | null;
  version: number;
  threshold: number;
  holders: string[];
  release_not_before: number;
}

/** `known` is `undefined` if the device has not reported its key holders. Whoever left alone was not released by them. */
export function releaseKeysHtml(known: ReleaseKeys | undefined, isReleased: boolean, hasLeftAlone = false): string {
  return releaseKeysBadgeHtml(known, isReleased, hasLeftAlone) + releaseKeysHintHtml(known, isReleased);
}

/** What to do where one lost key would lock the device for good. */
export function releaseKeysHintHtml(known: ReleaseKeys | undefined, isReleased: boolean): string {
  if (isReleased || !known || known.holders.length === 0 || known.holders.length < known.threshold) return "";
  if (!oneLostKeyLocks(known.holders.length, known.threshold)) return "";
  return `<div class="muted">If one of the key holders loses their key, nobody can ever release this device. One more key holder prevents that. Until then, each of them needs a second copy of their key.</div>`;
}

export function releaseKeysBadgeHtml(known: ReleaseKeys | undefined, isReleased: boolean, hasLeftAlone = false): string {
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
  return `<span class="badge ${isWaiting || locks ? "badge-warn" : "badge-ok"}">${needed}${from}</span>`;
}
