/**
 * Short notes at the bottom of the window: "Copied", "Synced". The suite's toast store: errors
 * stay until they are closed, the same note again counts up, at most five.
 */

import { createToasts } from '@uwusuite/design';

export const toasts = createToasts();

export function toast(text: string, tone: 'info' | 'error' = 'info') {
  toasts.show(text, { tone });
}
