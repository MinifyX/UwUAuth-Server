import { Dialog } from '@uwusuite/design';
import type { ReactNode } from 'react';

type ModalProps = {
  title: string;
  /** Security warnings get their own look, so they never blend in with routine dialogs. */
  tone?: 'default' | 'warning';
  /** Pickers and QR codes need more room. */
  size?: 'default' | 'wide';
  onCancel: () => void;
  children: ReactNode;
  footer?: ReactNode;
};

/**
 * A dialog: the package's `Dialog`, open while mounted. Escape and the X cancel, a click beside it
 * doesn't; focus, stacking and the toasts on top come from the package.
 */
export function Modal({
  title,
  tone = 'default',
  size = 'default',
  onCancel,
  children,
  footer,
}: ModalProps) {
  return (
    <Dialog
      open
      onClose={onCancel}
      title={title}
      tone={tone}
      width={size === 'wide' ? 'md' : 'sm'}
      footer={footer}
      padded
    >
      <div className="modal-body">{children}</div>
    </Dialog>
  );
}
