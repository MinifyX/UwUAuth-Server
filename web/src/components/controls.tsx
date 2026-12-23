import { Segmented as PackageSegmented, Switch } from '@uwusuite/design';
import { useState, type ReactNode } from 'react';
import { errorText } from '../lib/errors';
import { toast } from '../lib/toast';

/** One setting: a label, an optional explanation and its control. */
export function Row({
  label,
  description,
  children,
}: {
  label: ReactNode;
  description?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="setting-row">
      <div className="setting-text">
        <p className="setting-label">{label}</p>
        {description && <div className="setting-description">{description}</div>}
      </div>
      {children && <div className="setting-control">{children}</div>}
    </div>
  );
}

/** The package's segmented control; `wide` fills the row. */
export function Segmented<T extends string | number>({
  wide,
  ...props
}: {
  label: string;
  value: T;
  options: { value: T; label: string }[];
  onChange: (value: T) => void;
  wide?: boolean;
}) {
  return (
    <span className={wide ? 'uwu-pkg segmented-wide' : 'uwu-pkg pkg-slot'}>
      <PackageSegmented {...props} />
    </span>
  );
}

/** The package's switch. */
export function Toggle(props: {
  label: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean;
}) {
  return (
    <span className="uwu-pkg pkg-slot">
      <Switch {...props} />
    </span>
  );
}

export type Result = { tone: 'info' | 'error'; text: string } | null;

export function ResultLine({ result }: { result: Result }) {
  if (!result) return null;
  return (
    <p className="setting-result" data-tone={result.tone} role="status">
      {result.text}
    </p>
  );
}

export function FormError({ error }: { error: string | null }) {
  if (!error) return null;
  return (
    <p className="form-error" role="alert">
      {error}
    </p>
  );
}

/**
 * Something that runs on a click: busy while it runs, and what went wrong as a toast. Returns
 * the runner and whether one is running, so a button can say so.
 */
export function useAction(): [(work: () => Promise<unknown>) => Promise<boolean>, boolean] {
  const [busy, setBusy] = useState(false);
  const run = async (work: () => Promise<unknown>) => {
    setBusy(true);
    try {
      await work();
      return true;
    } catch (error) {
      toast(errorText(error), 'error');
      return false;
    } finally {
      setBusy(false);
    }
  };
  return [run, busy];
}

/** A section of a page: a heading, a line on what it is for, and its content in a card. */
export function Section({
  title,
  lead,
  actions,
  children,
  id,
}: {
  title: string;
  lead?: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
  id?: string;
}) {
  return (
    <section className="section" id={id}>
      <div className="section-head">
        <h2 className="section-title">{title}</h2>
        {actions && <div className="section-actions">{actions}</div>}
      </div>
      {lead && <p className="section-lead">{lead}</p>}
      {children && <div className="card">{children}</div>}
    </section>
  );
}
