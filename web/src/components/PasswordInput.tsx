import { PasswordInput as SuitePasswordInput, type PasswordInputProps } from '@uwusuite/design';

/**
 * The suite's password field (eye to peek, Caps Lock note) with this app's `onChange(value)`.
 * `uwu-pkg` keeps the app's own button look off its eye.
 */
export function PasswordInput({
  onChange,
  label,
  invalid,
  describedBy,
  autoComplete = 'current-password',
  ...rest
}: Omit<PasswordInputProps, 'onChange'> & {
  onChange: (value: string) => void;
  label?: string;
  /** The field's value is wrong: marked, and read out with it. */
  invalid?: boolean;
  /** The id of the text that explains the field or its error. */
  describedBy?: string;
}) {
  return (
    <SuitePasswordInput
      {...rest}
      className="uwu-pkg"
      autoComplete={autoComplete}
      aria-label={label}
      aria-invalid={invalid || undefined}
      aria-describedby={describedBy}
      onChange={(event) => onChange(event.target.value)}
    />
  );
}
