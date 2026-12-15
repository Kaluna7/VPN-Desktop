import clsx from 'clsx';

interface ToggleProps {
  checked: boolean;
  onChange: (next: boolean) => void;
  label: string;
  disabled?: boolean;
}

export function Toggle({ checked, onChange, label, disabled }: ToggleProps) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={clsx(
        'relative h-7 w-12 shrink-0 rounded-full border transition-colors duration-200',
        // Keeps the visual track small while giving the control a 44px touch target.
        'before:absolute before:-inset-2 before:content-[""]',
        'disabled:cursor-not-allowed disabled:opacity-50',
        checked
          ? 'border-signal/40 bg-signal/25'
          : 'border-line bg-raised/70 hover:border-ink-faint/50',
      )}
    >
      <span
        className={clsx(
          // left-0 pins the knob to the track: without it the static position
          // is the centre of the button and the knob sat outside the track.
          'absolute top-1/2 left-0 h-5 w-5 -translate-y-1/2 rounded-full transition-transform duration-200 ease-[var(--ease-out)]',
          checked ? 'translate-x-[23px] bg-signal' : 'translate-x-[3px] bg-ink-muted',
        )}
      />
    </button>
  );
}
