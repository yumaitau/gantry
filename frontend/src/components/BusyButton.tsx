import type { ButtonHTMLAttributes } from 'react';

/**
 * A button that does nothing while something runs. It is not `disabled` then: the browser would take the keyboard focus
 * away, and whoever works without a mouse would start again at the top of the page.
 */
export function BusyButton({ isBusy, onClick, ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { isBusy: boolean }) {
  return (
    <button
      type="button"
      {...rest}
      aria-disabled={isBusy || undefined}
      onClick={(event) => {
        if (isBusy) event.preventDefault();
        else onClick?.(event);
      }}
    />
  );
}
