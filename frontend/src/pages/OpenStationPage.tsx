import { useState } from 'react';
import { apiRequest } from '../api/client';
import { FormError } from '../components/Field';
import { canUseDrives } from '../lib/drives';
import { rememberStation } from '../lib/station';

/** Where the link of a station leads. It waits for a click, because opening it uses the link up. */
export function OpenStationPage() {
  const code = window.location.hash.slice(1);
  const [busy, setBusy] = useState(false);
  // The link works once, so it should not be used up in a browser that cannot be a station.
  const problem = !code
    ? 'This link is not complete. Copy all of it, or ask an administrator for a new one.'
    : !canUseDrives()
      ? 'This browser cannot read drives. Open this link in Chrome or Edge, with an address that starts with https.'
      : null;
  const [error, setError] = useState<string | null>(problem);
  const open = async () => {
    setBusy(true);
    setError(null);
    try {
      await apiRequest('/api/v4/station/open', { method: 'POST', body: { code } });
      rememberStation();
      window.location.replace('/');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The station could not be opened');
      setBusy(false);
    }
  };
  return (
    <main className="g-station min-h-screen flex items-center justify-center bg-[var(--color-paper)] text-[var(--color-ink)] px-6 py-10">
      <div className="w-full max-w-[560px] space-y-6">
        <h1 className="text-[30px] leading-tight font-semibold">Make this computer a station</h1>
        <p className="text-lg text-[var(--color-ink-2)]">
          Visitors can then check the drives that they bring here. The computer can do nothing else in Gantry, and
          whoever is signed in to Gantry in this browser is signed out.
        </p>
        <FormError>{error}</FormError>
        {!problem && (
          <button type="button" onClick={() => void open()} disabled={busy} className="g-btn-primary">
            Open the station
          </button>
        )}
      </div>
    </main>
  );
}
