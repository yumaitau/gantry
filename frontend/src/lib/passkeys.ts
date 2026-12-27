/** Talks to passkeys and security keys. The server sends and expects bytes as Base64. */

function bytesOf(base64: string): Uint8Array<ArrayBuffer> {
  const text = atob(base64.replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from(text, (letter) => letter.charCodeAt(0));
}

function base64Of(bytes: ArrayBuffer): string {
  const text = Array.from(new Uint8Array(bytes), (byte) => String.fromCharCode(byte)).join('');
  return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

interface Known {
  type: 'public-key';
  id: string;
  transports?: AuthenticatorTransport[];
}

/** What the server asks a device for. */
export type NewPasskeyOptions = Omit<
  PublicKeyCredentialCreationOptions,
  'challenge' | 'user' | 'excludeCredentials'
> & {
  challenge: string;
  user: { id: string; name: string; displayName: string };
  excludeCredentials?: Known[];
};
export type PasskeyOptions = Omit<PublicKeyCredentialRequestOptions, 'challenge' | 'allowCredentials'> & {
  challenge: string;
  allowCredentials: Known[];
};

const known = (keys: Known[] = []) => keys.map((key) => ({ ...key, id: bytesOf(key.id) }));

export const hasPasskeys = () => typeof window.PublicKeyCredential === 'function' && window.isSecureContext;

/** Say in plain words why the browser gave no answer. */
function explained(err: unknown): Error {
  const name = err instanceof DOMException ? err.name : '';
  if (name === 'InvalidStateError') return new Error('This passkey is on your account already.');
  if (name === 'SecurityError') return new Error('Passkeys do not work at this address.');
  // Browsers do not tell a refusal from a key that is not there.
  if (name === 'NotAllowedError' || name === 'AbortError')
    return new Error('The passkey was not used. It was cancelled, took too long, or this device does not have it.');
  return new Error('The browser could not use a passkey.');
}

async function answerOf(ask: Promise<Credential | null>): Promise<PublicKeyCredential> {
  let answer: Credential | null;
  try {
    answer = await ask;
  } catch (err) {
    throw explained(err);
  }
  if (!(answer instanceof PublicKeyCredential)) throw explained(null);
  return answer;
}

/** Ask a device to make a passkey. */
export async function makePasskey(options: NewPasskeyOptions, signal?: AbortSignal) {
  const publicKey: PublicKeyCredentialCreationOptions = {
    ...options,
    challenge: bytesOf(options.challenge),
    user: { ...options.user, id: bytesOf(options.user.id) },
    excludeCredentials: known(options.excludeCredentials),
  };
  const made = await answerOf(navigator.credentials.create({ publicKey, signal }));
  const response = made.response as AuthenticatorAttestationResponse;
  return {
    id: made.id,
    rawId: base64Of(made.rawId),
    type: made.type,
    response: {
      attestationObject: base64Of(response.attestationObject),
      clientDataJSON: base64Of(response.clientDataJSON),
    },
  };
}

/** Ask a device to prove that it has one of these passkeys. */
export async function proveWithPasskey(options: PasskeyOptions, signal?: AbortSignal) {
  const publicKey: PublicKeyCredentialRequestOptions = {
    ...options,
    challenge: bytesOf(options.challenge),
    allowCredentials: known(options.allowCredentials),
  };
  const proof = await answerOf(navigator.credentials.get({ publicKey, signal }));
  const response = proof.response as AuthenticatorAssertionResponse;
  return {
    id: proof.id,
    rawId: base64Of(proof.rawId),
    type: proof.type,
    response: {
      authenticatorData: base64Of(response.authenticatorData),
      clientDataJSON: base64Of(response.clientDataJSON),
      signature: base64Of(response.signature),
      userHandle: response.userHandle ? base64Of(response.userHandle) : null,
    },
  };
}
