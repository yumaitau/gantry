const KEY = 'gantry-station';

/** Remembers that this computer is a station, to say so if it is not any more. */
export const rememberStation = () => window.localStorage.setItem(KEY, '1');
export const forgetStation = () => window.localStorage.removeItem(KEY);
export const wasStation = () => window.localStorage.getItem(KEY) !== null;
