import { ApiError, SIGN_IN_NEEDED_EVENT, apiRequest } from '../api/client';
import { sendFile } from './sendFile';
import type { DriveFile, DriveImport, SignedDriveList } from '../api/types';

/** The part of the File System Access API that the types of TypeScript do not have. */
type PickFolder = (options: { id: string; mode: 'read' | 'readwrite' }) => Promise<FileSystemDirectoryHandle>;
type Entries = AsyncIterable<[string, FileSystemDirectoryHandle | FileSystemFileHandle]>;

const picker = () => (window as unknown as { showDirectoryPicker?: PickFolder }).showDirectoryPicker;

/** Chrome and Edge can, on a page with HTTPS. */
export const canUseDrives = () => typeof picker() === 'function' && Boolean(window.crypto?.subtle);

/** Ask for a folder. Null if the person changed their mind. */
export async function pickFolder(id: string, mode: 'read' | 'readwrite'): Promise<FileSystemDirectoryHandle | null> {
  try {
    return (await picker()?.call(window, { id, mode })) ?? null;
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') return null;
    throw err;
  }
}

export interface FoundFile {
  /** With `/` between folders. */
  path: string;
  handle: FileSystemFileHandle;
  size: number;
}

/** A file that is not sent. */
export interface PassedFile {
  path: string;
  size: number;
  why: string;
  /** Whether nobody needs it. Otherwise it should have been checked. */
  is_left_out: boolean;
}

/** Somebody took the drive out. */
export class DriveIsGone extends Error {
  constructor(message = 'The drive cannot be read any more. Put it back in, and go on with it.') {
    super(message);
  }
}

/** The session ended, as it does after some time without anybody at the computer. */
export class SignedOut extends Error {
  constructor() {
    super('You were signed out. Sign in again, and go on with the drive.');
  }
}

/** What Windows and macOS put on every drive. */
const SYSTEM_FOLDERS = [
  'System Volume Information',
  '$RECYCLE.BIN',
  '.Spotlight-V100',
  '.fseventsd',
  '.Trashes',
  '.TemporaryItems',
  '.DocumentRevisions-V100',
];
const isOfSystem = (name: string) => /^(\.DS_Store|\._.*|Thumbs\.db|desktop\.ini)$/i.test(name);

/** All files in a folder, and those that are not sent, with the reason. */
export async function filesIn(
  root: FileSystemDirectoryHandle,
  onFound: (files: number) => void
): Promise<{ files: FoundFile[]; passed: PassedFile[] }> {
  const files: FoundFile[] = [];
  const passed: PassedFile[] = [];
  const pass = (path: string, size: number, why: string, is_left_out: boolean) =>
    passed.push({ path, size, why, is_left_out });
  const waiting: Array<{ folder: FileSystemDirectoryHandle; path: string }> = [{ folder: root, path: '' }];
  for (let next = waiting.shift(); next; next = waiting.shift()) {
    const { folder, path } = next;
    try {
      for await (const [name, handle] of folder as unknown as Entries) {
        const place = path + name;
        if (handle.kind === 'directory') {
          if (path === '' && SYSTEM_FOLDERS.includes(name)) {
            pass(`${place}/`, 0, 'Left out because of its name', true);
          } else {
            waiting.push({ folder: handle, path: `${place}/` });
          }
          continue;
        }
        try {
          const { size } = await handle.getFile();
          if (isOfSystem(name)) pass(place, size, 'Left out because of its name', true);
          else if (size === 0) pass(place, size, 'It is empty', true);
          else files.push({ path: place, handle, size });
        } catch {
          pass(place, 0, 'It cannot be read', false);
        }
        onFound(files.length);
      }
    } catch {
      if (path === '') throw new DriveIsGone();
      pass(path, 0, 'This folder cannot be read', false);
    }
  }
  files.sort((a, b) => a.path.localeCompare(b.path));
  return { files, passed };
}

/** Run `work` on all items, a few at a time, until `isStopped`. */
export async function each<T>(
  items: T[],
  atOnce: number,
  isStopped: () => boolean,
  work: (item: T) => Promise<void>
): Promise<void> {
  let next = 0;
  const worker = async () => {
    while (next < items.length && !isStopped()) await work(items[next++]);
  };
  await Promise.all(Array.from({ length: Math.min(atOnce, items.length) }, worker));
}

/** Whether the drive is still there. */
async function canRead(root: FileSystemDirectoryHandle): Promise<boolean> {
  try {
    for await (const entry of root as unknown as Entries) return Boolean(entry);
    return true;
  } catch {
    return false;
  }
}

/** Ask again if the server is busy, or cannot be reached for a moment. */
async function patiently<T>(request: () => Promise<T>): Promise<T> {
  for (let attempt = 1; ; ) {
    try {
      return await request();
    } catch (err) {
      if (!(err instanceof ApiError)) throw err;
      if (err.statusCode === 401) throw new SignedOut();
      const isBusy = err.statusCode === 429;
      if (!isBusy && ![0, 502, 503, 504].includes(err.statusCode)) throw err;
      if (!isBusy && attempt === 5) throw err;
      const seconds = Math.min(err.retryAfterSecs ?? 2 ** attempt, 60);
      if (!isBusy) attempt += 1;
      await new Promise((resolve) => setTimeout(resolve, seconds * 1000));
    }
  }
}

const address = (id: string, rest = '') => `/api/v4/drive/${encodeURIComponent(id)}${rest}`;

export const noteFiles = (
  id: string,
  files: Array<{ path: string; size: number; transfer_id?: string; why?: string; is_left_out?: boolean }>
) => patiently(() => apiRequest<DriveFile[]>(address(id, '/files'), { method: 'POST', body: { files } }));

/** Send a file as a transfer, and note what became of it. */
export async function checkFile(
  drive: DriveImport,
  root: FileSystemDirectoryHandle,
  file: FoundFile
): Promise<DriveFile> {
  const note = async (rest: { transfer_id?: string; why?: string; size?: number }) =>
    (await noteFiles(drive.id, [{ path: file.path, size: file.size, ...rest }]))[0];
  try {
    const content = await file.handle.getFile();
    const sent = await patiently(async () => {
      const form = new FormData();
      form.append('bin', content, content.name);
      form.append('policy', drive.policy_name);
      form.append('profile', drive.profile_name);
      form.append('source_domain', drive.source_domain);
      form.append('target_domain', drive.target_domain);
      form.append('classification', drive.classification);
      form.append('target_classification', drive.target_classification);
      try {
        return await sendFile<{ transfer: { id: string } }>(form);
      } catch (err) {
        // A drive that is gone looks like a network that is.
        if (err instanceof ApiError && err.statusCode === 0 && !(await canRead(root))) throw new DriveIsGone();
        throw err;
      }
    });
    // It can have changed since the drive was read, and this is what was sent.
    return await note({ transfer_id: sent.transfer.id, size: content.size });
  } catch (err) {
    if (err instanceof SignedOut || err instanceof DriveIsGone) throw err;
    if (!(await canRead(root))) throw new DriveIsGone();
    if (err instanceof DOMException) return note({ why: 'It cannot be read' });
    const isTooLarge = err instanceof ApiError && err.statusCode === 413;
    const why = err instanceof Error ? err.message : 'It could not be sent';
    return note({ why: isTooLarge ? 'It is larger than Gantry accepts' : why.slice(0, 400) });
  }
}

const hex = (bytes: ArrayBuffer) =>
  [...new Uint8Array(bytes)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
const sha256 = async (bytes: ArrayBuffer) => hex(await crypto.subtle.digest('SHA-256', bytes));

/** The file at `path`, or null if there is none. */
async function fileAt(root: FileSystemDirectoryHandle, path: string): Promise<File | null> {
  const parts = path.split('/');
  const name = parts.pop() ?? '';
  try {
    let folder = root;
    for (const part of parts) folder = await folder.getDirectoryHandle(part);
    return await (await folder.getFileHandle(name)).getFile();
  } catch (err) {
    if (err instanceof DOMException && err.name === 'NotFoundError') return null;
    throw err;
  }
}

async function folderOf(
  root: FileSystemDirectoryHandle,
  path: string,
  create: boolean
): Promise<{ folder: FileSystemDirectoryHandle; name: string }> {
  const parts = path.split('/');
  const name = parts.pop() ?? '';
  let folder = root;
  for (const part of parts) folder = await folder.getDirectoryHandle(part, { create });
  return { folder, name };
}

async function write(root: FileSystemDirectoryHandle, path: string, content: BufferSource | string): Promise<File> {
  const { folder, name } = await folderOf(root, path, true);
  const handle = await folder.getFileHandle(name, { create: true });
  const stream = await handle.createWritable();
  await stream.write(content);
  await stream.close();
  return handle.getFile();
}

async function remove(root: FileSystemDirectoryHandle, path: string): Promise<void> {
  const { folder, name } = await folderOf(root, path, false);
  await folder.removeEntry(name);
}

const LISTS = '_gantry';
const isMark = (name: string) => /^\S+ copying [0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(name);

/**
 * The drive that files are copied to. A folder that the browser was given is only a place: after somebody changed the
 * drives, it leads to the other one. So there is a mark on this drive while it is worked on, and nothing is written
 * or deleted where that is missing.
 */
export interface OtherDrive {
  root: FileSystemDirectoryHandle;
  mark: string;
  /** The names that were used, as a drive that does not tell `A` from `a` sees them. */
  names: Set<string>;
  /** Whether an earlier attempt with this import did not end well. */
  wasMarked: boolean;
}

/** Begin to copy the files of an import to a drive. */
export async function markDrive(root: FileSystemDirectoryHandle, id: string): Promise<OtherDrive> {
  const old = [];
  try {
    const lists = await root.getDirectoryHandle(LISTS);
    for await (const [name, handle] of lists as unknown as Entries) {
      if (handle.kind === 'file' && isMark(name) && name.startsWith(`${id} `)) old.push(name);
    }
  } catch {
    // Nothing was copied to it before.
  }
  const mark = `${LISTS}/${id} copying ${crypto.randomUUID()}`;
  await write(root, mark, 'Gantry did not finish copying to this drive.\n');
  for (const name of old) await remove(root, `${LISTS}/${name}`).catch(() => undefined);
  return { root, mark, names: new Set(), wasMarked: old.length > 0 };
}

export const unmarkDrive = ({ root, mark }: OtherDrive) => remove(root, mark).catch(() => undefined);

const isSameDrive = async ({ root, mark }: OtherDrive) => (await fileAt(root, mark).catch(() => null)) !== null;

async function ensureSameDrive(drive: OtherDrive): Promise<void> {
  if (!(await isSameDrive(drive))) {
    throw new DriveIsGone('The drive that the files were copied to is not there any more. Copy them again.');
  }
}

/** Write a file that is not on the other drive yet. */
async function put(drive: OtherDrive, path: string, content: BufferSource | string): Promise<File> {
  await ensureSameDrive(drive);
  try {
    return await write(drive.root, path, content);
  } catch (err) {
    await ensureSameDrive(drive);
    // Half a file would look like a whole one.
    await remove(drive.root, path).catch(() => undefined);
    throw err;
  }
}

/** A file on the other drive. */
export interface Copy {
  file: DriveFile;
  sha256: string;
  /** Whether it was not there before. */
  isNew: boolean;
}

/** Write the released copy of a file to the other drive, and read it back. */
export async function copyFile(drive: OtherDrive, file: DriveFile): Promise<Copy> {
  const { transfer_id: transfer, copy_to: place } = file;
  if (!transfer || !place) throw new Error('It was not released');
  const url = `/api/v4/transfer/quarantine/${encodeURIComponent(transfer)}/download`;
  const content = await patiently(async () => {
    let reply: Response;
    try {
      reply = await fetch(url, { credentials: 'same-origin' });
    } catch {
      throw new ApiError(0, 'The server cannot be reached');
    }
    if (reply.ok) return reply.arrayBuffer();
    if (reply.status === 401) window.dispatchEvent(new Event(SIGN_IN_NEEDED_EVENT));
    const why = (await reply.json().catch(() => null)) as { api_error_message?: string } | null;
    const error = new ApiError(reply.status, why?.api_error_message ?? `The server answered ${reply.status}`);
    error.retryAfterSecs = Number(reply.headers.get('retry-after')) || undefined;
    throw error;
  });
  const wanted = await sha256(content);
  const isTaken = 'Another file with this name is on the drive already, and was left as it is';
  const name = place.normalize('NFC').toLowerCase();
  if (drive.names.has(name)) throw new Error(isTaken);
  drive.names.add(name);
  await ensureSameDrive(drive);
  try {
    const known = await fileAt(drive.root, place);
    if (known) {
      if ((await sha256(await known.arrayBuffer())) === wanted) return { file, sha256: wanted, isNew: false };
      throw new Error(isTaken);
    }
    const copy = await put(drive, place, content);
    if ((await sha256(await copy.arrayBuffer())) !== wanted) {
      await ensureSameDrive(drive);
      await remove(drive.root, place).catch(() => undefined);
      throw new Error('What the drive gives back is not what was written to it. Use another drive');
    }
  } catch (err) {
    if (err instanceof DOMException) await ensureSameDrive(drive);
    throw err;
  }
  return { file, sha256: wanted, isNew: true };
}

/** A file that the server does not let go any more. */
export interface Refused {
  path: string;
  why: string;
  isOnDrive: boolean;
}

/** Whether there is something where the copy of a file goes, such as one from an earlier attempt. */
export async function isOnDrive(drive: OtherDrive, file: DriveFile): Promise<boolean> {
  if (!file.copy_to || !(await isSameDrive(drive))) return false;
  try {
    return (await fileAt(drive.root, file.copy_to)) !== null;
  } catch {
    // Something is there, even if it cannot be read.
    return true;
  }
}

/** Take a copy off the drive again that must not be there. Says what became of it. */
async function takeOff(drive: OtherDrive, copy: Copy): Promise<{ isOnDrive: boolean; what: string }> {
  const place = copy.file.copy_to ?? '';
  const left = (what: string) => ({ isOnDrive: true, what });
  if (!(await isSameDrive(drive))) return left('It is still on the drive that you took out. Delete it there.');
  if (!copy.isNew) return left('It was on the drive before. Delete it there.');
  try {
    const known = await fileAt(drive.root, place);
    if (known) {
      const isOurs = (await sha256(await known.arrayBuffer())) === copy.sha256;
      if (!isOurs) return left('Something changed it on the drive, so it was left there. Delete it.');
      // Reading a large file takes time.
      await ensureSameDrive(drive);
      await remove(drive.root, place);
    }
    return { isOnDrive: false, what: 'It was taken off the drive again.' };
  } catch {
    return left('It is still on the drive. Delete it there.');
  }
}

/** Whether the server said no to these files. Otherwise it could not be asked, or something is broken. */
export const isRefusal = (err: unknown): err is ApiError =>
  err instanceof ApiError && [400, 403, 404, 409].includes(err.statusCode);

/**
 * Get the signed list of these copies, and put it on the drive. A copy that the server does not sign for comes off the
 * drive again: it can have become known as malicious in the meantime. Returns the folder of the list, what is not on
 * it, and what went wrong with the list itself.
 */
export async function writeList(
  drive: OtherDrive,
  id: string,
  copies: Copy[]
): Promise<{ folder: string | null; refused: Refused[]; problem: string | null }> {
  const files = copies.map(({ file, sha256 }) => ({ path: file.path, sha256 }));
  let list: SignedDriveList | null = null;
  let refused: SignedDriveList['refused'];
  // The server notes the files as copied when it signs, so do not ask in vain.
  await ensureSameDrive(drive);
  try {
    list = await patiently(() => apiRequest<SignedDriveList>(address(id, '/list'), { method: 'POST', body: { files } }));
    refused = list.refused;
  } catch (err) {
    if (!isRefusal(err)) throw err;
    refused = files.map(({ path }) => ({ path, why: err.message }));
  }
  const said: Refused[] = [];
  for (const { path, why } of refused) {
    const copy = copies.find(({ file }) => file.path === path);
    if (!copy) continue;
    const { isOnDrive, what } = await takeOff(drive, copy);
    said.push({ path, why: `${why.replace(/\.$/, '')}. ${what}`, isOnDrive });
  }
  if (!list) return { folder: null, refused: said, problem: null };
  try {
    const signature = Uint8Array.from(atob(list.signature_b64), (c) => c.charCodeAt(0));
    await put(drive, `${list.folder}/import.json`, list.about);
    await put(drive, `${list.folder}/SHA256SUMS`, list.sums);
    await put(drive, `${list.folder}/SHA256SUMS.sig`, signature);
    return { folder: list.folder, refused: said, problem: null };
  } catch (err) {
    return { folder: null, refused: said, problem: err instanceof Error ? err.message : 'It could not be written' };
  }
}

/** Whether the drive that `files` came from is still where it was. */
async function isStillIn(from: FileSystemDirectoryHandle, id: string, files: DriveFile[]): Promise<boolean> {
  const MOST = 50;
  try {
    const lists = await from.getDirectoryHandle(LISTS);
    // The clean copies have the same names, and the list of this import next to them, or the mark of `markDrive`.
    for await (const [name] of lists as unknown as Entries) if (name.startsWith(id)) return false;
  } catch {
    // There is no list.
  }
  for (const file of files.slice(0, MOST)) {
    const known = await fileAt(from, file.path).catch(() => null);
    if (known?.size === file.size) return true;
  }
  return false;
}

/**
 * Whether `to` is on the drive that `from` was read from. That they are in the same place does not say
 * so: with one USB port, the next drive is where the last one was.
 */
export async function isDriveOf(
  from: FileSystemDirectoryHandle,
  to: FileSystemDirectoryHandle,
  { id, files }: { id: string; files: DriveFile[] }
): Promise<boolean> {
  const isSamePlace = (await from.isSameEntry(to)) || (await from.resolve(to)) || (await to.resolve(from));
  return Boolean(isSamePlace) && isStillIn(from, id, files);
}

const OF_A_LIST = ['import.json', 'SHA256SUMS', 'SHA256SUMS.sig'];
const plain = (path: string) => path.normalize('NFC');

/**
 * How many files and folders of a drive are on no list that Gantry put there. Whoever gets the drive could take them
 * for checked ones. The mark of a copy that did not end well counts too.
 */
export async function unlistedOn(root: FileSystemDirectoryHandle): Promise<number> {
  const listed = new Set<string>();
  /** The folders of those files, with a `/` at the end. */
  const folders = new Set<string>();
  let unlisted = 0;
  const lists = await root.getDirectoryHandle(LISTS).catch(() => null);
  if (lists) {
    for await (const [name, folder] of lists as unknown as Entries) {
      if (folder.kind !== 'directory') {
        if (!isOfSystem(name)) unlisted += 1;
        continue;
      }
      try {
        for await (const [part] of folder as unknown as Entries) {
          if (!OF_A_LIST.includes(part) && !isOfSystem(part)) unlisted += 1;
        }
        // The signature is written last.
        if (!(await fileAt(folder, 'SHA256SUMS.sig'))) throw new Error('It is not signed');
        const about = await fileAt(folder, 'import.json');
        const { files } = JSON.parse((await about?.text()) ?? '') as { files: Array<{ path: string }> };
        for (const file of files) {
          const path = plain(file.path);
          listed.add(path);
          for (let at = path.indexOf('/'); at >= 0; at = path.indexOf('/', at + 1)) folders.add(path.slice(0, at + 1));
        }
      } catch {
        // It is no list, or cannot be read.
        unlisted += 1;
      }
    }
  }
  const waiting: Array<{ folder: FileSystemDirectoryHandle; path: string }> = [{ folder: root, path: '' }];
  for (let next = waiting.shift(); next; next = waiting.shift()) {
    for await (const [name, handle] of next.folder as unknown as Entries) {
      const path = plain(next.path + name);
      const isAtTop = next.path === '';
      if (isOfSystem(name) || (isAtTop && (name === LISTS || SYSTEM_FOLDERS.includes(name)))) continue;
      if (handle.kind === 'directory' && folders.has(`${path}/`)) waiting.push({ folder: handle, path: `${path}/` });
      else if (handle.kind === 'directory' || !listed.has(path)) unlisted += 1;
    }
  }
  return unlisted;
}
