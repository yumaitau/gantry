import { createHash } from 'node:crypto';
import { expect } from '@playwright/test';
import type { Page } from '@playwright/test';

/** A feed names a file with this content. `page` is of an administrator. */
export async function nameAsMalicious(page: Page, content: string) {
  const token = (await page.context().cookies()).find((c) => /xsrf/i.test(c.name))?.value ?? '';
  const listed = await page.request.post('/api/v4/badlist/', {
    headers: { 'X-XSRF-TOKEN': token },
    data: {
      entry_type: 'file', type: 'file', enabled: true,
      hashes: { sha256: createHash('sha256').update(content).digest('hex') },
      sources: [{ name: 'admin', type: 'user', reason: ['Known bad'] }],
    },
  });
  expect(listed.ok(), await listed.text()).toBe(true);
}

/** Write to the other drive, after everything on it is gone if it `isAnother`. */
export const writeToOther = (page: Page, files: Record<string, string>, isAnother: boolean) =>
  page.evaluate(
    async ([content, isNew]) => {
      const drive = await (await navigator.storage.getDirectory()).getDirectoryHandle('CLEAN');
      const before = [];
      for await (const [name] of drive as unknown as AsyncIterable<[string, FileSystemHandle]>) before.push(name);
      if (isNew) for (const name of before) await drive.removeEntry(name, { recursive: true });
      for (const [path, text] of Object.entries(content)) {
        const parts = path.split('/');
        const name = parts.pop() ?? '';
        let folder = drive;
        for (const part of parts) folder = await folder.getDirectoryHandle(part, { create: true });
        const stream = await (await folder.getFileHandle(name, { create: true })).createWritable();
        await stream.write(text);
        await stream.close();
      }
    },
    [files, isAnother] as const
  );

/** Folders of the browser stand in for two drives, because a test cannot answer the dialog for them. */
export async function putInDrives(page: Page, files: Record<string, string>) {
  await page.evaluate(async (content) => {
    const root = await navigator.storage.getDirectory();
    const open = async (name: string) => {
      await root.removeEntry(name, { recursive: true }).catch(() => undefined);
      return root.getDirectoryHandle(name, { create: true });
    };
    const drives = { read: await open('CAMERA'), readwrite: await open('CLEAN') };
    for (const [path, text] of Object.entries(content)) {
      const parts = path.split('/');
      let folder = drives.read;
      for (const part of parts.slice(0, -1)) folder = await folder.getDirectoryHandle(part, { create: true });
      const stream = await (await folder.getFileHandle(parts[parts.length - 1], { create: true })).createWritable();
      await stream.write(text);
      await stream.close();
    }
  }, files);
  await answerDialogs(page);
}

/** The page asks for a drive with a dialog of the browser. It has to be answered again after a reload. */
export const answerDialogs = (page: Page) =>
  page.evaluate(async () => {
    const root = await navigator.storage.getDirectory();
    const drives = { read: await root.getDirectoryHandle('CAMERA'), readwrite: await root.getDirectoryHandle('CLEAN') };
    Object.assign(window, {
      showDirectoryPicker: async ({ mode }: { mode: 'read' | 'readwrite' }) => drives[mode],
    });
  });

/** Every file on the other drive with its text. */
export const otherDrive = (page: Page) =>
  page.evaluate(async () => {
    const found: Record<string, string> = {};
    const walk = async (folder: FileSystemDirectoryHandle, within: string) => {
      const entries = folder as unknown as AsyncIterable<[string, FileSystemHandle]>;
      for await (const [name, handle] of entries) {
        if (handle.kind === 'directory') await walk(handle as FileSystemDirectoryHandle, `${within}${name}/`);
        else found[within + name] = await (await (handle as FileSystemFileHandle).getFile()).text();
      }
    };
    await walk(await (await navigator.storage.getDirectory()).getDirectoryHandle('CLEAN'), '');
    return found;
  });
