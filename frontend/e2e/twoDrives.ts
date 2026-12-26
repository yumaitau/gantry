import type { Page } from '@playwright/test';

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
