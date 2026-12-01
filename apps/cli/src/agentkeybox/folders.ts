import { AkbError } from "./protocol";

export interface FolderInfo {
  id: string;
  name: string;
}

export function validateFolderName(value: string | undefined): string {
  if (!value?.trim()) {
    throw new AkbError("INVALID_ARGUMENT", "Provide a non-empty folder name.", 2);
  }
  return value;
}

/** Undefined leaves the folder unspecified. Null selects entries outside a folder. */
export function parseFolderSelection(
  args: Record<string, string>,
  required = false,
): string | null | undefined {
  if (args.folder !== undefined && args.unfiled === "1") {
    throw new AkbError("INVALID_ARGUMENT", "Choose either a folder or unfiled items.", 2);
  }
  if (args.folder !== undefined) {
    return validateFolderName(args.folder);
  }
  if (args.unfiled === "1") {
    return null;
  }
  if (required) {
    throw new AkbError("INPUT_REQUIRED", "Choose a destination folder or unfiled.", 2);
  }
  return undefined;
}

export function selectFolder(
  folders: ReadonlyMap<string, FolderInfo>,
  selector: string,
): FolderInfo {
  if (selector.startsWith("id:")) {
    const folder = folders.get(selector.slice(3));
    if (folder) {
      return folder;
    }
  } else {
    const matches = [...folders.values()].filter((folder) => folder.name === selector);
    if (matches.length > 1) {
      throw new AkbError("AMBIGUOUS_FOLDER", "Several folders share this name. Use id:<uuid>.", 6);
    }
    if (matches.length === 1) {
      return matches[0];
    }
  }
  throw new AkbError("FOLDER_NOT_FOUND", "Folder not found.", 5);
}

export function folderMetadata(
  id: string | null | undefined,
  folders?: ReadonlyMap<string, FolderInfo>,
) {
  return { folder_id: id ?? null, folder_name: id ? (folders?.get(id)?.name ?? null) : null };
}

/** Vault folders encode nesting in their names, separated by a slash. */
export function folderTreeIds(
  folders: ReadonlyMap<string, FolderInfo>,
  root: FolderInfo,
): ReadonlySet<string> {
  const ids = new Set([root.id]);
  const prefix = root.name + "/";
  for (const folder of folders.values()) {
    if (folder.id !== root.id && folder.name === root.name) {
      throw new AkbError(
        "AMBIGUOUS_FOLDER",
        "Several folders share this path. Choose a unique path for recursive queries.",
        6,
      );
    }
    if (folder.name.startsWith(prefix)) {
      ids.add(folder.id);
    }
  }
  return ids;
}
