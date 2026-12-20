/** Thin bridge for Tauri desktop commands (OS keychain, folder ZIP, backup-before-write). */

declare global {
  interface Window {
    __TAURI_INTERNALS__?: {
      invoke: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
    };
  }
}

export function isDesktopApp(): boolean {
  return typeof window !== "undefined" && Boolean(window.__TAURI_INTERNALS__?.invoke);
}

async function invokeTauri<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!window.__TAURI_INTERNALS__?.invoke) {
    throw new Error("Desktop bridge unavailable.");
  }
  return window.__TAURI_INTERNALS__.invoke<T>(cmd, args);
}

export async function keychainSetRefreshToken(token: string): Promise<void> {
  if (isDesktopApp()) {
    await invokeTauri("keychain_set_refresh_token", { token });
  } else {
    sessionStorage.setItem("cs_refresh_token", token);
  }
}

export async function keychainGetRefreshToken(): Promise<string | null> {
  if (isDesktopApp()) {
    return invokeTauri<string | null>("keychain_get_refresh_token");
  }
  return sessionStorage.getItem("cs_refresh_token");
}

export async function keychainDeleteRefreshToken(): Promise<void> {
  if (isDesktopApp()) {
    await invokeTauri("keychain_delete_refresh_token");
  } else {
    sessionStorage.removeItem("cs_refresh_token");
  }
}

export interface DesktopZipResult {
  project_name: string;
  folder_path: string;
  archive_base64: string;
  file_count: number;
}

export async function desktopPickAndZipFolder(): Promise<DesktopZipResult | null> {
  if (!isDesktopApp()) return null;
  return invokeTauri<DesktopZipResult | null>("pick_and_zip_folder");
}

export async function desktopApplyFixWithBackup(
  relativePath: string,
  originalSnippet: string,
  proposedSnippet: string,
  folderPath: string
): Promise<{ backup_path: string; target_path: string }> {
  return invokeTauri("apply_fix_with_backup", {
    folderPath,
    relativePath,
    originalSnippet,
    proposedSnippet,
  });
}
