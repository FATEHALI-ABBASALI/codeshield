import React, { useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { FileArchive, FolderOpen, Lock, Upload } from "lucide-react";
import { useToast } from "../context/ToastContext";
import { ApiError, apiRequest } from "../lib/api";
import { desktopPickAndZipFolder, isDesktopApp } from "../lib/desktop";
import type { ScanItem } from "../types";

const MAX_MB = 50;
const SUPPORTED_LANGS = ["Python", "JavaScript", "TypeScript", "Java", "PHP", "Go"];

export const NewScanPage: React.FC = () => {
  const navigate = useNavigate();
  const { showToast } = useToast();
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [projectName, setProjectName] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [dragging, setDragging] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const validateFile = (candidate: File | null) => {
    setError(null);
    if (!candidate) return;
    if (!candidate.name.toLowerCase().endsWith(".zip")) {
      setError("Only .zip archives are accepted. Please zip your project folder and try again.");
      setFile(null);
      return;
    }
    if (candidate.size > MAX_MB * 1024 * 1024) {
      setError(`This ZIP is larger than ${MAX_MB} MB. Exclude node_modules, .git, or build folders and try again.`);
      setFile(null);
      return;
    }
    setFile(candidate);
    if (!projectName.trim()) {
      setProjectName(candidate.name.replace(/\.zip$/i, ""));
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) {
      setError("Choose or drop a .zip project archive first.");
      return;
    }
    setError(null);
    setSubmitting(true);
    try {
      const form = new FormData();
      form.append("project_name", projectName.trim() || file.name.replace(/\.zip$/i, ""));
      form.append("source_type", "zip");
      form.append("file", file);
      const scan = await apiRequest<ScanItem>("/scans", { method: "POST", body: form });
      showToast("Scan started inside isolated offline scanner.", "success");
      navigate(`/scans/${scan.id}/progress`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Upload failed. Check your ZIP and try again.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleDesktopFolder = async () => {
    setError(null);
    setSubmitting(true);
    try {
      const picked = await desktopPickAndZipFolder();
      if (!picked) {
        setSubmitting(false);
        return;
      }
      const bytes = Uint8Array.from(atob(picked.archive_base64), (c) => c.charCodeAt(0));
      const zipFile = new File([bytes], `${picked.project_name}.zip`, { type: "application/zip" });
      localStorage.setItem("cs_last_folder_path", picked.folder_path);

      const form = new FormData();
      form.append("project_name", projectName.trim() || picked.project_name);
      form.append("source_type", "desktop");
      form.append("file", zipFile);
      const scan = await apiRequest<ScanItem>("/scans", { method: "POST", body: form });
      navigate(`/scans/${scan.id}/progress`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to collect and upload local folder.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="max-w-3xl space-y-5">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">New Security Scan</h1>
        <p className="text-sm text-[var(--muted)]">
          Upload a project archive to run deterministic static analysis, secret pattern matching, and OSV/NVD checks.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="cs-card p-6 space-y-5">
        {error && (
          <div role="alert" className="p-3 rounded-lg bg-rose-50 dark:bg-rose-950/40 border border-rose-200 dark:border-rose-800 text-rose-800 dark:text-rose-200 text-sm">
            {error}
          </div>
        )}

        <div>
          <label htmlFor="project-name" className="block text-sm font-medium mb-1.5">
            Project name
          </label>
          <input
            id="project-name"
            type="text"
            value={projectName}
            onChange={(e) => setProjectName(e.target.value)}
            placeholder="my-flask-app"
            maxLength={200}
            className="cs-input w-full px-3 py-2 text-sm"
          />
        </div>

        {/* Drag and drop zone */}
        <div
          onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragging(false);
            validateFile(e.dataTransfer.files?.[0] || null);
          }}
          onClick={() => inputRef.current?.click()}
          role="button"
          tabIndex={0}
          onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") inputRef.current?.click(); }}
          className={`border-2 border-dashed rounded-xl p-8 text-center cursor-pointer transition-colors ${
            dragging
              ? "border-[var(--accent)] bg-[var(--accent-soft)]"
              : "border-[var(--border)] hover:border-[var(--accent)] bg-[var(--surface-muted)]/60"
          }`}
        >
          <input
            ref={inputRef}
            type="file"
            accept=".zip,application/zip"
            className="hidden"
            onChange={(e) => validateFile(e.target.files?.[0] || null)}
          />
          {file ? (
            <div className="space-y-1">
              <FileArchive className="w-10 h-10 mx-auto text-[var(--accent)]" />
              <div className="font-semibold text-sm">{file.name}</div>
              <div className="text-xs text-[var(--muted)]">{(file.size / 1024 / 1024).toFixed(2)} MB &bull; Click to change</div>
            </div>
          ) : (
            <div className="space-y-1.5">
              <Upload className="w-10 h-10 mx-auto text-[var(--muted)]" />
              <div className="font-semibold text-sm">Drop your project .zip here, or click to browse</div>
              <div className="text-xs text-[var(--muted)]">ZIP files only &bull; Max {MAX_MB} MB &bull; Exclude node_modules &amp; .git for faster scans</div>
            </div>
          )}
        </div>

        {isDesktopApp() && (
          <button
            type="button"
            disabled={submitting}
            onClick={handleDesktopFolder}
            className="cs-btn-secondary w-full py-2.5 text-sm inline-flex items-center justify-center gap-2"
          >
            <FolderOpen className="w-4 h-4" /> Choose local folder &amp; scan (Desktop)
          </button>
        )}

        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-xs text-[var(--muted)] mr-1">Supported languages:</span>
          {SUPPORTED_LANGS.map((l) => (
            <span key={l} className="px-2 py-0.5 rounded-full text-xs font-medium bg-[var(--surface-muted)] border border-[var(--border)]">
              {l}
            </span>
          ))}
        </div>

        <div className="flex items-start gap-2 text-xs text-[var(--muted)] p-3 rounded-lg bg-[var(--surface-muted)]">
          <Lock className="w-4 h-4 shrink-0 text-emerald-600 mt-0.5" />
          <span>
            Code is scanned strictly offline in an isolated container, never executed, and deleted immediately
            when the scan finishes. Only package name, ecosystem, and version are sent to OSV/NVD.
          </span>
        </div>

        <button type="submit" disabled={submitting || !file} className="cs-btn-primary px-5 py-2.5 text-sm disabled:opacity-50 inline-flex items-center gap-2">
          <Upload className="w-4 h-4" />
          {submitting ? "Validating & starting..." : "Upload ZIP & Start Scan"}
        </button>
      </form>
    </div>
  );
};
