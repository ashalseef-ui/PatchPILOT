import { Download, FileText, HardDrive, RefreshCw, Search } from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import type { RemotePcLogFolderInfo } from '../../../shared/types/index.ts';
import { api } from '../../api.ts';
import { downloadBlob } from '../../utils/download.ts';
import { formatShortDate } from '../ui/StatusBadge.tsx';

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function RemotePcLogsTab({
  onNotify,
}: {
  onNotify?: (msg: string, isError?: boolean) => void;
}) {
  const [folders, setFolders] = useState<RemotePcLogFolderInfo[]>([]);
  const [loadingFolders, setLoadingFolders] = useState(false);
  const [selectedFolder, setSelectedFolder] = useState<string>('');
  const [selectedFile, setSelectedFile] = useState<string>('');
  const [folderQuery, setFolderQuery] = useState('');
  const [lineFilter, setLineFilter] = useState('');
  const [fileContent, setFileContent] = useState<{
    folderName: string;
    filename: string;
    content: string;
    sizeBytes: number;
    truncated: boolean;
    updatedAt: string;
  } | null>(null);
  const [loadingFile, setLoadingFile] = useState(false);

  const loadFolders = useCallback(async () => {
    setLoadingFolders(true);
    try {
      const res = await api.listRemotePcLogs();
      setFolders(res.folders);
      if (res.folders.length > 0) {
        const activeFolder = res.folders.find((f) => f.folderName === selectedFolder) || res.folders[0];
        setSelectedFolder(activeFolder.folderName);
        if (!activeFolder.files.some((file) => file.filename === selectedFile)) {
          setSelectedFile(activeFolder.files[0]?.filename || '');
        }
      } else {
        setSelectedFolder('');
        setSelectedFile('');
        setFileContent(null);
      }
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : 'Unable to load remote PC log folders', true);
    } finally {
      setLoadingFolders(false);
    }
  }, [selectedFolder, selectedFile, onNotify]);

  useEffect(() => {
    void loadFolders();
  }, [loadFolders]);

  useEffect(() => {
    if (!selectedFolder || !selectedFile) {
      setFileContent(null);
      return;
    }
    let active = true;
    setLoadingFile(true);
    api
      .readRemotePcLogFile(selectedFolder, selectedFile)
      .then((res) => {
        if (active) setFileContent(res);
      })
      .catch((err) => {
        if (active) {
          onNotify?.(err instanceof Error ? err.message : 'Unable to read remote log file', true);
          setFileContent(null);
        }
      })
      .finally(() => {
        if (active) setLoadingFile(false);
      });
    return () => {
      active = false;
    };
  }, [selectedFolder, selectedFile, onNotify]);

  const visibleFolders = useMemo(() => {
    const q = folderQuery.trim().toLowerCase();
    if (!q) return folders;
    return folders.filter(
      (f) =>
        f.folderName.toLowerCase().includes(q) ||
        (f.hostname || '').toLowerCase().includes(q)
    );
  }, [folders, folderQuery]);

  const activeFolderObj = folders.find((f) => f.folderName === selectedFolder) || null;

  const filteredLines = useMemo(() => {
    if (!fileContent) return [];
    const lines = fileContent.content.split('\n');
    const q = lineFilter.trim().toLowerCase();
    if (!q) return lines;
    return lines.filter((line) => line.toLowerCase().includes(q));
  }, [fileContent, lineFilter]);

  return (
    <div className="space-y-3">
      <div className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] p-3.5 flex flex-wrap items-center justify-between gap-2">
        <div className="text-xs text-[var(--pp-text-secondary)]">
          Per-device daily execution logs stored under your configured patch repository logs folder.
        </div>
        <button
          type="button"
          disabled={loadingFolders}
          onClick={() => void loadFolders()}
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] text-[var(--pp-text-secondary)] hover:bg-[var(--pp-surface-hover)]"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loadingFolders ? 'animate-spin' : ''}`} />
          <span>Refresh Devices</span>
        </button>
      </div>

      {folders.length === 0 ? (
        <div className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] p-8 text-center text-xs text-[var(--pp-text-muted)] space-y-1.5">
          <HardDrive className="w-6 h-6 mx-auto opacity-50" />
          <div className="font-medium text-[var(--pp-text)]">No Remote PC Logs Recorded Yet</div>
          <div>
            Per-endpoint daily logs appear here automatically after running inventory scans, update checks, MSI installs, uninstalls, or patch rollouts.
          </div>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
          {/* Device & Log File Picker */}
          <div className="lg:col-span-4 rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] p-3 space-y-2.5">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-[var(--pp-text-muted)] absolute left-2.5 top-2" />
              <input
                value={folderQuery}
                onChange={(e) => setFolderQuery(e.target.value)}
                placeholder="Filter device folders..."
                className="w-full pl-8 pr-2.5 py-1.5 text-xs rounded-md border border-[var(--pp-border)] bg-[var(--pp-surface-muted)] text-[var(--pp-text)]"
              />
            </div>

            <div className="max-h-72 overflow-y-auto divide-y divide-[var(--pp-border-subtle)] border border-[var(--pp-border-subtle)] rounded-md">
              {visibleFolders.map((folder) => {
                const active = folder.folderName === selectedFolder;
                return (
                  <button
                    key={folder.folderName}
                    type="button"
                    onClick={() => {
                      setSelectedFolder(folder.folderName);
                      setSelectedFile(folder.files[0]?.filename || '');
                    }}
                    className={`w-full px-3 py-2 text-left text-xs flex items-center justify-between gap-2 transition-colors ${
                      active
                        ? 'bg-[var(--nw-accent-soft)] text-[var(--pp-text)] font-semibold'
                        : 'text-[var(--pp-text-secondary)] hover:bg-[var(--pp-surface-hover)]'
                    }`}
                  >
                    <span className="truncate font-mono">{folder.hostname || folder.folderName}</span>
                    <span className="font-mono text-[10px] text-[var(--pp-text-muted)] tabular-nums shrink-0">
                      {folder.files.length} file{folder.files.length === 1 ? '' : 's'}
                    </span>
                  </button>
                );
              })}
            </div>

            {activeFolderObj && (
              <div className="space-y-1.5 pt-1">
                <div className="text-[11px] font-medium text-[var(--pp-text-muted)]">
                  Daily Log Files ({activeFolderObj.folderName})
                </div>
                <div className="max-h-48 overflow-y-auto space-y-1">
                  {activeFolderObj.files.map((f) => {
                    const active = f.filename === selectedFile;
                    return (
                      <button
                        key={f.filename}
                        type="button"
                        onClick={() => setSelectedFile(f.filename)}
                        className={`w-full px-2.5 py-1.5 rounded border text-left text-[11px] flex items-center justify-between gap-2 ${
                          active
                            ? 'border-[var(--nw-accent-border)] bg-[var(--nw-accent-soft)] text-[var(--pp-text)] font-medium'
                            : 'border-[var(--pp-border-subtle)] bg-[var(--pp-surface-muted)] text-[var(--pp-text-secondary)] hover:bg-[var(--pp-surface-hover)]'
                        }`}
                      >
                        <span className="inline-flex items-center gap-1.5 font-mono truncate">
                          <FileText className="w-3 h-3 shrink-0" />
                          <span>{f.filename}</span>
                        </span>
                        <span className="font-mono text-[10px] text-[var(--pp-text-muted)] tabular-nums shrink-0">
                          {formatBytes(f.sizeBytes)}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            )}
          </div>

          {/* Log Viewer */}
          <div className="lg:col-span-8 rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] p-3.5 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="font-mono text-xs font-semibold text-[var(--pp-text)] truncate">
                  {selectedFolder} / {selectedFile || 'Select a log file'}
                </div>
                {fileContent && (
                  <div className="text-[11px] text-[var(--pp-text-muted)] tabular-nums">
                    {formatBytes(fileContent.sizeBytes)} · Updated {formatShortDate(fileContent.updatedAt)}
                    {fileContent.truncated ? ' · Showing latest 512 KB' : ''}
                  </div>
                )}
              </div>
              <div className="flex items-center gap-2">
                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-[var(--pp-text-muted)] absolute left-2.5 top-2" />
                  <input
                    value={lineFilter}
                    onChange={(e) => setLineFilter(e.target.value)}
                    placeholder="Filter lines..."
                    className="pl-8 pr-2.5 py-1 text-xs rounded-md border border-[var(--pp-border)] bg-[var(--pp-surface-muted)] text-[var(--pp-text)] w-44"
                  />
                </div>
                {lineFilter && (
                  <button
                    type="button"
                    onClick={() => setLineFilter('')}
                    className="text-xs text-[var(--nw-accent-text)] hover:underline"
                  >
                    Reset
                  </button>
                )}
                {fileContent && (
                  <button
                    type="button"
                    onClick={async () => {
                      try {
                        const { blob, filename } = await api.downloadRemotePcLogFile(
                          fileContent.folderName,
                          fileContent.filename
                        );
                        downloadBlob(blob, filename);
                        onNotify?.(`Downloaded ${filename}`);
                      } catch (err) {
                        onNotify?.(
                          err instanceof Error ? err.message : 'Download failed',
                          true
                        );
                      }
                    }}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded-md pp-accent-fill"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Download .log</span>
                  </button>
                )}
              </div>
            </div>

            <div className="rounded-md border border-slate-800 bg-slate-950 text-slate-200 p-3 font-mono text-[11px] leading-relaxed max-h-[540px] overflow-auto">
              {loadingFile ? (
                <div className="text-slate-400">Reading log file…</div>
              ) : filteredLines.length === 0 ? (
                <div className="text-slate-400">No log lines match your filter.</div>
              ) : (
                filteredLines.map((line, idx) => {
                  const isErr = line.includes('[ERROR]') || line.startsWith('Error:');
                  const isWarn = line.includes('[WARN]');
                  return (
                    <div
                      key={idx}
                      className={`whitespace-pre-wrap break-words ${
                        isErr
                          ? 'text-red-300'
                          : isWarn
                            ? 'text-amber-300'
                            : line === '---'
                              ? 'text-slate-600'
                              : 'text-slate-200'
                      }`}
                    >
                      {line}
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
