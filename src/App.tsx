import { useCallback, useEffect, useRef, useState } from 'react';
import { History, Info, Network, Radar } from 'lucide-react';
import {
  DEFAULT_SNI,
  type CidrEntry,
  type ScanConfig,
  type ScanSession,
} from './types';
import { ScannerView } from './components/ScannerView';
import { CidrView } from './components/CidrView';
import { HistoryView } from './components/HistoryView';
import { OpenWrtInfoView } from './components/OpenWrtInfoView';

type TabKey = 'scanner' | 'cidrs' | 'history' | 'openwrt';

const STORAGE_HISTORY_KEY = 'cfscanner_history_v1';
const STORAGE_CUSTOM_CIDRS_KEY = 'cfscanner_custom_cidrs_v1';

const DEFAULT_SELECTED_CIDRS = [
  '104.16.0.0/13',
  '104.24.0.0/14',
  '172.64.0.0/13',
];

function loadHistory(): ScanSession[] {
  try {
    const raw = localStorage.getItem(STORAGE_HISTORY_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as ScanSession[]).slice(0, 20) : [];
  } catch {
    return [];
  }
}

function saveHistory(items: ScanSession[]): void {
  try {
    localStorage.setItem(STORAGE_HISTORY_KEY, JSON.stringify(items.slice(0, 20)));
  } catch {
    // Ignore storage quota errors
  }
}

function loadCustomCidrs(): CidrEntry[] {
  try {
    const raw = localStorage.getItem(STORAGE_CUSTOM_CIDRS_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as CidrEntry[]) : [];
  } catch {
    return [];
  }
}

function saveCustomCidrs(items: CidrEntry[]): void {
  try {
    localStorage.setItem(STORAGE_CUSTOM_CIDRS_KEY, JSON.stringify(items));
  } catch {
    // Ignore storage quota errors
  }
}

export default function App() {
  const [tab, setTab] = useState<TabKey>('scanner');
  const [officialCidrs, setOfficialCidrs] = useState<CidrEntry[]>([]);
  const [customCidrs, setCustomCidrs] = useState<CidrEntry[]>(() =>
    loadCustomCidrs(),
  );
  const [selectedCidrs, setSelectedCidrs] = useState<string[]>(
    DEFAULT_SELECTED_CIDRS,
  );
  const [config, setConfig] = useState<ScanConfig>({
    cidrs: DEFAULT_SELECTED_CIDRS,
    protocol: 'vless',
    probeMode: 'trace',
    port: 443,
    sni: DEFAULT_SNI,
    hostHeader: DEFAULT_SNI,
    wsPath: '/',
    sampleSize: 20,
    concurrency: 6,
    timeoutMs: 2500,
    maxLatencyMs: 400,
    attempts: 2,
  });
  const [credential, setCredential] = useState('');
  const [history, setHistory] = useState<ScanSession[]>(() => loadHistory());
  const [activeSession, setActiveSession] = useState<ScanSession | null>(
    () => loadHistory()[0] ?? null,
  );
  const [scanError, setScanError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);

  const pollTimerRef = useRef<number | null>(null);

  const allCidrs = [...officialCidrs, ...customCidrs];

  useEffect(() => {
    let cancelled = false;
    fetch('/api/cidrs')
      .then((res) => res.json())
      .then((data: { cidrs?: CidrEntry[] }) => {
        if (!cancelled && Array.isArray(data.cidrs)) {
          setOfficialCidrs(data.cidrs);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setScanError('Unable to load Cloudflare CIDR list from server.');
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const upsertHistory = useCallback((session: ScanSession) => {
    setHistory((prev) => {
      const next = [session, ...prev.filter((item) => item.id !== session.id)].slice(
        0,
        20,
      );
      saveHistory(next);
      return next;
    });
  }, []);

  const stopPolling = useCallback(() => {
    if (pollTimerRef.current !== null) {
      window.clearInterval(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  }, []);

  const startPolling = useCallback(
    (scanId: string) => {
      stopPolling();
      pollTimerRef.current = window.setInterval(async () => {
        try {
          const res = await fetch(`/api/scan/${encodeURIComponent(scanId)}`);
          if (!res.ok) {
            stopPolling();
            return;
          }
          const updated = (await res.json()) as ScanSession;
          setActiveSession(updated);
          if (updated.status !== 'running') {
            stopPolling();
            upsertHistory(updated);
          }
        } catch {
          stopPolling();
        }
      }, 450);
    },
    [stopPolling, upsertHistory],
  );

  useEffect(() => {
    return () => stopPolling();
  }, [stopPolling]);

  const handleConfigChange = (partial: Partial<ScanConfig>) => {
    setConfig((prev) => ({ ...prev, ...partial }));
  };

  const handleStartScan = async () => {
    setScanError(null);
    setStarting(true);
    try {
      const payload: ScanConfig = {
        ...config,
        cidrs: selectedCidrs,
        hostHeader: config.hostHeader.trim() || config.sni.trim(),
        wsPath: config.wsPath.trim() || '/',
      };
      const res = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = (await res.json()) as ScanSession & { error?: string };
      if (!res.ok) {
        setScanError(data.error ?? 'Failed to start scan.');
        return;
      }
      setActiveSession(data);
      upsertHistory(data);
      startPolling(data.id);
    } catch {
      setScanError('Could not connect to the scanner API.');
    } finally {
      setStarting(false);
    }
  };

  const handleStopScan = async () => {
    if (!activeSession) return;
    try {
      const res = await fetch(
        `/api/scan/${encodeURIComponent(activeSession.id)}/stop`,
        { method: 'POST' },
      );
      if (res.ok) {
        const updated = (await res.json()) as ScanSession;
        setActiveSession(updated);
        upsertHistory(updated);
      }
    } finally {
      stopPolling();
    }
  };

  const handleToggleCidr = (cidr: string) => {
    setSelectedCidrs((prev) =>
      prev.includes(cidr) ? prev.filter((c) => c !== cidr) : [...prev, cidr],
    );
  };

  const handleSelectAllCidrs = () => {
    setSelectedCidrs(allCidrs.map((c) => c.cidr));
  };

  const handleResetDefaultCidrs = () => {
    setSelectedCidrs(DEFAULT_SELECTED_CIDRS);
  };

  const handleAddCustomCidr = (cidr: string, ipCount: number) => {
    const entry: CidrEntry = {
      cidr,
      label: 'Custom Cloudflare Sub-range',
      ipCount,
      official: false,
    };
    const next = [...customCidrs, entry];
    setCustomCidrs(next);
    saveCustomCidrs(next);
    setSelectedCidrs((prev) => (prev.includes(cidr) ? prev : [...prev, cidr]));
  };

  const handleRemoveCustomCidr = (cidr: string) => {
    const next = customCidrs.filter((c) => c.cidr !== cidr);
    setCustomCidrs(next);
    saveCustomCidrs(next);
    setSelectedCidrs((prev) => prev.filter((c) => c !== cidr));
  };

  const handleSelectHistory = (session: ScanSession) => {
    setActiveSession(session);
    setTab('scanner');
  };

  const handleDeleteHistory = (id: string) => {
    const next = history.filter((item) => item.id !== id);
    setHistory(next);
    saveHistory(next);
    if (activeSession?.id === id) {
      setActiveSession(next[0] ?? null);
    }
    void fetch(`/api/scans/${encodeURIComponent(id)}`, { method: 'DELETE' });
  };

  const navItems: Array<{ key: TabKey; label: string; icon: typeof Radar }> = [
    { key: 'scanner', label: 'Scanner', icon: Radar },
    { key: 'cidrs', label: 'CIDR Lists', icon: Network },
    { key: 'history', label: 'History', icon: History },
    { key: 'openwrt', label: 'OpenWrt Info', icon: Info },
  ];

  return (
    <div className="min-h-screen bg-[#f4f6f9] text-slate-800">
      {/* LuCI-inspired Top Bar */}
      <header className="border-b border-slate-800 bg-[#1f2937] text-white">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 py-3">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded bg-[#0066cc] text-white">
              <Radar className="h-4 w-4" />
            </div>
            <div>
              <h1 className="text-base font-semibold leading-tight tracking-tight">
                luci-app-cfscanner
              </h1>
              <p className="text-[11px] text-slate-300">
                Cloudflare Edge IP Scanner · Web Interface
              </p>
            </div>
          </div>

          <nav className="flex flex-wrap items-center gap-1">
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = tab === item.key;
              return (
                <button
                  key={item.key}
                  type="button"
                  onClick={() => setTab(item.key)}
                  className={`inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium transition-colors ${
                    active
                      ? 'bg-[#0066cc] text-white'
                      : 'text-slate-300 hover:bg-slate-700/70 hover:text-white'
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  {item.label}
                </button>
              );
            })}
          </nav>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-4 py-6">
        {tab === 'scanner' && (
          <ScannerView
            cidrs={allCidrs}
            selectedCidrs={selectedCidrs}
            config={config}
            credential={credential}
            session={activeSession}
            error={scanError}
            starting={starting}
            onConfigChange={handleConfigChange}
            onCredentialChange={setCredential}
            onStartScan={handleStartScan}
            onStopScan={handleStopScan}
            onGoToCidrs={() => setTab('cidrs')}
          />
        )}

        {tab === 'cidrs' && (
          <CidrView
            cidrs={allCidrs}
            selectedCidrs={selectedCidrs}
            onToggleCidr={handleToggleCidr}
            onSelectAll={handleSelectAllCidrs}
            onResetDefaults={handleResetDefaultCidrs}
            onAddCustomCidr={handleAddCustomCidr}
            onRemoveCustomCidr={handleRemoveCustomCidr}
          />
        )}

        {tab === 'history' && (
          <HistoryView
            history={history}
            activeSessionId={activeSession?.id ?? null}
            onSelectSession={handleSelectHistory}
            onDeleteSession={handleDeleteHistory}
          />
        )}

        {tab === 'openwrt' && <OpenWrtInfoView session={activeSession} />}
      </main>
    </div>
  );
}
