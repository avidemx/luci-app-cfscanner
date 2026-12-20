import { Trash2, Eye } from 'lucide-react';
import type { ScanSession } from '../types';

interface HistoryViewProps {
  history: ScanSession[];
  activeSessionId: string | null;
  onSelectSession: (session: ScanSession) => void;
  onDeleteSession: (id: string) => void;
}

export function HistoryView({
  history,
  activeSessionId,
  onSelectSession,
  onDeleteSession,
}: HistoryViewProps) {
  return (
    <section className="rounded border border-slate-300 bg-white shadow-xs">
      <div className="border-b border-slate-200 bg-slate-50 px-4 py-3">
        <h2 className="text-sm font-semibold text-slate-800">
          Saved Scan History
        </h2>
        <p className="text-xs text-slate-500">
          Stored in this browser across reloads (up to 20 recent scans).
        </p>
      </div>

      {history.length === 0 ? (
        <div className="px-4 py-10 text-center text-sm text-slate-500">
          No saved scans yet. Run a scan from the Scanner tab to record results.
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-semibold uppercase tracking-wide text-slate-600">
                <th className="px-4 py-2.5">Timestamp</th>
                <th className="px-3 py-2.5">Status</th>
                <th className="px-3 py-2.5">Target</th>
                <th className="px-3 py-2.5 text-right">Good / Total</th>
                <th className="px-3 py-2.5 text-right">Best Latency</th>
                <th className="px-4 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {history.map((s) => {
                const isActive = s.id === activeSessionId;
                return (
                  <tr
                    key={s.id}
                    className={isActive ? 'bg-blue-50/60' : 'hover:bg-slate-50'}
                  >
                    <td className="px-4 py-2.5 font-mono text-slate-700">
                      {new Date(s.startedAt).toLocaleString()}
                    </td>
                    <td className="px-3 py-2.5">
                      <span className="rounded border border-slate-200 bg-slate-100 px-1.5 py-0.5 text-[11px] capitalize text-slate-700">
                        {s.status}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 font-mono text-slate-700">
                      {s.config.sni}:{s.config.port}
                      <span className="ml-1.5 font-sans text-slate-400">
                        ({s.config.cidrs.length} CIDR)
                      </span>
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono tabular-nums text-slate-800">
                      <span className="font-semibold text-emerald-700">
                        {s.summary.ok}
                      </span>{' '}
                      / {s.summary.total}
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono tabular-nums text-[#0066cc]">
                      {s.summary.bestLatencyMs !== null
                        ? `${s.summary.bestLatencyMs.toFixed(1)} ms`
                        : '—'}
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => onSelectSession(s)}
                          className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] text-slate-700 hover:bg-slate-100"
                        >
                          <Eye className="h-3 w-3" />
                          Open
                        </button>
                        <button
                          type="button"
                          onClick={() => onDeleteSession(s.id)}
                          className="inline-flex items-center gap-1 rounded border border-rose-200 bg-rose-50 px-2 py-0.5 text-[11px] text-rose-700 hover:bg-rose-100"
                        >
                          <Trash2 className="h-3 w-3" />
                          Delete
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
