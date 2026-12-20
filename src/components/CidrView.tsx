import { useState } from 'react';
import { Plus, RotateCcw, Trash2 } from 'lucide-react';
import type { CidrEntry } from '../types';

interface CidrViewProps {
  cidrs: CidrEntry[];
  selectedCidrs: string[];
  onToggleCidr: (cidr: string) => void;
  onSelectAll: () => void;
  onResetDefaults: () => void;
  onAddCustomCidr: (cidr: string, ipCount: number) => void;
  onRemoveCustomCidr: (cidr: string) => void;
}

export function CidrView({
  cidrs,
  selectedCidrs,
  onToggleCidr,
  onSelectAll,
  onResetDefaults,
  onAddCustomCidr,
  onRemoveCustomCidr,
}: CidrViewProps) {
  const [input, setInput] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [validating, setValidating] = useState(false);

  const totalSelectedIps = cidrs
    .filter((c) => selectedCidrs.includes(c.cidr))
    .reduce((sum, c) => sum + c.ipCount, 0);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const trimmed = input.trim();
    if (!trimmed) {
      setError('Enter a Cloudflare IPv4 CIDR (for example, 104.16.132.0/24).');
      return;
    }
    if (cidrs.some((c) => c.cidr === trimmed)) {
      setError('That CIDR is already listed.');
      return;
    }

    setValidating(true);
    try {
      const res = await fetch('/api/cidrs/validate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cidr: trimmed }),
      });
      const data = (await res.json()) as {
        valid?: boolean;
        cidr?: string;
        ipCount?: number;
        error?: string;
      };
      if (!res.ok || !data.valid || !data.cidr || !data.ipCount) {
        setError(data.error ?? 'Invalid CIDR range.');
        return;
      }
      if (cidrs.some((c) => c.cidr === data.cidr)) {
        setError(`${data.cidr} is already in the list.`);
        return;
      }
      onAddCustomCidr(data.cidr, data.ipCount);
      setInput('');
    } catch {
      setError('Failed to validate CIDR range.');
    } finally {
      setValidating(false);
    }
  };

  return (
    <div className="space-y-5">
      <section className="rounded border border-slate-300 bg-white shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-slate-50 px-4 py-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-800">
              Cloudflare IPv4 CIDR Ranges
            </h2>
            <p className="text-xs text-slate-500">
              {selectedCidrs.length} selected ·{' '}
              <span className="font-mono tabular-nums">
                {totalSelectedIps.toLocaleString()}
              </span>{' '}
              addresses in pool
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onSelectAll}
              className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100"
            >
              Select All
            </button>
            <button
              type="button"
              onClick={onResetDefaults}
              className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100"
            >
              <RotateCcw className="h-3 w-3" />
              Defaults
            </button>
          </div>
        </div>

        <form
          onSubmit={handleAdd}
          className="flex flex-wrap items-start gap-2 border-b border-slate-200 bg-white p-4"
        >
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Add sub-range (e.g. 104.16.132.0/24)"
            className="min-w-[240px] flex-1 rounded border border-slate-300 px-3 py-1.5 font-mono text-sm text-slate-800 focus:border-[#0066cc] focus:outline-none"
          />
          <button
            type="submit"
            disabled={validating}
            className="inline-flex items-center gap-1 rounded border border-[#0055aa] bg-[#0066cc] px-3 py-1.5 text-sm font-medium text-white hover:bg-[#0055aa] disabled:opacity-50"
          >
            <Plus className="h-4 w-4" />
            {validating ? 'Checking...' : 'Add Range'}
          </button>
          {error && (
            <div className="w-full text-xs text-rose-700">{error}</div>
          )}
        </form>

        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-semibold uppercase tracking-wide text-slate-600">
                <th className="w-10 px-4 py-2">Use</th>
                <th className="px-3 py-2">CIDR Block</th>
                <th className="px-3 py-2">Label</th>
                <th className="px-3 py-2 text-right">IP Count</th>
                <th className="px-3 py-2 text-right">Type</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {cidrs.map((entry) => {
                const checked = selectedCidrs.includes(entry.cidr);
                return (
                  <tr key={entry.cidr} className="hover:bg-slate-50">
                    <td className="px-4 py-2">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => onToggleCidr(entry.cidr)}
                        className="h-4 w-4 rounded border-slate-300 accent-[#0066cc]"
                      />
                    </td>
                    <td className="px-3 py-2 font-mono font-medium text-slate-900">
                      {entry.cidr}
                    </td>
                    <td className="px-3 py-2 text-slate-600">{entry.label}</td>
                    <td className="px-3 py-2 text-right font-mono text-slate-700 tabular-nums">
                      {entry.ipCount.toLocaleString()}
                    </td>
                    <td className="px-3 py-2 text-right">
                      {entry.official ? (
                        <span className="rounded border border-slate-200 bg-slate-100 px-1.5 py-0.5 text-[11px] text-slate-600">
                          Official
                        </span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => onRemoveCustomCidr(entry.cidr)}
                          className="inline-flex items-center gap-1 rounded border border-rose-200 bg-rose-50 px-2 py-0.5 text-[11px] text-rose-700 hover:bg-rose-100"
                        >
                          <Trash2 className="h-3 w-3" />
                          Remove
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
