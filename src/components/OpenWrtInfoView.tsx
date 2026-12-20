import { useState } from 'react';
import { Check, Copy, Download, Info } from 'lucide-react';
import type { ScanSession } from '../types';
import { buildUciConfig, downloadTextFile } from '../utils/export';

interface OpenWrtInfoViewProps {
  session: ScanSession | null;
}

export function OpenWrtInfoView({ session }: OpenWrtInfoViewProps) {
  const [copied, setCopied] = useState(false);

  const uciSnippet = session
    ? buildUciConfig(session)
    : `# Sample /etc/config/cfscanner
config cfscanner 'main'
\toption enabled '1'
\toption port '443'
\toption sni 'cloudflare.com'
\toption max_latency_ms '400'
\toption timeout_ms '2500'
\toption concurrency '6'
\tlist cidr '104.16.0.0/13'
\tlist cidr '172.64.0.0/13'
`;

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(uciSnippet);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Ignore clipboard failures
    }
  };

  return (
    <div className="space-y-5">
      <section className="rounded border border-slate-300 bg-white shadow-xs">
        <div className="flex items-center gap-2 border-b border-slate-200 bg-slate-50 px-4 py-3">
          <Info className="h-4 w-4 text-[#0066cc]" />
          <h2 className="text-sm font-semibold text-slate-800">
            Imported Repository Notes
          </h2>
        </div>
        <div className="space-y-3 p-4 text-sm text-slate-700">
          <p>
            The imported default branch of{' '}
            <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs text-slate-900">
              avidemx/luci-app-cfscanner
            </code>{' '}
            contained only{' '}
            <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs text-slate-900">
              README.md
            </code>{' '}
            and{' '}
            <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs text-slate-900">
              .github/workflows/build-openwrt-25-x86_64-r2.yml
            </code>
            . Native Go/LuCI sources live on the{' '}
            <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs text-slate-900">
              feat/openwrt-luci-integration
            </code>{' '}
            branch.
          </p>

          <dl className="grid grid-cols-1 gap-2 rounded border border-slate-200 bg-slate-50 p-3 text-xs sm:grid-cols-2">
            <div>
              <dt className="text-slate-500">Target Firmware</dt>
              <dd className="font-mono font-medium text-slate-800">
                OpenWrt 25.12.6 / x86_64
              </dd>
            </div>
            <div>
              <dt className="text-slate-500">Package Release</dt>
              <dd className="font-mono font-medium text-slate-800">
                luci-app-cfscanner (PKG_RELEASE:=2)
              </dd>
            </div>
            <div>
              <dt className="text-slate-500">Go Backend Path</dt>
              <dd className="font-mono font-medium text-slate-800">
                backend/golang (Go 1.20.14)
              </dd>
            </div>
            <div>
              <dt className="text-slate-500">Packaging Format</dt>
              <dd className="font-mono font-medium text-slate-800">
                Unified OpenWrt APK
              </dd>
            </div>
          </dl>

          <p className="text-xs text-slate-500">
            This web application runs live Cloudflare edge HTTPS and WebSocket+TLS handshake probes (for VLESS, VMess, and Trojan profiles) in place of the missing cross-compiled Go/Xray binary. Full encrypted tunnel payload testing, OpenWrt package building, and direct router UCI writes require the native OpenWrt environment; export Xray outbound JSON or a UCI snippet below.
          </p>
        </div>
      </section>

      <section className="rounded border border-slate-300 bg-white shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-4 py-3">
          <h2 className="text-sm font-semibold text-slate-800">
            UCI Config Snippet (/etc/config/cfscanner)
          </h2>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100"
            >
              {copied ? (
                <Check className="h-3.5 w-3.5 text-emerald-600" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
              {copied ? 'Copied' : 'Copy'}
            </button>
            <button
              type="button"
              onClick={() =>
                downloadTextFile(
                  'cfscanner.uci',
                  uciSnippet,
                  'text/plain;charset=utf-8',
                )
              }
              className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100"
            >
              <Download className="h-3.5 w-3.5" />
              Download
            </button>
          </div>
        </div>
        <pre className="overflow-x-auto bg-slate-900 p-4 font-mono text-xs leading-relaxed text-slate-100">
          {uciSnippet}
        </pre>
      </section>
    </div>
  );
}
