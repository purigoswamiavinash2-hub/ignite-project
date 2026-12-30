import React, { useState } from 'react';
import { Link as LinkIcon, Search, AlertCircle, Loader2 } from 'lucide-react';
import { analyzeUrl, AnalysisResult } from '../api/client';
import { RiskBadge } from '../components/RiskBadge';

export const UrlScannerPage: React.FC = () => {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleScan = async () => {
    const trimmed = url.trim();
    if (!trimmed || trimmed.length < 3) {
      setError('Please enter a valid URL or domain to inspect (minimum 3 characters).');
      return;
    }
    if (trimmed.length > 2048) {
      setError('URL exceeds maximum allowed length of 2,048 characters.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const data = await analyzeUrl(trimmed);
      setResult(data);
    } catch (err: any) {
      setError(err.message || 'FastAPI threat engine is offline or unreachable at http://127.0.0.1:8000.');
    } finally {
      setLoading(false);
    }
  };

  const loadSample = (sampleUrl: string) => {
    setUrl(sampleUrl);
    setError(null);
  };

  return (
    <div className="space-y-6">
      <div className="bg-navy-700 border border-navy-500 rounded-xl p-6 shadow-xl">
        <div className="flex items-center gap-2 mb-2">
          <LinkIcon className="w-5 h-5 text-cyan-400" />
          <h2 className="text-lg font-bold text-white">Inspect Suspicious URL & Domain Structure</h2>
        </div>
        <p className="text-sm text-slate-400 mb-4">
          Enter a domain name or full URL to inspect structural integrity, IP hosting, lookalike domain indicators, and top-level domain risk via FastAPI at <code>http://127.0.0.1:8000</code>.
        </p>

        <div className="flex gap-3">
          <input
            type="text"
            value={url}
            onChange={(e) => { setUrl(e.target.value); if (error) setError(null); }}
            placeholder="e.g., http://paypa1-security-update.xyz/verify-login.php"
            className="flex-1 bg-navy-900 border border-navy-500 rounded-lg px-4 py-2.5 text-slate-100 placeholder-slate-500 text-sm font-mono focus:border-cyan-400 focus:outline-none transition-all"
          />
          <button
            onClick={handleScan}
            disabled={loading}
            className="flex items-center gap-2 px-5 py-2.5 bg-gradient-to-r from-cyan-400 to-brand-blue hover:opacity-90 disabled:opacity-50 text-navy-900 font-bold rounded-lg text-sm transition-all shadow-lg shadow-cyan-400/20 whitespace-nowrap"
          >
            {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Search className="w-4 h-4" />}
            <span>{loading ? 'Inspecting via FastAPI...' : 'Analyze URL'}</span>
          </button>
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-2">
          <span className="text-xs text-slate-400 font-semibold">Try Samples:</span>
          <button
            type="button"
            onClick={() => loadSample('http://paypa1-security-update.xyz/verify.php')}
            className="px-2.5 py-1 bg-navy-800 hover:bg-navy-600 border border-navy-500 text-xs text-orange-300 rounded-lg transition-all"
          >
            ⚠️ Typosquatted PayPal
          </button>
          <button
            type="button"
            onClick={() => loadSample('http://192.168.1.1/sbi.login-verify.top')}
            className="px-2.5 py-1 bg-navy-800 hover:bg-navy-600 border border-navy-500 text-xs text-red-300 rounded-lg transition-all"
          >
            ⚠️ Raw IP Address Host
          </button>
          <button
            type="button"
            onClick={() => loadSample('https://google.com')}
            className="px-2.5 py-1 bg-navy-800 hover:bg-navy-600 border border-navy-500 text-xs text-emerald-300 rounded-lg transition-all"
          >
            ✅ Verified Legitimate Domain
          </button>
        </div>
      </div>

      {error && (
        <div className="bg-red-500/10 border border-red-500/30 text-red-400 rounded-xl p-4 flex items-center gap-3 text-sm">
          <AlertCircle className="w-5 h-5 shrink-0" />
          <div className="flex-1">
            <p className="font-semibold">{error}</p>
            {error.includes('127.0.0.1:8000') && (
              <p className="text-xs text-slate-400 mt-1 font-mono">
                Start backend via START_THREATGUARD.bat or `python -m uvicorn backend.main:app --port 8000`
              </p>
            )}
          </div>
        </div>
      )}

      {result && (
        <div className="bg-navy-700 border border-navy-500 rounded-xl p-6 space-y-5 animate-fadeIn">
          <div className="flex justify-between items-start border-b border-navy-500 pb-4">
            <div>
              <div className="flex items-center gap-3 mb-1">
                <span className="font-mono font-bold text-cyan-400">Case #{result.scan_id}</span>
                <RiskBadge level={result.risk_level} />
              </div>
              <p className="text-xs text-slate-400">Analysis Engine: <strong>{result.analysis_type}</strong></p>
              {result.model_confidence !== undefined && result.model_confidence !== null && (
                <p className="text-xs text-cyan-400 mt-0.5">Confidence: <strong>{Math.round(result.model_confidence * 100)}%</strong></p>
              )}
            </div>
            <div className="text-right">
              <div className="text-3xl font-extrabold text-white">{result.risk_score}</div>
              <div className="text-xs text-slate-400">Risk Score / 100</div>
            </div>
          </div>

          <div>
            <h3 className="text-sm font-bold text-cyan-400 mb-2">Safety Recommendation</h3>
            <div className="bg-navy-900 border-l-4 border-cyan-400 p-3.5 rounded text-sm text-slate-200">
              {result.recommendation}
            </div>
          </div>

          <div>
            <h3 className="text-sm font-bold text-slate-200 mb-2">Domain Structural Evidence</h3>
            <ul className="space-y-1.5 text-sm text-slate-300">
              {result.reasons.length === 0 ? (
                <li className="text-emerald-400">No suspicious domain flags detected.</li>
              ) : (
                result.reasons.map((r, idx) => (
                  <li key={idx} className="flex items-start gap-2">
                    <AlertCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
                    <span>{r}</span>
                  </li>
                ))
              )}
            </ul>
          </div>
        </div>
      )}
    </div>
  );
};
