import React, { useState } from 'react';
import { DiagnosticFinding } from '../types/network';
import {
  AlertTriangle,
  AlertOctagon,
  CheckCircle2,
  ShieldAlert,
  Info,
  Terminal,
  Copy,
  Check,
  HelpCircle,
  Search,
  Filter,
} from 'lucide-react';
import { exportFindingsToCsv } from '../utils/exportUtils';

interface TroubleshootingFindingsViewProps {
  findings: DiagnosticFinding[];
  onSelectPacket: (pktNum: number) => void;
  onLaunchGuidedTrack?: (category: string) => void;
}

export const TroubleshootingFindingsView: React.FC<TroubleshootingFindingsViewProps> = ({
  findings,
  onSelectPacket,
  onLaunchGuidedTrack,
}) => {
  const [selectedCategory, setSelectedCategory] = useState<string>('ALL');
  const [selectedSeverity, setSelectedSeverity] = useState<string>('ALL');
  const [copiedCommand, setCopiedCommand] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');

  const copyToClipboard = (cmd: string) => {
    navigator.clipboard.writeText(cmd);
    setCopiedCommand(cmd);
    setTimeout(() => setCopiedCommand(null), 2000);
  };

  const filteredFindings = findings.filter((f) => {
    if (selectedCategory !== 'ALL' && f.category !== selectedCategory) return false;
    if (selectedSeverity !== 'ALL' && f.severity !== selectedSeverity) return false;
    if (searchQuery) {
      const q = searchQuery.toLowerCase();
      const match =
        f.id.toLowerCase().includes(q) ||
        f.title.toLowerCase().includes(q) ||
        f.observation.toLowerCase().includes(q);
      if (!match) return false;
    }
    return true;
  });

  return (
    <div className="space-y-5">
      {/* Top Filter and Actions */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <div className="flex items-center gap-1.5 text-slate-400">
            <Filter className="w-3.5 h-3.5" />
            <span>Category:</span>
          </div>

          <select
            value={selectedCategory}
            onChange={(e) => setSelectedCategory(e.target.value)}
            className="bg-slate-950 border border-slate-700 text-slate-200 px-2.5 py-1 rounded-md text-xs focus:outline-hidden"
            aria-label="Filter findings by category"
          >
            <option value="ALL">All Categories</option>
            <option value="TCP Connection">TCP Connection</option>
            <option value="UDP Communication">UDP Communication</option>
            <option value="DNS Resolution">DNS Resolution</option>
            <option value="ICMP & Reachability">ICMP & Reachability</option>
            <option value="Traffic Concentration">Traffic Concentration</option>
            <option value="Traffic Anomaly">Traffic Anomaly</option>
            <option value="Capture Quality">Capture Quality</option>
          </select>

          <span className="text-slate-600">|</span>

          <select
            value={selectedSeverity}
            onChange={(e) => setSelectedSeverity(e.target.value)}
            className="bg-slate-950 border border-slate-700 text-slate-200 px-2.5 py-1 rounded-md text-xs focus:outline-hidden"
            aria-label="Filter findings by severity"
          >
            <option value="ALL">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="Warning">Warning</option>
            <option value="Informational">Informational</option>
            <option value="Quality">Quality Limitation</option>
          </select>
        </div>

        <div className="flex items-center gap-2">
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search findings..."
            className="w-48 bg-slate-950 border border-slate-700 text-slate-200 px-2.5 py-1 rounded-md text-xs focus:outline-hidden placeholder:text-slate-500"
          />

          <button
            onClick={() => exportFindingsToCsv(findings)}
            disabled={findings.length === 0}
            className="px-3 py-1 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-md text-xs font-medium transition-colors cursor-pointer disabled:opacity-50"
          >
            Export Findings CSV
          </button>
        </div>
      </div>

      {/* Findings List */}
      <div className="space-y-4">
        {filteredFindings.map((finding) => {
          const isCritical = finding.severity === 'Critical';
          const isWarning = finding.severity === 'Warning';
          const isQuality = finding.severity === 'Quality';

          return (
            <div
              key={finding.id}
              className={`border rounded-xl p-5 shadow-sm transition-all ${
                isCritical
                  ? 'bg-rose-950/20 border-rose-900/60'
                  : isWarning
                  ? 'bg-amber-950/20 border-amber-900/60'
                  : isQuality
                  ? 'bg-indigo-950/20 border-indigo-900/60'
                  : 'bg-slate-900 border-slate-800'
              }`}
            >
              {/* Finding Title & Badges */}
              <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs font-bold px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-cyan-400">
                    {finding.id}
                  </span>
                  <span
                    className={`text-xs font-bold px-2 py-0.5 rounded ${
                      isCritical
                        ? 'bg-rose-900/60 text-rose-300 border border-rose-800'
                        : isWarning
                        ? 'bg-amber-900/60 text-amber-300 border border-amber-800'
                        : isQuality
                        ? 'bg-indigo-900/60 text-indigo-300 border border-indigo-800'
                        : 'bg-emerald-900/60 text-emerald-300 border border-emerald-800'
                    }`}
                  >
                    {finding.severity}
                  </span>
                  <span className="text-xs font-semibold text-slate-300 px-2 py-0.5 rounded bg-slate-800">
                    {finding.category}
                  </span>
                  {finding.protocol && (
                    <span className="text-xs font-mono font-semibold text-cyan-300 px-2 py-0.5 rounded bg-cyan-950/60 border border-cyan-800/60">
                      {finding.protocol}
                    </span>
                  )}
                </div>

                <div className="flex items-center gap-3 text-xs">
                  <span className="text-slate-400 font-mono">
                    Certainty:{' '}
                    <span className="font-bold text-slate-200">{finding.confidence}</span>
                  </span>
                  {onLaunchGuidedTrack && (
                    <button
                      onClick={() => onLaunchGuidedTrack(finding.category)}
                      className="flex items-center gap-1 text-cyan-400 hover:text-cyan-300 font-medium text-xs cursor-pointer"
                    >
                      <HelpCircle className="w-3.5 h-3.5" />
                      <span>Investigate in Guided Mode</span>
                    </button>
                  )}
                </div>
              </div>

              <h3 className="text-base font-bold text-slate-100 mb-2">{finding.title}</h3>

              {/* 4-Box Evidence Grid: Observation, Supporting Packets, Hypotheses, Limitations */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mt-4 text-xs">
                {/* 1. Direct Observation */}
                <div className="bg-slate-950/70 border border-slate-800/80 rounded-lg p-3.5">
                  <div className="flex items-center gap-1.5 font-bold text-cyan-400 mb-1.5 uppercase tracking-wide text-[11px]">
                    <Search className="w-3.5 h-3.5" />
                    Observed Packet Facts
                  </div>
                  <p className="text-slate-200 leading-relaxed">{finding.observation}</p>
                  <p className="text-slate-400 mt-2 font-mono text-[11px] leading-relaxed">
                    {finding.supportingEvidence}
                  </p>

                  {/* Supporting Packets Link */}
                  {finding.supportingPacketNumbers.length > 0 && (
                    <div className="mt-3 pt-2.5 border-t border-slate-800/80 flex items-center gap-1.5 flex-wrap">
                      <span className="text-slate-500 font-mono text-[11px]">Inspect Packets:</span>
                      {finding.supportingPacketNumbers.map((pktNum) => (
                        <button
                          key={pktNum}
                          onClick={() => onSelectPacket(pktNum)}
                          className="px-2 py-0.5 bg-slate-800 hover:bg-cyan-900/60 text-cyan-300 font-mono rounded border border-slate-700 transition-colors cursor-pointer"
                        >
                          #{pktNum}
                        </button>
                      ))}
                    </div>
                  )}
                </div>

                {/* 2. Measurements table */}
                <div className="bg-slate-950/70 border border-slate-800/80 rounded-lg p-3.5 flex flex-col justify-between">
                  <div>
                    <div className="flex items-center gap-1.5 font-bold text-blue-400 mb-2 uppercase tracking-wide text-[11px]">
                      <Info className="w-3.5 h-3.5" />
                      Measurements & Parameters
                    </div>
                    {finding.measurements && finding.measurements.length > 0 ? (
                      <div className="space-y-1.5">
                        {finding.measurements.map((m, idx) => (
                          <div key={idx} className="flex justify-between py-0.5 border-b border-slate-800/60 font-mono">
                            <span className="text-slate-400">{m.label}:</span>
                            <span className="text-slate-200 font-semibold">{m.value}</span>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <div className="text-slate-500 italic">No discrete time/latency metrics required.</div>
                    )}
                  </div>

                  {finding.endpoints && (
                    <div className="mt-3 pt-2 border-t border-slate-800/80 font-mono text-[11px] text-slate-400">
                      Endpoints: {finding.endpoints.src} &rarr; {finding.endpoints.dst}
                      {finding.endpoints.dstPort ? ` (Port ${finding.endpoints.dstPort})` : ''}
                    </div>
                  )}
                </div>

                {/* 3. Possible & Alternative Explanations */}
                <div className="bg-slate-950/70 border border-slate-800/80 rounded-lg p-3.5">
                  <div className="flex items-center gap-1.5 font-bold text-amber-400 mb-2 uppercase tracking-wide text-[11px]">
                    <AlertTriangle className="w-3.5 h-3.5" />
                    Plausible Interpretations (Hypotheses)
                  </div>
                  <ul className="list-disc list-inside space-y-1 text-slate-300 leading-relaxed">
                    {finding.possibleExplanations.map((exp, idx) => (
                      <li key={idx}>{exp}</li>
                    ))}
                  </ul>

                  {finding.alternativeExplanations.length > 0 && (
                    <div className="mt-2.5 pt-2 border-t border-slate-800/80">
                      <span className="text-[11px] font-semibold text-slate-400 block mb-1">
                        Alternative Possibilities:
                      </span>
                      <ul className="list-disc list-inside space-y-0.5 text-slate-400 text-[11px]">
                        {finding.alternativeExplanations.map((alt, idx) => (
                          <li key={idx}>{alt}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>

                {/* 4. Limitations Notice */}
                <div className="bg-slate-950/70 border border-slate-800/80 rounded-lg p-3.5">
                  <div className="flex items-center gap-1.5 font-bold text-rose-400 mb-1.5 uppercase tracking-wide text-[11px]">
                    <ShieldAlert className="w-3.5 h-3.5" />
                    Crucial Limitations (What Cannot Be Concluded)
                  </div>
                  <p className="text-slate-300 leading-relaxed italic">{finding.limitations}</p>
                </div>
              </div>

              {/* Windows 10 PowerShell Commands */}
              {finding.suggestedWindowsCommands && finding.suggestedWindowsCommands.length > 0 && (
                <div className="mt-4 pt-3 border-t border-slate-800/80 bg-slate-950/90 rounded-lg p-3 border border-slate-800">
                  <div className="flex items-center gap-2 text-xs font-semibold text-slate-300 mb-2">
                    <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                    <span>Recommended Windows 10 Diagnostic Commands</span>
                  </div>
                  <div className="space-y-1.5">
                    {finding.suggestedWindowsCommands.map((cmd, idx) => (
                      <div
                        key={idx}
                        className="flex items-center justify-between bg-slate-900 border border-slate-800 px-3 py-1.5 rounded font-mono text-xs text-cyan-300"
                      >
                        <span className="truncate mr-2">{cmd}</span>
                        <button
                          onClick={() => copyToClipboard(cmd)}
                          className="text-slate-400 hover:text-white p-1 rounded hover:bg-slate-800 shrink-0 transition-colors cursor-pointer"
                          title="Copy command to clipboard"
                          aria-label={`Copy command ${cmd}`}
                        >
                          {copiedCommand === cmd ? (
                            <Check className="w-3.5 h-3.5 text-emerald-400" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          );
        })}

        {filteredFindings.length === 0 && (
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center text-slate-400 text-sm italic">
            No diagnostic findings match the current filter selection.
          </div>
        )}
      </div>
    </div>
  );
};
