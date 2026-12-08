import React from 'react';
import { DiagnosticEngineResult, DiagnosticConfig } from '../engine/diagnosticEngine';
import { CaptureMetadata } from '../types/network';
import {
  Sliders,
  AlertTriangle,
  CheckCircle2,
  AlertOctagon,
  Info,
} from 'lucide-react';

interface NetworkScorecardViewProps {
  metadata: CaptureMetadata;
  diagResult: DiagnosticEngineResult;
  config: DiagnosticConfig;
  onUpdateConfig: (config: DiagnosticConfig) => void;
  onSelectPacket: (pktNum: number) => void;
}

export const NetworkScorecardView: React.FC<NetworkScorecardViewProps> = ({
  metadata,
  diagResult,
  config,
  onUpdateConfig,
  onSelectPacket,
}) => {
  const { scorecard, alerts } = diagResult;

  const handleConcentrationChange = (val: number) => {
    onUpdateConfig({ ...config, trafficConcentrationThresholdPercent: val });
  };

  return (
    <div className="space-y-6">
      {/* 1. Scorecard Header & Status */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-sm">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800 pb-5 mb-5">
          <div>
            <div className="flex items-center gap-2 mb-1">
              <span className="font-bold text-xs uppercase tracking-wider px-2 py-0.5 rounded bg-cyan-950 border border-cyan-800 text-cyan-400">
                Evaluation Matrix
              </span>
              <h2 className="text-lg font-bold text-slate-100">Network Investigation Scorecard</h2>
            </div>
            <p className="text-xs text-slate-400">
              Deterministic, evidence-grounded assessment of capture integrity and observed protocol communications.
            </p>
          </div>

          <div className="text-right">
            <span className="text-[11px] text-slate-500 uppercase tracking-wider block">
              Capture Integrity / Confidence
            </span>
            <span className="font-bold text-sm text-cyan-400">
              {scorecard.captureIntegrity.rating} ({scorecard.captureIntegrity.score}%) &bull;{' '}
              {scorecard.diagnosticConfidence.rating}
            </span>
          </div>
        </div>

        {/* Status Callout */}
        <div
          className={`p-4 rounded-xl border flex items-start gap-3 ${
            scorecard.statusColor === 'rose'
              ? 'bg-rose-950/20 border-rose-900/60 text-rose-200'
              : scorecard.statusColor === 'amber'
              ? 'bg-amber-950/20 border-amber-900/60 text-amber-200'
              : 'bg-emerald-950/20 border-emerald-900/60 text-emerald-200'
          }`}
        >
          {scorecard.statusColor === 'rose' ? (
            <AlertOctagon className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
          ) : scorecard.statusColor === 'amber' ? (
            <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
          ) : (
            <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
          )}
          <div>
            <div className="font-bold text-sm">{scorecard.statusSummary}</div>
            <p className="text-xs text-slate-300/90 mt-1 leading-relaxed">
              {scorecard.limitationsNotice}
            </p>
          </div>
        </div>

        {/* Detailed Metrics Breakdown */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mt-5">
          <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800">
            <span className="text-slate-500 text-xs block mb-1">TCP Handshakes Observed</span>
            <div className="text-xl font-bold font-mono text-emerald-400">
              {scorecard.metrics.handshakesObserved}
            </div>
            <span className="text-[11px] text-slate-500">Full 3-way established</span>
          </div>

          <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800">
            <span className="text-slate-500 text-xs block mb-1">Unanswered SYNs</span>
            <div
              className={`text-xl font-bold font-mono ${
                scorecard.metrics.unansweredSyns > 0 ? 'text-rose-400' : 'text-slate-400'
              }`}
            >
              {scorecard.metrics.unansweredSyns}
            </div>
            <span className="text-[11px] text-slate-500">No SYN-ACK / RST seen</span>
          </div>

          <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800">
            <span className="text-slate-500 text-xs block mb-1">DNS Resolution Errors</span>
            <div
              className={`text-xl font-bold font-mono ${
                scorecard.metrics.dnsErrors > 0 || scorecard.metrics.dnsUnanswered > 0
                  ? 'text-amber-400'
                  : 'text-slate-400'
              }`}
            >
              {scorecard.metrics.dnsErrors + scorecard.metrics.dnsUnanswered}
            </div>
            <span className="text-[11px] text-slate-500">
              {scorecard.metrics.dnsUnanswered} timeouts, {scorecard.metrics.dnsErrors} errors
            </span>
          </div>

          <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800">
            <span className="text-slate-500 text-xs block mb-1">ICMP Exceptions</span>
            <div
              className={`text-xl font-bold font-mono ${
                scorecard.metrics.icmpErrors > 0 ? 'text-rose-400' : 'text-slate-400'
              }`}
            >
              {scorecard.metrics.icmpErrors}
            </div>
            <span className="text-[11px] text-slate-500">Unreachable / TTL 0</span>
          </div>
        </div>

        {/* Separated Capture Integrity vs Diagnostic Confidence */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 mt-4 text-xs">
          <div className="bg-slate-950/80 p-3.5 rounded-lg border border-slate-800">
            <div className="flex items-center justify-between mb-1.5">
              <span className="font-bold text-cyan-400 uppercase tracking-wider text-[11px]">
                A. Capture Integrity
              </span>
              <span className="font-mono font-bold text-slate-200">
                {scorecard.captureIntegrity.rating} ({scorecard.captureIntegrity.score}/100)
              </span>
            </div>
            <ul className="list-disc list-inside space-y-0.5 text-slate-400">
              {scorecard.captureIntegrity.reasons.map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ul>
          </div>

          <div className="bg-slate-950/80 p-3.5 rounded-lg border border-slate-800">
            <div className="flex items-center justify-between mb-1.5">
              <span className="font-bold text-emerald-400 uppercase tracking-wider text-[11px]">
                B. Diagnostic Confidence
              </span>
              <span className="font-mono font-bold text-slate-200">
                {scorecard.diagnosticConfidence.rating}
              </span>
            </div>
            <ul className="list-disc list-inside space-y-0.5 text-slate-400">
              {scorecard.diagnosticConfidence.reasons.map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ul>
          </div>
        </div>

        {/* Academic Note */}
        <div className="mt-4 p-3.5 bg-slate-950/60 rounded-lg border border-slate-800 text-xs text-slate-400 leading-relaxed">
          <div className="flex items-center gap-1.5 font-bold text-slate-300 mb-1">
            <Info className="w-3.5 h-3.5 text-cyan-400" />
            <span>Academic Note on Network Health Formulas</span>
          </div>
          MyDCCN does not calculate arbitrary percentage scores (such as &quot;87% Network Health&quot;). In
          real-world network engineering and DevOps, traffic health is multidimensional: a single unanswered
          SYN may represent a critical service outage or standard firewall behavior. All findings provide
          explicit metrics, verifiable byte evidence, and transparent alternative interpretations.
        </div>
      </div>

      {/* 2. Configurable Explainable Alerts */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-sm">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800 pb-4 mb-5">
          <div className="flex items-center gap-2">
            <Sliders className="w-5 h-5 text-cyan-400" />
            <div>
              <h3 className="text-base font-bold text-slate-100">Explainable Network Alerts</h3>
              <p className="text-xs text-slate-400">
                Rule-based alerts with transparent criteria, configurable sensitivity, and benign explanations.
              </p>
            </div>
          </div>

          <div className="bg-slate-950 border border-slate-800 px-3.5 py-2 rounded-lg flex items-center gap-3 text-xs">
            <span className="text-slate-400 font-medium">Traffic Concentration Threshold:</span>
            <input
              type="range"
              min="20"
              max="90"
              step="5"
              value={config.trafficConcentrationThresholdPercent}
              onChange={(e) => handleConcentrationChange(parseInt(e.target.value, 10))}
              className="accent-cyan-400 cursor-pointer"
            />
            <span className="font-mono text-cyan-400 font-bold w-10 text-right">
              {config.trafficConcentrationThresholdPercent}%
            </span>
          </div>
        </div>

        <div className="space-y-4">
          {alerts.map((alert) => (
            <div
              key={alert.id}
              className={`p-4 rounded-xl border text-xs ${
                alert.severity === 'Critical'
                  ? 'bg-rose-950/20 border-rose-900/60'
                  : 'bg-amber-950/20 border-amber-900/60'
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs font-bold text-cyan-400 bg-slate-950 px-2 py-0.5 rounded border border-slate-800">
                    {alert.id}
                  </span>
                  <span
                    className={`px-2 py-0.5 rounded font-bold ${
                      alert.severity === 'Critical'
                        ? 'bg-rose-900/60 text-rose-300'
                        : 'bg-amber-900/60 text-amber-300'
                    }`}
                  >
                    {alert.severity}
                  </span>
                  <span className="font-bold text-slate-200 text-sm">{alert.title}</span>
                </div>

                <div className="flex items-center gap-1.5 font-mono text-slate-400">
                  <span>Supporting:</span>
                  {alert.supportingPackets.map((pkt) => (
                    <button
                      key={pkt}
                      onClick={() => onSelectPacket(pkt)}
                      className="px-2 py-0.5 bg-slate-800 hover:bg-cyan-900/60 text-cyan-300 rounded border border-slate-700 transition-colors cursor-pointer"
                    >
                      #{pkt}
                    </button>
                  ))}
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 mt-3">
                <div className="bg-slate-950/80 p-3 rounded-lg border border-slate-800/80 space-y-1">
                  <div className="flex justify-between font-mono">
                    <span className="text-slate-400">Endpoint:</span>
                    <span className="text-slate-200">{alert.endpoint}</span>
                  </div>
                  <div className="flex justify-between font-mono">
                    <span className="text-slate-400">Observed Value:</span>
                    <span className="text-cyan-300 font-bold">{alert.observedValue}</span>
                  </div>
                  <div className="flex justify-between font-mono">
                    <span className="text-slate-400">Configured Threshold:</span>
                    <span className="text-slate-300">{alert.threshold}</span>
                  </div>
                </div>

                <div className="bg-slate-950/80 p-3 rounded-lg border border-slate-800/80 space-y-1.5">
                  <div>
                    <span className="text-slate-400 font-semibold block">Reason Flagged:</span>
                    <span className="text-slate-300">{alert.reasonFlagged}</span>
                  </div>
                  <div>
                    <span className="text-amber-400/90 font-semibold block">Plausible Benign Causes:</span>
                    <span className="text-slate-300">{alert.benignExplanations}</span>
                  </div>
                </div>
              </div>
            </div>
          ))}

          {alerts.length === 0 && (
            <div className="p-8 text-center text-slate-400 text-xs italic bg-slate-950/50 rounded-xl border border-slate-800">
              No alert thresholds exceeded. All observed parameters remain within nominal limits.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
