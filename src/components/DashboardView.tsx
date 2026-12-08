import React, { useState } from 'react';
import { CaptureMetadata, DiagnosticFinding, DecodedPacket } from '../types/network';
import { DiagnosticEngineResult } from '../engine/diagnosticEngine';
import { AppTab } from './Header';
import { PacketFrequencyChart } from './PacketFrequencyChart';
import {
  Activity,
  Layers,
  Clock,
  HardDrive,
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  HelpCircle,
  ArrowRight,
  Server,
  ShieldCheck,
  FlaskConical,
  Info,
  Sparkles,
  ChevronDown,
  ChevronUp,
  Check,
} from 'lucide-react';

interface DashboardViewProps {
  metadata: CaptureMetadata;
  packets: DecodedPacket[];
  diagResult: DiagnosticEngineResult;
  onNavigate: (tab: AppTab) => void;
  onSelectPacket: (pktNum: number) => void;
  onLoadScenario?: (scenarioId: string) => void;
}

export const DashboardView: React.FC<DashboardViewProps> = ({
  metadata,
  packets,
  diagResult,
  onNavigate,
  onSelectPacket,
  onLoadScenario,
}) => {
  const { scorecard, findings } = diagResult;
  const [showAnomaliesGuide, setShowAnomaliesGuide] = useState(false);
  const totalPkts = metadata.totalPackets || 1;
  const protocolEntries = Object.entries(metadata.protocolCounts)
    .filter(([_, count]) => count > 0)
    .sort((a, b) => b[1] - a[1]);

  const isSampleCapture = metadata.filename === 'dccn_sample_capture.pcap';
  const hasIssues = scorecard.statusColor === 'rose' || scorecard.statusColor === 'amber';

  return (
    <div className="space-y-6">
      {/* 1. Status Banner */}
      <div
        className={`p-4 rounded-xl border flex flex-col md:flex-row md:items-center justify-between gap-4 ${
          scorecard.statusColor === 'rose'
            ? 'bg-rose-950/30 border-rose-800/60 text-rose-200'
            : scorecard.statusColor === 'amber'
            ? 'bg-amber-950/30 border-amber-800/60 text-amber-200'
            : scorecard.statusColor === 'slate'
            ? 'bg-slate-900 border-slate-800 text-slate-300'
            : 'bg-emerald-950/30 border-emerald-800/60 text-emerald-200'
        }`}
      >
        <div className="flex items-start gap-3">
          {scorecard.statusColor === 'rose' ? (
            <AlertOctagon className="w-6 h-6 text-rose-400 shrink-0 mt-0.5" />
          ) : scorecard.statusColor === 'amber' ? (
            <AlertTriangle className="w-6 h-6 text-amber-400 shrink-0 mt-0.5" />
          ) : (
            <CheckCircle2 className="w-6 h-6 text-emerald-400 shrink-0 mt-0.5" />
          )}
          <div>
            <div className="flex items-center gap-2 flex-wrap">
              <span className="text-xs font-bold uppercase tracking-wider px-2 py-0.5 rounded bg-black/40">
                Investigation Status
              </span>
              <h2 className="text-base font-bold tracking-tight">{scorecard.statusSummary}</h2>
              {isSampleCapture && (
                <span className="text-xs px-2 py-0.5 rounded bg-cyan-950/80 border border-cyan-800/80 text-cyan-300 font-medium">
                  Educational Sample Trace Active
                </span>
              )}
            </div>
            <p className="text-xs mt-1 text-slate-300/90 leading-relaxed max-w-3xl">
              {scorecard.limitationsNotice}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0 flex-wrap">
          <button
            onClick={() => onNavigate('findings')}
            className="px-3.5 py-1.5 bg-slate-900/90 hover:bg-slate-800 border border-slate-700 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-colors cursor-pointer"
          >
            <span>Review Findings ({findings.length})</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
          <button
            onClick={() => onNavigate('guided')}
            className="px-3.5 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-semibold flex items-center gap-1.5 shadow-sm transition-colors cursor-pointer"
          >
            <HelpCircle className="w-3.5 h-3.5" />
            <span>Guided Troubleshooter</span>
          </button>
        </div>
      </div>

      {/* Educational Explainer Banner: Clarifies why network warnings/errors appear in default sample trace */}
      {isSampleCapture && hasIssues && (
        <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-3.5 text-xs">
          <div className="flex items-center justify-between gap-3 flex-wrap">
            <div className="flex items-center gap-2 text-slate-300">
              <Info className="w-4 h-4 text-cyan-400 shrink-0" />
              <span>
                <strong>Why are diagnostic warnings/errors appearing?</strong>{' '}
                <span className="text-slate-400">
                  The default educational sample trace simulates real packet-level issues (dropped TCP SYNs, ICMP unreachable, rate burst). The app itself has 0 software errors.
                </span>
              </span>
            </div>
            <div className="flex items-center gap-2 flex-wrap">
              {onLoadScenario && (
                <button
                  onClick={() => onLoadScenario('SCENARIO-1-TCP-HANDSHAKE')}
                  className="px-2.5 py-1 bg-emerald-950 hover:bg-emerald-900 border border-emerald-800 text-emerald-300 font-semibold rounded text-[11px] flex items-center gap-1.5 transition-colors cursor-pointer"
                >
                  <Check className="w-3 h-3" />
                  <span>Load Clean Handshake (0 Errors)</span>
                </button>
              )}
              <button
                onClick={() => setShowAnomaliesGuide(!showAnomaliesGuide)}
                className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300 font-medium rounded text-[11px] flex items-center gap-1 transition-colors cursor-pointer"
              >
                <span>{showAnomaliesGuide ? 'Hide Explanation' : 'Why These Flags?'}</span>
                {showAnomaliesGuide ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}
              </button>
            </div>
          </div>

          {showAnomaliesGuide && (
            <div className="mt-3 pt-3 border-t border-slate-800 grid grid-cols-1 md:grid-cols-3 gap-3 text-slate-300">
              <div className="bg-slate-950/60 p-2.5 rounded border border-slate-800/80">
                <div className="font-semibold text-rose-300 mb-1 flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded-full bg-rose-400"></span>
                  Unanswered TCP SYNs (Packets #6 &amp; #7)
                </div>
                <p className="text-[11px] text-slate-400 leading-normal">
                  Client <code>192.168.1.100</code> sent SYN requests to port 443 at <code>198.51.100.22</code>, but no <code>SYN-ACK</code> arrived. The engine flags this as a potential firewall drop, closed port, or offline host.
                </p>
              </div>

              <div className="bg-slate-950/60 p-2.5 rounded border border-slate-800/80">
                <div className="font-semibold text-amber-300 mb-1 flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded-full bg-amber-400"></span>
                  Traffic Burst Anomaly (t=0.0s)
                </div>
                <p className="text-[11px] text-slate-400 leading-normal">
                  Frequency analysis detected a spike to {diagResult.trafficFrequency.peakRatePerSec} pkts/s, exceeding the statistical threshold ({diagResult.trafficFrequency.burstThresholdRate} pkts/s).
                </p>
              </div>

              <div className="bg-slate-950/60 p-2.5 rounded border border-slate-800/80">
                <div className="font-semibold text-cyan-300 mb-1 flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded-full bg-cyan-400"></span>
                  ICMP Port Unreachable (Packet #8)
                </div>
                <p className="text-[11px] text-slate-400 leading-normal">
                  Router <code>192.168.1.1</code> sent an ICMP Type 3 Code 3 message indicating no process was listening on the requested UDP destination port.
                </p>
              </div>
            </div>
          )}
        </div>
      )}

      {/* 2. Key Metrics Row */}
      <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-6 gap-3">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5">
          <div className="flex items-center justify-between text-slate-400 text-xs mb-1">
            <span>Captured Packets</span>
            <Layers className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-xl font-bold font-mono text-slate-100">{metadata.totalPackets}</div>
          <div className="text-[11px] text-slate-500 mt-0.5">Link: {metadata.networkLinkTypeName}</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5">
          <div className="flex items-center justify-between text-slate-400 text-xs mb-1">
            <span>Volume</span>
            <HardDrive className="w-4 h-4 text-blue-400" />
          </div>
          <div className="text-xl font-bold font-mono text-slate-100">
            {(metadata.totalBytes / 1024).toFixed(1)} <span className="text-xs font-normal text-slate-400">KB</span>
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">Snaplen: {metadata.snaplen}B</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5">
          <div className="flex items-center justify-between text-slate-400 text-xs mb-1">
            <span>Duration</span>
            <Clock className="w-4 h-4 text-indigo-400" />
          </div>
          <div className="text-xl font-bold font-mono text-slate-100">
            {(metadata.durationMs / 1000).toFixed(2)} <span className="text-xs font-normal text-slate-400">s</span>
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">Active capture window</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5">
          <div className="flex items-center justify-between text-slate-400 text-xs mb-1">
            <span>TCP Handshakes</span>
            <Activity className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-xl font-bold font-mono text-emerald-400">{scorecard.metrics.handshakesObserved}</div>
          <div className="text-[11px] text-slate-500 mt-0.5">Completed 3-way</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5">
          <div className="flex items-center justify-between text-slate-400 text-xs mb-1">
            <span>Unanswered SYNs</span>
            <AlertOctagon className="w-4 h-4 text-rose-400" />
          </div>
          <div
            className={`text-xl font-bold font-mono ${
              scorecard.metrics.unansweredSyns > 0 ? 'text-rose-400' : 'text-slate-400'
            }`}
          >
            {scorecard.metrics.unansweredSyns}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">Dropped / filtered / slow</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5">
          <div className="flex items-center justify-between text-slate-400 text-xs mb-1">
            <span>Capture Integrity</span>
            <ShieldCheck className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-base font-bold text-cyan-300 truncate" title={scorecard.captureIntegrity.reasons.join(' ')}>
            {scorecard.captureIntegrity.rating} ({scorecard.captureIntegrity.score}%)
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5 truncate">
            Confidence: <span className="text-slate-300 font-semibold">{scorecard.diagnosticConfidence.rating}</span>
          </div>
        </div>
      </div>

      {/* 3. Recharts Packet Frequency Over Time & Anomaly Burst Highlight */}
      <PacketFrequencyChart
        packets={packets}
        durationMs={metadata.durationMs}
        analysis={diagResult.trafficFrequency}
        onSelectPacket={onSelectPacket}
      />

      {/* 4. Middle Section: Protocol Distribution & Top Endpoints */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
                <Layers className="w-4 h-4 text-cyan-400" />
                Protocol Distribution
              </h3>
              <span className="text-xs text-slate-500 font-mono">{protocolEntries.length} identified</span>
            </div>

            <div className="space-y-3">
              {protocolEntries.map(([proto, count]) => {
                const pct = ((count / totalPkts) * 100).toFixed(1);
                const colorClass =
                  proto === 'TCP'
                    ? 'bg-emerald-500'
                    : proto === 'UDP'
                    ? 'bg-purple-500'
                    : proto === 'DNS'
                    ? 'bg-amber-500'
                    : proto === 'ICMP'
                    ? 'bg-rose-500'
                    : proto === 'ARP'
                    ? 'bg-blue-500'
                    : 'bg-slate-500';

                return (
                  <div key={proto} className="space-y-1">
                    <div className="flex justify-between text-xs">
                      <span className="font-semibold text-slate-300 font-mono">{proto}</span>
                      <span className="text-slate-400 font-mono">
                        {count} pkts ({pct}%)
                      </span>
                    </div>
                    <div className="w-full bg-slate-950 h-2 rounded-full overflow-hidden">
                      <div className={`h-full ${colorClass}`} style={{ width: `${pct}%` }}></div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="mt-4 pt-3 border-t border-slate-800/80 flex justify-end">
            <button
              onClick={() => onNavigate('packets')}
              className="text-xs text-cyan-400 hover:text-cyan-300 font-medium flex items-center gap-1 transition-colors cursor-pointer"
            >
              <span>Explore all packets</span>
              <ArrowRight className="w-3 h-3" />
            </button>
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 lg:col-span-2">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
              <Server className="w-4 h-4 text-blue-400" />
              Endpoint Traffic Activity
            </h3>
            <span className="text-xs text-slate-500 font-mono">{metadata.topSources.length} unique sources</span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-2">
              <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider block">
                Top Source Endpoints
              </span>
              <div className="space-y-1.5">
                {metadata.topSources.slice(0, 4).map((src) => (
                  <div
                    key={src.ip}
                    className="bg-slate-950/70 border border-slate-800/80 p-2.5 rounded-lg flex items-center justify-between text-xs"
                  >
                    <span className="font-mono text-cyan-300 font-medium">{src.ip}</span>
                    <div className="text-right">
                      <span className="font-mono text-slate-200 font-semibold">{src.count} pkts</span>
                      <span className="text-slate-500 text-[11px] block">{src.percentage}% of total</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="space-y-2">
              <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider block">
                Top Destination Endpoints
              </span>
              <div className="space-y-1.5">
                {metadata.topDestinations.slice(0, 4).map((dst) => (
                  <div
                    key={dst.ip}
                    className="bg-slate-950/70 border border-slate-800/80 p-2.5 rounded-lg flex items-center justify-between text-xs"
                  >
                    <span className="font-mono text-indigo-300 font-medium">{dst.ip}</span>
                    <div className="text-right">
                      <span className="font-mono text-slate-200 font-semibold">{dst.count} pkts</span>
                      <span className="text-slate-500 text-[11px] block">{dst.percentage}% of total</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* 5. Priority Diagnostic Findings Preview */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400" />
            <h3 className="text-sm font-bold text-slate-200">Priority Diagnostic Findings</h3>
            <span className="px-2 py-0.5 bg-slate-800 text-slate-300 text-xs font-mono rounded">
              {findings.length} findings generated
            </span>
          </div>
          <button
            onClick={() => onNavigate('findings')}
            className="text-xs text-cyan-400 hover:text-cyan-300 font-medium flex items-center gap-1 transition-colors cursor-pointer"
          >
            <span>View all findings</span>
            <ArrowRight className="w-3 h-3" />
          </button>
        </div>

        <div className="space-y-3">
          {findings.slice(0, 3).map((f) => (
            <div
              key={f.id}
              className={`p-4 rounded-lg border transition-all ${
                f.severity === 'Critical'
                  ? 'bg-rose-950/20 border-rose-900/50'
                  : f.severity === 'Warning'
                  ? 'bg-amber-950/20 border-amber-900/50'
                  : 'bg-slate-950/40 border-slate-800'
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs font-bold px-2 py-0.5 rounded bg-slate-900 text-cyan-400 border border-slate-800">
                    {f.id}
                  </span>
                  <span
                    className={`text-xs font-semibold px-2 py-0.5 rounded ${
                      f.severity === 'Critical'
                        ? 'bg-rose-900/60 text-rose-300'
                        : f.severity === 'Warning'
                        ? 'bg-amber-900/60 text-amber-300'
                        : 'bg-emerald-900/60 text-emerald-300'
                    }`}
                  >
                    {f.severity}
                  </span>
                  <span className="text-xs text-slate-400 font-medium">{f.category}</span>
                </div>
                <div className="text-xs text-slate-400 font-mono">
                  Confidence: <span className="text-slate-200 font-semibold">{f.confidence}</span>
                </div>
              </div>

              <h4 className="text-sm font-bold text-slate-100 mb-1">{f.title}</h4>
              <p className="text-xs text-slate-300 leading-relaxed mb-3">{f.observation}</p>

              <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800/80 text-xs">
                <div className="flex items-center gap-1.5 flex-wrap">
                  <span className="text-slate-500 font-mono text-[11px]">Supporting Packets:</span>
                  {f.supportingPacketNumbers.slice(0, 5).map((pktNum) => (
                    <button
                      key={pktNum}
                      onClick={() => onSelectPacket(pktNum)}
                      className="px-2 py-0.5 bg-slate-800 hover:bg-cyan-900/50 text-cyan-400 hover:text-cyan-300 font-mono text-[11px] rounded border border-slate-700 transition-colors cursor-pointer"
                      title="Inspect packet in Packet Explorer"
                    >
                      #{pktNum}
                    </button>
                  ))}
                </div>

                <button
                  onClick={() => onNavigate('findings')}
                  className="text-xs text-cyan-400 hover:text-cyan-300 font-medium flex items-center gap-1 cursor-pointer"
                >
                  <span>Evidence & Windows Next Steps</span>
                  <ArrowRight className="w-3 h-3" />
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
