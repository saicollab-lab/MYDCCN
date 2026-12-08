import React, { useRef } from 'react';
import { CaptureMetadata, DecodedPacket } from '../types/network';
import { DiagnosticEngineResult } from '../engine/diagnosticEngine';
import {
  exportPacketsToCsv,
  exportFindingsToCsv,
  exportFullSummaryToCsv,
} from '../utils/exportUtils';
import { Printer, Download, FileText } from 'lucide-react';

interface ReportsViewProps {
  metadata: CaptureMetadata;
  packets: DecodedPacket[];
  diagResult: DiagnosticEngineResult;
}

export const ReportsView: React.FC<ReportsViewProps> = ({ metadata, packets, diagResult }) => {
  const { scorecard, findings, trafficFrequency } = diagResult;
  const printAreaRef = useRef<HTMLDivElement>(null);

  const handlePrint = () => {
    const previousTitle = document.title;
    const safeName = metadata.filename.replace(/[^a-zA-Z0-9._-]/g, '_');
    document.title = `MyDCCN_PDF_Summary_${safeName}`;
    window.print();
    setTimeout(() => {
      document.title = previousTitle;
    }, 500);
  };

  const protocolEntries = Object.entries(metadata.protocolCounts)
    .filter(([, count]) => count > 0)
    .sort((a, b) => b[1] - a[1]);

  return (
    <div className="space-y-6">
      {/* Action Toolbar */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4 print:hidden">
        <div>
          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <FileText className="w-5 h-5 text-cyan-400" />
            <span>Investigation Audit Report &amp; Data Export</span>
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Structured formal audit report with evidence traceability, printable to PDF for academic submission.
          </p>
        </div>

        <div className="flex items-center flex-wrap gap-2.5">
          <button
            onClick={() => exportFullSummaryToCsv(metadata, diagResult)}
            className="flex items-center gap-1.5 px-3 py-2 bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 text-xs font-semibold rounded-lg transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export Full Summary (CSV)</span>
          </button>

          <button
            onClick={() => exportPacketsToCsv(packets)}
            disabled={packets.length === 0}
            className="flex items-center gap-1.5 px-3 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs font-semibold rounded-lg transition-colors cursor-pointer disabled:opacity-50"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export Packets (CSV)</span>
          </button>

          <button
            onClick={() => exportFindingsToCsv(findings)}
            disabled={findings.length === 0}
            className="flex items-center gap-1.5 px-3 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs font-semibold rounded-lg transition-colors cursor-pointer disabled:opacity-50"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export Findings (CSV)</span>
          </button>

          <button
            onClick={handlePrint}
            className="flex items-center gap-1.5 px-4 py-2 bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white text-xs font-semibold rounded-lg shadow-sm transition-all cursor-pointer"
          >
            <Printer className="w-3.5 h-3.5" />
            <span>Generate Printable PDF Summary</span>
          </button>
        </div>
      </div>

      {/* Formatted Report Document Canvas */}
      <div
        ref={printAreaRef}
        className="bg-slate-900 border border-slate-800 rounded-xl p-6 sm:p-8 shadow-lg max-w-5xl mx-auto space-y-6 text-slate-200 print:bg-white print:text-slate-900 print:border-0 print:shadow-none print:p-0 print:max-w-none"
      >
        {/* Document Header */}
        <div className="border-b-2 border-slate-800 print:border-slate-300 pb-6 flex flex-col md:flex-row md:items-start justify-between gap-4">
          <div>
            <div className="text-xs uppercase tracking-widest text-cyan-400 print:text-cyan-700 font-bold mb-1">
              Data Communication and Computer Networks (DCCN) Project Report
            </div>
            <h1 className="text-2xl font-bold text-white print:text-slate-900 tracking-tight">
              MyDCCN — Network Traffic Monitoring and Analysis System
            </h1>
            <p className="text-xs text-slate-400 print:text-slate-600 mt-1">
              Evidence-Based Network Troubleshooting, Protocol Dissection &amp; Guided Investigation
            </p>
          </div>

          <div className="md:text-right text-xs font-mono space-y-1">
            <div>
              <span className="text-slate-500">Report Date: </span>
              <span className="text-slate-200 print:text-slate-800">{new Date().toLocaleString()}</span>
            </div>
            <div>
              <span className="text-slate-500">Target File: </span>
              <span className="text-cyan-400 print:text-cyan-700 font-bold">{metadata.filename}</span>
            </div>
            <div>
              <span className="text-slate-500">Format: </span>
              <span className="text-slate-300 print:text-slate-700">{metadata.networkLinkTypeName}</span>
            </div>
          </div>
        </div>

        {/* 1. Executive Summary & Separated Evidence Quality */}
        <div className="space-y-2 break-inside-avoid">
          <h2 className="text-sm font-bold uppercase tracking-wider text-cyan-400 print:text-cyan-700">
            1. Executive Investigation Summary &amp; Evidence Limitations
          </h2>
          <div className="bg-slate-950 print:bg-slate-50 p-4 rounded-lg border border-slate-800 print:border-slate-300 text-xs leading-relaxed space-y-3">
            <div className="flex flex-wrap justify-between items-center gap-2">
              <span className="text-slate-400 print:text-slate-600">Overall Capture Status:</span>
              <span className="font-bold text-sm text-cyan-300 print:text-slate-900">{scorecard.statusSummary}</span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-2 border-t border-slate-800/80 print:border-slate-300">
              <div>
                <span className="text-slate-400 print:text-slate-700 font-semibold block">
                  Capture Integrity: <strong className="text-slate-200 print:text-slate-900">{scorecard.captureIntegrity.rating} ({scorecard.captureIntegrity.score}/100)</strong>
                </span>
                <ul className="list-disc list-inside text-slate-400 print:text-slate-700 text-[11px] mt-1">
                  {scorecard.captureIntegrity.reasons.map((r, i) => (
                    <li key={i}>{r}</li>
                  ))}
                </ul>
              </div>
              <div>
                <span className="text-slate-400 print:text-slate-700 font-semibold block">
                  Diagnostic Confidence: <strong className="text-slate-200 print:text-slate-900">{scorecard.diagnosticConfidence.rating}</strong>
                </span>
                <ul className="list-disc list-inside text-slate-400 print:text-slate-700 text-[11px] mt-1">
                  {scorecard.diagnosticConfidence.reasons.map((r, i) => (
                    <li key={i}>{r}</li>
                  ))}
                </ul>
              </div>
            </div>

            <p className="text-slate-300 print:text-slate-700 pt-2 border-t border-slate-800 print:border-slate-300 text-[11px]">
              {scorecard.limitationsNotice}
            </p>
          </div>
        </div>

        {/* 2. Capture, Packet Rate & Anomaly Statistics */}
        <div className="space-y-2 break-inside-avoid">
          <h2 className="text-sm font-bold uppercase tracking-wider text-cyan-400 print:text-cyan-700">
            2. Capture, Packet Rate &amp; Anomaly Statistics
          </h2>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs font-mono">
            <div className="bg-slate-950 print:bg-slate-50 p-3 rounded border border-slate-800 print:border-slate-300">
              <span className="text-slate-500 print:text-slate-600 block text-[11px]">Total Packets</span>
              <span className="text-slate-100 print:text-slate-900 font-bold text-base">{metadata.totalPackets}</span>
            </div>
            <div className="bg-slate-950 print:bg-slate-50 p-3 rounded border border-slate-800 print:border-slate-300">
              <span className="text-slate-500 print:text-slate-600 block text-[11px]">Total Volume</span>
              <span className="text-slate-100 print:text-slate-900 font-bold text-base">
                {(metadata.totalBytes / 1024).toFixed(2)} KB
              </span>
            </div>
            <div className="bg-slate-950 print:bg-slate-50 p-3 rounded border border-slate-800 print:border-slate-300">
              <span className="text-slate-500 print:text-slate-600 block text-[11px]">Observed Span</span>
              <span className="text-slate-100 print:text-slate-900 font-bold text-base">
                {(metadata.durationMs / 1000).toFixed(3)}s
              </span>
            </div>
            <div className="bg-slate-950 print:bg-slate-50 p-3 rounded border border-slate-800 print:border-slate-300">
              <span className="text-slate-500 print:text-slate-600 block text-[11px]">Average Rate</span>
              <span className="text-cyan-300 print:text-cyan-700 font-bold text-base">
                {trafficFrequency.hasZeroSpan ? 'N/A (0s)' : `${trafficFrequency.overallAverageRatePerSec} pkts/s`}
              </span>
            </div>
            <div className="bg-slate-950 print:bg-slate-50 p-3 rounded border border-slate-800 print:border-slate-300">
              <span className="text-slate-500 print:text-slate-600 block text-[11px]">Peak Bin Rate</span>
              <span className="text-slate-100 print:text-slate-900 font-bold text-base">
                {trafficFrequency.hasZeroSpan ? 'N/A' : `${trafficFrequency.peakRatePerSec} pkts/s`}
              </span>
            </div>
            <div className="bg-slate-950 print:bg-slate-50 p-3 rounded border border-slate-800 print:border-slate-300">
              <span className="text-slate-500 print:text-slate-600 block text-[11px]">Burst Threshold</span>
              <span className="text-slate-100 print:text-slate-900 font-bold text-base">
                {trafficFrequency.burstThresholdRate > 0 ? `${trafficFrequency.burstThresholdRate} pkts/s` : 'None'}
              </span>
            </div>
            <div className="bg-slate-950 print:bg-slate-50 p-3 rounded border border-slate-800 print:border-slate-300">
              <span className="text-slate-500 print:text-slate-600 block text-[11px]">Bursts Detected</span>
              <span className={`font-bold text-base ${trafficFrequency.burstWindows.length > 0 ? 'text-rose-400 print:text-rose-700' : 'text-emerald-400 print:text-emerald-700'}`}>
                {trafficFrequency.burstWindows.length}
              </span>
            </div>
            <div className="bg-slate-950 print:bg-slate-50 p-3 rounded border border-slate-800 print:border-slate-300">
              <span className="text-slate-500 print:text-slate-600 block text-[11px]">TCP Handshakes / SYNs</span>
              <span className="text-emerald-400 print:text-emerald-700 font-bold text-base">
                {scorecard.metrics.handshakesObserved} OK / {scorecard.metrics.unansweredSyns} Drop
              </span>
            </div>
          </div>
        </div>

        {/* 3. Protocol Distribution & IP Endpoint Statistics */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 break-inside-avoid">
          <div className="space-y-2">
            <h2 className="text-sm font-bold uppercase tracking-wider text-cyan-400 print:text-cyan-700">
              3. Protocol Distribution
            </h2>
            <div className="bg-slate-950 print:bg-slate-50 p-3 rounded-lg border border-slate-800 print:border-slate-300 text-xs font-mono space-y-1.5">
              {protocolEntries.length > 0 ? (
                protocolEntries.map(([proto, count]) => (
                  <div key={proto} className="flex justify-between border-b border-slate-800/60 print:border-slate-200 pb-1 last:border-0">
                    <span className="text-slate-300 print:text-slate-900 font-semibold">{proto}</span>
                    <span className="text-slate-400 print:text-slate-700">
                      {count} pkts ({metadata.totalPackets > 0 ? ((count / metadata.totalPackets) * 100).toFixed(1) : '0.0'}%)
                    </span>
                  </div>
                ))
              ) : (
                <div className="text-slate-500 italic">No protocol records in capture.</div>
              )}
            </div>
          </div>

          <div className="space-y-2">
            <h2 className="text-sm font-bold uppercase tracking-wider text-cyan-400 print:text-cyan-700">
              4. Source &amp; Destination IP Statistics
            </h2>
            <div className="bg-slate-950 print:bg-slate-50 p-3 rounded-lg border border-slate-800 print:border-slate-300 text-xs font-mono space-y-2">
              <div>
                <span className="text-slate-500 print:text-slate-600 text-[11px] uppercase block mb-1">Top Sources</span>
                {metadata.topSources.length > 0 ? (
                  metadata.topSources.slice(0, 4).map((s) => (
                    <div key={s.ip} className="flex justify-between">
                      <span className="text-cyan-300 print:text-cyan-800">{s.ip}</span>
                      <span className="text-slate-400 print:text-slate-700">{s.count} pkts ({s.percentage}%)</span>
                    </div>
                  ))
                ) : (
                  <span className="text-slate-500 italic">None</span>
                )}
              </div>
              <div className="pt-2 border-t border-slate-800/80 print:border-slate-200">
                <span className="text-slate-500 print:text-slate-600 text-[11px] uppercase block mb-1">Top Destinations</span>
                {metadata.topDestinations.length > 0 ? (
                  metadata.topDestinations.slice(0, 4).map((d) => (
                    <div key={d.ip} className="flex justify-between">
                      <span className="text-indigo-300 print:text-indigo-800">{d.ip}</span>
                      <span className="text-slate-400 print:text-slate-700">{d.count} pkts ({d.percentage}%)</span>
                    </div>
                  ))
                ) : (
                  <span className="text-slate-500 italic">None</span>
                )}
              </div>
            </div>
          </div>
        </div>

        {/* 5. Detailed Diagnostic Findings */}
        <div className="space-y-3">
          <h2 className="text-sm font-bold uppercase tracking-wider text-cyan-400 print:text-cyan-700">
            5. Detailed TCP / UDP &amp; Diagnostic Findings ({findings.length})
          </h2>

          <div className="space-y-3">
            {findings.map((f) => (
              <div key={f.id} className="bg-slate-950 print:bg-slate-50 p-4 rounded-lg border border-slate-800 print:border-slate-300 text-xs space-y-2 break-inside-avoid">
                <div className="flex flex-wrap justify-between items-center gap-2 font-mono">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="font-bold text-cyan-400 print:text-cyan-700">{f.id}</span>
                    <span className="px-1.5 py-0.5 rounded bg-slate-900 print:bg-white border border-slate-700 print:border-slate-300 text-slate-300 print:text-slate-800">
                      {f.severity}
                    </span>
                    <span className="text-slate-400 print:text-slate-600">{f.category}</span>
                    {f.protocol && <span className="text-cyan-300 print:text-cyan-700">[{f.protocol}]</span>}
                  </div>
                  <span className="text-slate-400 print:text-slate-600">
                    Confidence: <strong className="text-slate-200 print:text-slate-900">{f.confidence}</strong>
                  </span>
                </div>

                <div className="font-bold text-slate-100 print:text-slate-900 text-sm">{f.title}</div>
                <p className="text-slate-300 print:text-slate-800 leading-relaxed">
                  <strong>Observation: </strong>
                  {f.observation}
                </p>

                {f.endpoints && (
                  <div className="text-slate-400 print:text-slate-700 font-mono text-[11px]">
                    <strong>Endpoints: </strong>
                    {f.endpoints.src}
                    {f.endpoints.srcPort ? `:${f.endpoints.srcPort}` : ''} &rarr; {f.endpoints.dst}
                    {f.endpoints.dstPort ? `:${f.endpoints.dstPort}` : ''}
                  </div>
                )}

                <div className="text-slate-400 print:text-slate-700 font-mono text-[11px]">
                  <strong>Supporting Packets: </strong>
                  {f.supportingPacketNumbers.map((n) => `#${n}`).join(', ') || 'N/A'}
                </div>

                <div className="pt-2 border-t border-slate-800 print:border-slate-300 grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px]">
                  <div>
                    <span className="text-slate-400 print:text-slate-700 font-bold block mb-0.5">Possible Causes:</span>
                    <ul className="list-disc list-inside space-y-0.5 text-slate-300 print:text-slate-800">
                      {f.possibleExplanations.map((exp, idx) => (
                        <li key={idx}>{exp}</li>
                      ))}
                    </ul>
                  </div>
                  <div>
                    <span className="text-rose-400 print:text-rose-700 font-bold block mb-0.5">Important Limitations:</span>
                    <p className="text-slate-300 print:text-slate-800 italic">{f.limitations}</p>
                  </div>
                </div>

                {f.recommendedNextSteps.length > 0 && (
                  <div className="pt-2 border-t border-slate-800/80 print:border-slate-200 text-[11px] text-slate-300 print:text-slate-800">
                    <span className="text-cyan-400 print:text-cyan-700 font-bold block mb-0.5">Recommended Troubleshooting Steps:</span>
                    <ul className="list-disc list-inside space-y-0.5">
                      {f.recommendedNextSteps.map((step, idx) => (
                        <li key={idx}>{step}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>

        {/* Academic Sign-off Footer */}
        <div className="pt-8 border-t-2 border-slate-800 mt-8 grid grid-cols-1 sm:grid-cols-2 gap-8 text-xs font-mono text-slate-400">
          <div>
            <div className="h-10 border-b border-slate-700 w-48 mb-1"></div>
            <span>Student Investigator Signature</span>
            <div className="text-[11px] text-slate-500">2nd Year B.Tech CST (DevOps)</div>
          </div>
          <div className="sm:text-right">
            <div className="h-10 border-b border-slate-700 w-48 sm:ml-auto mb-1"></div>
            <span>Academic Faculty / Examiner Reviewer</span>
            <div className="text-[11px] text-slate-500">Data Communication &amp; Computer Networks</div>
          </div>
        </div>
      </div>
    </div>
  );
};
