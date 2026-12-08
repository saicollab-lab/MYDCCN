/**
 * MyDCCN - Export & Reporting Utilities
 * Generates CSV files and full audit export documents with complete packet traceability
 */

import { DecodedPacket, DiagnosticFinding, CaptureMetadata } from '../types/network';
import { DiagnosticEngineResult } from '../engine/diagnosticEngine';

export function exportPacketsToCsv(packets: DecodedPacket[], filename = 'mydccn_packets.csv') {
  const headers = [
    'PacketNumber',
    'RelativeTimeMs',
    'TimestampSec',
    'Protocol',
    'Source',
    'Destination',
    'SourcePort',
    'DestinationPort',
    'CapturedLength',
    'OriginalLength',
    'Info',
  ];

  const rows = packets.map((p) => [
    p.packetNumber,
    p.relativeTimeMs.toFixed(3),
    p.timestampSeconds,
    `"${p.protocol}"`,
    `"${p.src}"`,
    `"${p.dst}"`,
    p.srcPort ?? '',
    p.dstPort ?? '',
    p.capturedLength,
    p.originalLength,
    `"${(p.info || '').replace(/"/g, '""')}"`,
  ]);

  const csvContent = [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');
  downloadBlob(new Blob([csvContent], { type: 'text/csv;charset=utf-8;' }), filename);
}

export function exportFindingsToCsv(findings: DiagnosticFinding[], filename = 'mydccn_findings.csv') {
  const headers = [
    'FindingID',
    'Title',
    'Category',
    'Protocol',
    'Severity',
    'Confidence',
    'SourceIP',
    'DestinationIP',
    'SourcePort',
    'DestinationPort',
    'Observation',
    'SupportingPackets',
    'PossibleExplanations',
    'Limitations',
    'RecommendedNextSteps',
  ];

  const rows = findings.map((f) => [
    `"${f.id}"`,
    `"${f.title.replace(/"/g, '""')}"`,
    `"${f.category}"`,
    `"${f.protocol || f.category}"`,
    `"${f.severity}"`,
    `"${f.confidence}"`,
    `"${f.endpoints?.src || ''}"`,
    `"${f.endpoints?.dst || ''}"`,
    f.endpoints?.srcPort ?? '',
    f.endpoints?.dstPort ?? '',
    `"${f.observation.replace(/"/g, '""')}"`,
    `"${f.supportingPacketNumbers.join(';')}"`,
    `"${f.possibleExplanations.join(' | ').replace(/"/g, '""')}"`,
    `"${f.limitations.replace(/"/g, '""')}"`,
    `"${f.recommendedNextSteps.join(' | ').replace(/"/g, '""')}"`,
  ]);

  const csvContent = [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');
  downloadBlob(new Blob([csvContent], { type: 'text/csv;charset=utf-8;' }), filename);
}

export function exportFullSummaryToCsv(
  metadata: CaptureMetadata,
  diagResult: DiagnosticEngineResult,
  filename = 'mydccn_full_report.csv'
) {
  const { scorecard, trafficFrequency, findings } = diagResult;
  const lines: string[] = [];

  const esc = (v: string | number) => `"${String(v).replace(/"/g, '""')}"`;

  lines.push('SECTION,KEY,VALUE');
  lines.push(`Capture Summary,Filename,${esc(metadata.filename)}`);
  lines.push(`Capture Summary,LinkType,${esc(metadata.networkLinkTypeName)}`);
  lines.push(`Capture Summary,TotalPackets,${metadata.totalPackets}`);
  lines.push(`Capture Summary,TotalBytes,${metadata.totalBytes}`);
  lines.push(`Capture Summary,ObservedSpanSeconds,${(metadata.durationMs / 1000).toFixed(3)}`);
  lines.push(`Capture Summary,OverallStatus,${esc(scorecard.statusSummary)}`);
  lines.push(
    `Evidence Quality,CaptureIntegrity,${esc(`${scorecard.captureIntegrity.rating} (${scorecard.captureIntegrity.score}/100)`)}`
  );
  lines.push(`Evidence Quality,DiagnosticConfidence,${esc(scorecard.diagnosticConfidence.rating)}`);
  lines.push(
    `Packet Statistics,AverageRatePktsPerSec,${trafficFrequency.hasZeroSpan ? 'N/A (0s span)' : trafficFrequency.overallAverageRatePerSec}`
  );
  lines.push(
    `Packet Statistics,PeakBinRatePktsPerSec,${trafficFrequency.hasZeroSpan ? 'N/A (0s span)' : trafficFrequency.peakRatePerSec}`
  );
  lines.push(`Anomaly Detection,BurstThresholdPktsPerSec,${trafficFrequency.burstThresholdRate}`);
  lines.push(`Anomaly Detection,BurstWindowsDetected,${trafficFrequency.burstWindows.length}`);

  lines.push(`TCP Analysis,CompletedHandshakes,${scorecard.metrics.handshakesObserved}`);
  lines.push(`TCP Analysis,HalfOpenHandshakes,${scorecard.metrics.halfOpenHandshakes}`);
  lines.push(`TCP Analysis,UnansweredSYNs,${scorecard.metrics.unansweredSyns}`);
  lines.push(`TCP Analysis,Retransmissions,${scorecard.metrics.tcpRetransmissions}`);
  lines.push(`TCP Analysis,Resets,${scorecard.metrics.tcpResets}`);
  lines.push(`UDP Analysis,TotalUDPPackets,${scorecard.metrics.udpPacketsTotal}`);
  lines.push(`UDP Analysis,DNSQueries,${scorecard.metrics.dnsQueriesTotal}`);
  lines.push(`UDP Analysis,DNSUnanswered,${scorecard.metrics.dnsUnanswered}`);
  lines.push(`ICMP Analysis,ICMPErrors,${scorecard.metrics.icmpErrors}`);

  Object.entries(metadata.protocolCounts)
    .filter(([, count]) => count > 0)
    .forEach(([proto, count]) => {
      lines.push(`Protocol Distribution,${esc(proto)},${count}`);
    });

  metadata.topSources.forEach((s) => {
    lines.push(`Source IP Stats,${esc(s.ip)},${esc(`${s.count} pkts (${s.percentage}%)`)}`);
  });

  metadata.topDestinations.forEach((d) => {
    lines.push(`Destination IP Stats,${esc(d.ip)},${esc(`${d.count} pkts (${d.percentage}%)`)}`);
  });

  findings.forEach((f) => {
    lines.push(`Finding ${esc(f.id)},${esc(f.title)},${esc(`${f.severity} | ${f.confidence} | ${f.observation}`)}`);
  });

  lines.push(`Limitations,Notice,${esc(scorecard.limitationsNotice)}`);

  downloadBlob(new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' }), filename);
}

export function downloadBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
