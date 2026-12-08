/**
 * MyDCCN - Evidence-Based Troubleshooting Engine
 * Deterministic, traceable network diagnostic analysis grounded directly in packet bytes
 */

import {
  DecodedPacket,
  CaptureMetadata,
  DiagnosticFinding,
  TimelineEvent,
  SeverityLevel,
  CaptureIntegrityAssessment,
  DiagnosticConfidenceAssessment,
} from '../types/network';
import { calculateTrafficFrequency, TrafficFrequencyAnalysis } from './trafficFrequency';

export interface DiagnosticEngineResult {
  findings: DiagnosticFinding[];
  timeline: TimelineEvent[];
  trafficFrequency: TrafficFrequencyAnalysis;
  scorecard: {
    statusSummary:
      | 'Observation requires investigation'
      | 'Evidence suggests a possible problem'
      | 'No relevant issue detected in analyzed evidence'
      | 'Insufficient evidence to assess';
    statusColor: string;
    metrics: {
      totalPackets: number;
      totalBytes: number;
      durationMs: number;
      handshakesObserved: number;
      halfOpenHandshakes: number;
      unansweredSyns: number;
      tcpRetransmissions: number;
      tcpResets: number;
      udpPacketsTotal: number;
      dnsQueriesTotal: number;
      dnsUnanswered: number;
      dnsErrors: number;
      icmpErrors: number;
      burstCount: number;
      captureQualityIssues: number;
    };
    evidenceQualityRating: 'High' | 'Moderate' | 'Limited (Partial Capture)' | 'Severely Truncated';
    captureIntegrity: CaptureIntegrityAssessment;
    diagnosticConfidence: DiagnosticConfidenceAssessment;
    limitationsNotice: string;
  };
  alerts: {
    id: string;
    title: string;
    severity: SeverityLevel;
    endpoint: string;
    observedValue: string;
    threshold: string;
    supportingPackets: number[];
    reasonFlagged: string;
    benignExplanations: string;
    suggestedInvestigation: string;
  }[];
}

export interface DiagnosticConfig {
  trafficConcentrationThresholdPercent: number; // default 45%
  synRetransmitThreshold: number; // default 2
  dnsLatencyThresholdMs: number; // default 300ms
}

export const DEFAULT_DIAGNOSTIC_CONFIG: DiagnosticConfig = {
  trafficConcentrationThresholdPercent: 45,
  synRetransmitThreshold: 2,
  dnsLatencyThresholdMs: 300,
};

export function runDiagnosticEngine(
  packets: DecodedPacket[],
  metadata: CaptureMetadata,
  config: DiagnosticConfig = DEFAULT_DIAGNOSTIC_CONFIG
): DiagnosticEngineResult {
  const findings: DiagnosticFinding[] = [];
  const timeline: TimelineEvent[] = [];
  const alerts: DiagnosticEngineResult['alerts'] = [];
  const trafficFrequency = calculateTrafficFrequency(packets, metadata.durationMs);

  if (packets.length === 0) {
    findings.push({
      id: 'FIND-QUAL-000',
      title: 'Empty Capture Buffer',
      category: 'Capture Quality',
      protocol: 'N/A',
      severity: 'Quality',
      confidence: 'Confirmed',
      observation: 'Zero packets were found in the uploaded capture file.',
      supportingEvidence: 'Packet count: 0.',
      supportingPacketNumbers: [],
      possibleExplanations: ['Capture was stopped before any traffic occurred', 'Empty file or filtered capture'],
      alternativeExplanations: ['Filter applied at capture time excluded all frames'],
      limitations: 'Cannot perform network diagnostics on an empty dataset.',
      recommendedNextSteps: [
        'Repeat capture on an active interface (e.g. Wireshark/dumpcap: dumpcap -i 1 -w capture.pcap)',
        'Ensure traffic is generated during the capture window',
      ],
      suggestedWindowsCommands: ['Get-NetAdapter', 'Test-NetConnection -ComputerName 8.8.8.8'],
    });

    return {
      findings,
      timeline: [],
      trafficFrequency,
      scorecard: {
        statusSummary: 'Insufficient evidence to assess',
        statusColor: 'slate',
        metrics: {
          totalPackets: 0,
          totalBytes: 0,
          durationMs: 0,
          handshakesObserved: 0,
          halfOpenHandshakes: 0,
          unansweredSyns: 0,
          tcpRetransmissions: 0,
          tcpResets: 0,
          udpPacketsTotal: 0,
          dnsQueriesTotal: 0,
          dnsUnanswered: 0,
          dnsErrors: 0,
          icmpErrors: 0,
          burstCount: 0,
          captureQualityIssues: 1,
        },
        evidenceQualityRating: 'Limited (Partial Capture)',
        captureIntegrity: {
          rating: 'Empty',
          score: 0,
          reasons: ['Capture contains 0 packets.'],
        },
        diagnosticConfidence: {
          rating: 'Insufficient',
          reasons: ['No packet evidence available to evaluate network behavior.'],
        },
        limitationsNotice: 'Capture is empty. No protocol interaction can be verified.',
      },
      alerts: [],
    };
  }

  // Trackers
  let handshakesObserved = 0;
  let halfOpenHandshakes = 0;
  let unansweredSynsCount = 0;
  let tcpRetransmissionsCount = 0;
  let tcpResetsCount = 0;
  let udpPacketsTotal = 0;
  let dnsQueriesTotal = 0;
  let dnsUnansweredCount = 0;
  let dnsErrorsCount = 0;
  let icmpErrorsCount = 0;
  let captureQualityIssuesCount = 0;

  // 1. CAPTURE QUALITY ASSESSMENT
  const truncatedPackets = packets.filter((p) => p.isTruncated);
  if (truncatedPackets.length > 0) {
    captureQualityIssuesCount++;
    const samplePkts = truncatedPackets.slice(0, 5).map((p) => p.packetNumber);
    findings.push({
      id: 'FIND-QUAL-001',
      title: 'Truncated Packet Data (Snaplen Cutoff)',
      category: 'Capture Quality',
      protocol: 'N/A',
      severity: 'Quality',
      confidence: 'Confirmed',
      observation: `${truncatedPackets.length} of ${packets.length} packets have captured length smaller than original wire length.`,
      supportingEvidence: `Sample packet #${samplePkts[0]}: captured ${packets[samplePkts[0] - 1].capturedLength} bytes vs wire length ${packets[samplePkts[0] - 1].originalLength} bytes.`,
      supportingPacketNumbers: samplePkts,
      measurements: [
        { label: 'Truncated Packets', value: `${truncatedPackets.length} (${((truncatedPackets.length / packets.length) * 100).toFixed(1)}%)` },
      ],
      possibleExplanations: ['Capture tool configured with short snapshot length (e.g. -s 64 or -s 96)'],
      alternativeExplanations: ['Hardware buffer overrun on the capture interface'],
      limitations: 'Application payloads beyond the snaplen boundary cannot be inspected.',
      recommendedNextSteps: ['Re-capture with full snapshot length enabled (e.g. dumpcap -s 0)'],
      suggestedWindowsCommands: ['dumpcap -D', 'dumpcap -i 1 -s 0 -w full_capture.pcap'],
    });
  }

  if (metadata.hasMissingTimestamps || metadata.hasNonMonotonicTimestamps) {
    captureQualityIssuesCount++;
    findings.push({
      id: 'FIND-QUAL-002',
      title: metadata.hasMissingTimestamps ? 'Missing Packet Timestamps' : 'Non-Monotonic Packet Timestamps',
      category: 'Capture Quality',
      protocol: 'N/A',
      severity: 'Quality',
      confidence: 'Confirmed',
      observation: metadata.hasMissingTimestamps
        ? 'One or more packets contain zeroed timestamps (0s).'
        : 'Packet timestamps are not strictly increasing across the capture.',
      supportingEvidence: `Observed span: ${(metadata.durationMs / 1000).toFixed(3)}s across ${packets.length} packets.`,
      supportingPacketNumbers: [1],
      possibleExplanations: ['Simple Packet Block without timestamps or unsynchronized capture clock'],
      alternativeExplanations: ['Multi-interface capture merged out of chronological order'],
      limitations: 'Latency, RTT, and packet rate calculations may be unreliable when timestamps are missing or out of order.',
      recommendedNextSteps: ['Re-capture using Enhanced Packet Blocks (PCAPNG) or standard libpcap timestamps'],
    });
  }

  // 2. TCP CONNECTION & RETRANSMISSION INVESTIGATION
  const synPackets: DecodedPacket[] = [];
  const rstPackets: DecodedPacket[] = [];
  const pairedRstPacketNums = new Set<number>();
  const streamsMap = new Map<string, DecodedPacket[]>();
  const seenTcpSeqs = new Map<string, number>(); // key -> first packetNumber
  const retransmissionPkts: DecodedPacket[] = [];

  packets.forEach((p) => {
    if (p.udp) {
      udpPacketsTotal++;
    }
    if (p.tcp) {
      const fwd = `${p.src}:${p.tcp.srcPort} -> ${p.dst}:${p.tcp.dstPort}`;
      const rev = `${p.dst}:${p.tcp.dstPort} -> ${p.src}:${p.tcp.srcPort}`;
      const streamId = [fwd, rev].sort()[0];

      if (!streamsMap.has(streamId)) {
        streamsMap.set(streamId, []);
      }
      streamsMap.get(streamId)!.push(p);

      // Detect TCP retransmissions (repeated SYN or repeated Seq with FIN/PSH/payload)
      const ipHdrLen = p.ipv4 ? p.ipv4.ihl * 4 : 40;
      const tcpHdrLen = p.tcp.dataOffset * 4;
      const ethLen = p.ethernet ? 14 : 0;
      const hasPayload = p.capturedLength > ethLen + ipHdrLen + tcpHdrLen;
      if (p.tcp.flags.syn || p.tcp.flags.fin || hasPayload) {
        const seqKey = `${fwd}|seq=${p.tcp.seqNumber}|syn=${p.tcp.flags.syn}|fin=${p.tcp.flags.fin}`;
        if (seenTcpSeqs.has(seqKey)) {
          p.tcp.isRetransmission = true;
          tcpRetransmissionsCount++;
          retransmissionPkts.push(p);
          timeline.push({
            id: `TL-RETX-${p.packetNumber}`,
            packetNumber: p.packetNumber,
            relativeTimeMs: p.relativeTimeMs,
            timeFormatted: formatMs(p.relativeTimeMs),
            category: 'Retransmission',
            severity: 'Warning',
            title: `TCP Retransmission (Seq=${p.tcp.seqNumber})`,
            description: `Retransmitted ${p.tcp.flagsSummary} from ${p.src}:${p.tcp.srcPort} to ${p.dst}:${p.tcp.dstPort} (original in #${seenTcpSeqs.get(seqKey)})`,
            src: `${p.src}:${p.tcp.srcPort}`,
            dst: `${p.dst}:${p.tcp.dstPort}`,
            protocol: 'TCP',
            associatedPacketNumbers: [seenTcpSeqs.get(seqKey)!, p.packetNumber],
          });
        } else {
          seenTcpSeqs.set(seqKey, p.packetNumber);
        }
      }

      if (p.tcp.isHandshakeSyn) synPackets.push(p);
      if (p.tcp.isReset) {
        rstPackets.push(p);
        tcpResetsCount++;
      }
    }
  });

  synPackets.forEach((synPkt) => {
    const src = synPkt.src;
    const dst = synPkt.dst;
    const sPort = synPkt.tcp!.srcPort;
    const dPort = synPkt.tcp!.dstPort;
    const fwdKey = `${src}:${sPort} -> ${dst}:${dPort}`;
    const revKey = `${dst}:${dPort} -> ${src}:${sPort}`;
    const streamId = [fwdKey, revKey].sort()[0];
    const streamPkts = streamsMap.get(streamId) || [];

    const synAckPkt = streamPkts.find(
      (p) =>
        p.packetNumber > synPkt.packetNumber &&
        p.src === dst &&
        p.dst === src &&
        p.tcp?.srcPort === dPort &&
        p.tcp?.dstPort === sPort &&
        p.tcp?.flags.syn &&
        p.tcp?.flags.ack
    );

    timeline.push({
      id: `TL-SYN-${synPkt.packetNumber}`,
      packetNumber: synPkt.packetNumber,
      relativeTimeMs: synPkt.relativeTimeMs,
      timeFormatted: formatMs(synPkt.relativeTimeMs),
      category: 'TCP Handshake',
      severity: 'Informational',
      title: `TCP SYN (Connection Request)`,
      description: `Client initiated TCP connection to port ${dPort} (Seq=${synPkt.tcp!.seqNumber})`,
      src: `${src}:${sPort}`,
      dst: `${dst}:${dPort}`,
      protocol: 'TCP',
      associatedPacketNumbers: [synPkt.packetNumber],
    });

    if (synAckPkt) {
      const finalAckPkt = streamPkts.find(
        (p) =>
          p.packetNumber > synAckPkt.packetNumber &&
          p.src === src &&
          p.dst === dst &&
          p.tcp?.srcPort === sPort &&
          p.tcp?.dstPort === dPort &&
          p.tcp?.flags.ack &&
          !p.tcp?.flags.syn
      );

      if (finalAckPkt) {
        handshakesObserved++;
        const handshakeLatencyMs = finalAckPkt.relativeTimeMs - synPkt.relativeTimeMs;

        timeline.push({
          id: `TL-HS-COMPL-${synPkt.packetNumber}`,
          packetNumber: finalAckPkt.packetNumber,
          relativeTimeMs: finalAckPkt.relativeTimeMs,
          timeFormatted: formatMs(finalAckPkt.relativeTimeMs),
          category: 'TCP Handshake',
          severity: 'Informational',
          title: `TCP 3-Way Handshake Established`,
          description: `Handshake completed: SYN (#${synPkt.packetNumber}) → SYN-ACK (#${synAckPkt.packetNumber}) → ACK (#${finalAckPkt.packetNumber}) in ${handshakeLatencyMs.toFixed(1)}ms`,
          src: `${src}:${sPort}`,
          dst: `${dst}:${dPort}`,
          protocol: 'TCP',
          associatedPacketNumbers: [synPkt.packetNumber, synAckPkt.packetNumber, finalAckPkt.packetNumber],
        });

        findings.push({
          id: `FIND-TCP-HS-${synPkt.packetNumber}`,
          title: `Observable Completed TCP 3-Way Handshake`,
          category: 'TCP Connection',
          protocol: 'TCP',
          severity: 'Informational',
          confidence: 'Confirmed',
          observation: `A standard full TCP handshake was completed between ${src}:${sPort} and ${dst}:${dPort}.`,
          supportingEvidence: `SYN in packet #${synPkt.packetNumber} (Seq=${synPkt.tcp!.seqNumber}), SYN-ACK in packet #${synAckPkt.packetNumber} (Seq=${synAckPkt.tcp!.seqNumber}, Ack=${synAckPkt.tcp!.ackNumber}), ACK in packet #${finalAckPkt.packetNumber}.`,
          supportingPacketNumbers: [synPkt.packetNumber, synAckPkt.packetNumber, finalAckPkt.packetNumber],
          endpoints: { src, dst, srcPort: sPort, dstPort: dPort },
          measurements: [
            { label: 'Handshake RTT', value: `${(synAckPkt.relativeTimeMs - synPkt.relativeTimeMs).toFixed(1)} ms` },
            { label: 'Total Handshake Duration', value: `${handshakeLatencyMs.toFixed(1)} ms` },
          ],
          possibleExplanations: ['Remote server daemon is actively listening on target port and accepted connection'],
          alternativeExplanations: ['Connection proxy, load balancer, or TCP termination middlebox accepted socket'],
          limitations: 'Handshake completion indicates transport readiness; it does not guarantee higher-level application authorization.',
          recommendedNextSteps: ['Proceed to inspect subsequent application request/response payloads if unencrypted'],
          suggestedWindowsCommands: [`Test-NetConnection -ComputerName ${dst} -Port ${dPort}`],
        });
      } else {
        halfOpenHandshakes++;
        findings.push({
          id: `FIND-TCP-HALFOPEN-${synPkt.packetNumber}`,
          title: `Incomplete (Half-Open) TCP Handshake`,
          category: 'TCP Connection',
          protocol: 'TCP',
          severity: 'Warning',
          confidence: 'Highly Probable',
          observation: `Client ${src}:${sPort} received SYN-ACK (#${synAckPkt.packetNumber}) from ${dst}:${dPort}, but no final ACK was observed in the capture.`,
          supportingEvidence: `SYN #${synPkt.packetNumber} → SYN-ACK #${synAckPkt.packetNumber} without completing ACK.`,
          supportingPacketNumbers: [synPkt.packetNumber, synAckPkt.packetNumber],
          endpoints: { src, dst, srcPort: sPort, dstPort: dPort },
          measurements: [
            { label: 'SYN-to-SYN-ACK RTT', value: `${(synAckPkt.relativeTimeMs - synPkt.relativeTimeMs).toFixed(1)} ms` },
          ],
          possibleExplanations: [
            'Capture stopped immediately after SYN-ACK before the client ACK was recorded',
            'Client aborted or local OS dropped the connection before sending ACK',
          ],
          alternativeExplanations: ['Asymmetric routing caused the final ACK to traverse a different interface'],
          limitations: 'Does not prove a server failure because the server responded with SYN-ACK.',
          recommendedNextSteps: ['Verify capture duration and inspect client-side socket state'],
          suggestedWindowsCommands: [`netstat -ano | findstr :${dPort}`],
        });
      }
    } else {
      const resetPkt = streamPkts.find(
        (p) =>
          p.packetNumber > synPkt.packetNumber &&
          p.src === dst &&
          p.dst === src &&
          p.tcp?.flags.rst
      );

      if (resetPkt) {
        pairedRstPacketNums.add(resetPkt.packetNumber);
        findings.push({
          id: `FIND-TCP-RST-${synPkt.packetNumber}`,
          title: `TCP Connection Refused (RST Received)`,
          category: 'TCP Connection',
          protocol: 'TCP',
          severity: 'Warning',
          confidence: 'Confirmed',
          observation: `Target host ${dst}:${dPort} immediately rejected the TCP SYN from ${src}:${sPort} with a TCP RST (Reset).`,
          supportingEvidence: `SYN packet #${synPkt.packetNumber} received immediate RST response in packet #${resetPkt.packetNumber}.`,
          supportingPacketNumbers: [synPkt.packetNumber, resetPkt.packetNumber],
          endpoints: { src, dst, srcPort: sPort, dstPort: dPort },
          measurements: [
            { label: 'Time to Reset', value: `${(resetPkt.relativeTimeMs - synPkt.relativeTimeMs).toFixed(1)} ms` },
          ],
          possibleExplanations: [
            'No server application is listening on target port',
            'Firewall or security group explicitly configured to reject with RST rather than silently drop',
          ],
          alternativeExplanations: ['Intermediate router or security appliance actively terminating unauthorized port access'],
          limitations: 'RST proves the network path is reachable in both directions; it does NOT mean the server is offline.',
          recommendedNextSteps: [
            `Verify daemon status on target host: netstat -ano | findstr :${dPort}`,
            `Test service listening state with PowerShell: Test-NetConnection -ComputerName ${dst} -Port ${dPort}`,
          ],
          suggestedWindowsCommands: [
            `Test-NetConnection -ComputerName ${dst} -Port ${dPort}`,
            `netstat -ano | findstr :${dPort}`,
          ],
        });
      } else {
        unansweredSynsCount++;
        const retransmits = streamPkts.filter(
          (p) => p.packetNumber !== synPkt.packetNumber && p.tcp?.isHandshakeSyn && p.src === src
        );

        findings.push({
          id: `FIND-TCP-NOSYNACK-${synPkt.packetNumber}`,
          title: `TCP SYN Sent Without Observed Server Response`,
          category: 'TCP Connection',
          protocol: 'TCP',
          severity: 'Critical',
          confidence: 'Highly Probable',
          observation: `Client ${src}:${sPort} sent a TCP SYN packet to ${dst}:${dPort}, but no matching SYN-ACK or RST response was observed in this capture window.`,
          supportingEvidence: `Packet #${synPkt.packetNumber} has SYN flag set (Seq=${synPkt.tcp!.seqNumber}). Zero response packets observed from ${dst}:${dPort}.${
            retransmits.length > 0 ? ` Found ${retransmits.length} repeated SYN retransmissions in packets: ${retransmits.map((r) => '#' + r.packetNumber).join(', ')}.` : ''
          }`,
          supportingPacketNumbers: [synPkt.packetNumber, ...retransmits.map((r) => r.packetNumber)],
          endpoints: { src, dst, srcPort: sPort, dstPort: dPort },
          measurements: [
            { label: 'Initial SYN Relative Time', value: `${synPkt.relativeTimeMs} ms` },
            { label: 'Retransmissions Observed', value: `${retransmits.length}` },
          ],
          possibleExplanations: [
            'Packet dropped by an intermediate stateful firewall or ACL (silent drop)',
            'Remote server host is offline, powered down, or network cable disconnected',
            'Routing blackhole or asymmetric routing preventing return path',
            'Packet capture stopped before the delayed response arrived',
          ],
          alternativeExplanations: [
            'Capture device is located on client side and ingress packets were dropped by local OS firewall or NIC buffer',
            'High latency link where response exceeds the capture duration',
          ],
          limitations: 'A missing SYN-ACK does NOT prove the server is offline; firewalls frequently drop unsolicited SYNs silently.',
          recommendedNextSteps: [
            `Perform ICMP ping to verify IP reachability: ping -n 4 ${dst}`,
            `Run traceroute to inspect path hops: tracert -d ${dst}`,
            `Verify Windows firewall rules or cloud security groups on port ${dPort}`,
          ],
          suggestedWindowsCommands: [
            `ping -n 4 ${dst}`,
            `tracert -d ${dst}`,
            `Test-NetConnection -ComputerName ${dst} -Port ${dPort} -InformationLevel Detailed`,
          ],
        });

        alerts.push({
          id: `ALERT-TCP-DROP-${synPkt.packetNumber}`,
          title: `Unanswered TCP SYN Connection Attempt`,
          severity: 'Critical',
          endpoint: `${src} → ${dst}:${dPort}`,
          observedValue: `0 responses for ${1 + retransmits.length} SYN attempts`,
          threshold: '1 unanswered SYN',
          supportingPackets: [synPkt.packetNumber, ...retransmits.map((r) => r.packetNumber)],
          reasonFlagged: 'Client repeatedly attempted to initiate TCP handshake without receiving either SYN-ACK or RST.',
          benignExplanations: 'Capture was terminated prematurely, or firewall silently drops traffic from unauthorized subnets.',
          suggestedInvestigation: `Test ICMP ping and review egress/ingress firewall logs for port ${dPort}.`,
        });
      }
    }
  });

  rstPackets.forEach((rstPkt) => {
    timeline.push({
      id: `TL-RST-${rstPkt.packetNumber}`,
      packetNumber: rstPkt.packetNumber,
      relativeTimeMs: rstPkt.relativeTimeMs,
      timeFormatted: formatMs(rstPkt.relativeTimeMs),
      category: 'TCP Teardown / Reset',
      severity: 'Warning',
      title: `TCP RST (Connection Aborted)`,
      description: `Reset packet sent by ${rstPkt.src}:${rstPkt.srcPort} to ${rstPkt.dst}:${rstPkt.dstPort}`,
      src: `${rstPkt.src}:${rstPkt.srcPort}`,
      dst: `${rstPkt.dst}:${rstPkt.dstPort}`,
      protocol: 'TCP',
      associatedPacketNumbers: [rstPkt.packetNumber],
    });

    if (!pairedRstPacketNums.has(rstPkt.packetNumber)) {
      findings.push({
        id: `FIND-TCP-RST-MID-${rstPkt.packetNumber}`,
        title: `Mid-Stream TCP Connection Reset (RST)`,
        category: 'TCP Connection',
        protocol: 'TCP',
        severity: 'Warning',
        confidence: 'Confirmed',
        observation: `Endpoint ${rstPkt.src}:${rstPkt.srcPort} sent a TCP RST to ${rstPkt.dst}:${rstPkt.dstPort}, abruptly terminating the connection.`,
        supportingEvidence: `Packet #${rstPkt.packetNumber} carries TCP flags ${rstPkt.tcp?.flagsSummary}.`,
        supportingPacketNumbers: [rstPkt.packetNumber],
        endpoints: { src: rstPkt.src, dst: rstPkt.dst, srcPort: rstPkt.srcPort, dstPort: rstPkt.dstPort },
        possibleExplanations: [
          'Application process crashed or closed the socket unexpectedly',
          'Stateful firewall or NAT gateway expired idle session state',
        ],
        alternativeExplanations: ['Intentional fast teardown by client/server library'],
        limitations: 'A mid-stream RST confirms abrupt termination but does not reveal the internal application reason without application logs.',
        recommendedNextSteps: [`Check application and firewall logs for ${rstPkt.src}:${rstPkt.srcPort}`],
        suggestedWindowsCommands: [`netstat -ano | findstr :${rstPkt.dstPort || rstPkt.srcPort}`],
      });
    }
  });

  // 3. DNS INVESTIGATION
  const dnsQueries: DecodedPacket[] = [];
  const dnsResponses: DecodedPacket[] = [];

  packets.forEach((p) => {
    if (p.dns) {
      if (p.dns.isResponse) {
        dnsResponses.push(p);
      } else {
        dnsQueries.push(p);
        dnsQueriesTotal++;
      }
    }
  });

  dnsQueries.forEach((qPkt) => {
    const qTransId = qPkt.dns!.transactionId;
    const qDomain = qPkt.dns!.questions.length > 0 ? qPkt.dns!.questions[0].name : 'unknown';

    timeline.push({
      id: `TL-DNS-Q-${qPkt.packetNumber}`,
      packetNumber: qPkt.packetNumber,
      relativeTimeMs: qPkt.relativeTimeMs,
      timeFormatted: formatMs(qPkt.relativeTimeMs),
      category: 'DNS',
      severity: 'Informational',
      title: `DNS Query: ${qDomain}`,
      description: `Query for standard A record (TxID: 0x${qTransId.toString(16)}) sent to ${qPkt.dst}`,
      src: qPkt.src,
      dst: qPkt.dst,
      protocol: 'DNS',
      associatedPacketNumbers: [qPkt.packetNumber],
    });

    const matchingResp = dnsResponses.find(
      (r) =>
        r.packetNumber > qPkt.packetNumber &&
        r.dns!.transactionId === qTransId &&
        r.src === qPkt.dst &&
        r.dst === qPkt.src
    );

    if (matchingResp) {
      const resp = matchingResp.dns!;
      const rttMs = matchingResp.relativeTimeMs - qPkt.relativeTimeMs;

      timeline.push({
        id: `TL-DNS-R-${matchingResp.packetNumber}`,
        packetNumber: matchingResp.packetNumber,
        relativeTimeMs: matchingResp.relativeTimeMs,
        timeFormatted: formatMs(matchingResp.relativeTimeMs),
        category: 'DNS',
        severity: resp.responseCode === 0 ? 'Informational' : 'Warning',
        title: `DNS Response: ${qDomain} (${resp.responseCodeName})`,
        description: `Resolved in ${rttMs.toFixed(1)}ms. Answers: ${resp.answers.map((a) => a.data).join(', ') || 'None'}`,
        src: matchingResp.src,
        dst: matchingResp.dst,
        protocol: 'DNS',
        associatedPacketNumbers: [qPkt.packetNumber, matchingResp.packetNumber],
      });

      if (resp.responseCode !== 0) {
        dnsErrorsCount++;
        findings.push({
          id: `FIND-DNS-ERR-${matchingResp.packetNumber}`,
          title: `DNS Query Resolution Error (${resp.responseCodeName})`,
          category: 'DNS Resolution',
          severity: 'Warning',
          confidence: 'Confirmed',
          observation: `DNS server ${matchingResp.src} returned error code ${resp.responseCode} (${resp.responseCodeName}) for domain "${qDomain}".`,
          supportingEvidence: `Query in packet #${qPkt.packetNumber} (TxID 0x${qTransId.toString(16)}). Error response in packet #${matchingResp.packetNumber} (RCODE=${resp.responseCode} ${resp.responseCodeName}).`,
          supportingPacketNumbers: [qPkt.packetNumber, matchingResp.packetNumber],
          endpoints: { src: qPkt.src, dst: matchingResp.src },
          measurements: [
            { label: 'Queried Name', value: qDomain },
            { label: 'DNS Response Code', value: `${resp.responseCode} (${resp.responseCodeName})` },
            { label: 'Resolution Latency', value: `${rttMs.toFixed(1)} ms` },
          ],
          possibleExplanations: [
            'Domain name does not exist or has expired (NXDOMAIN)',
            'Authoritative name server is unreachable or experiencing upstream misconfiguration (SERVFAIL)',
            'DNS recursive resolver policies actively block this domain (e.g. Pi-hole, Cloudflare Gateway, AdGuard)',
          ],
          alternativeExplanations: ['Split-brain DNS configuration where internal zone is not mirrored externally'],
          limitations: 'DNS server responded normally at protocol layer; the error is a zone or authoritative delegation status.',
          recommendedNextSteps: [
            `Test manual resolution with nslookup: nslookup ${qDomain} 8.8.8.8`,
            `Test against internal configured DNS: nslookup ${qDomain}`,
            'Verify domain spellings and WHOIS status',
          ],
          suggestedWindowsCommands: [
            `nslookup ${qDomain}`,
            `nslookup ${qDomain} 1.1.1.1`,
            `ipconfig /flushdns`,
          ],
        });
      } else {
        findings.push({
          id: `FIND-DNS-OK-${matchingResp.packetNumber}`,
          title: `Successful DNS Resolution: ${qDomain}`,
          category: 'DNS Resolution',
          severity: 'Informational',
          confidence: 'Confirmed',
          observation: `Query for domain "${qDomain}" successfully resolved to ${resp.answers.map((a) => a.data).join(', ') || 'records'}.`,
          supportingEvidence: `Query #${qPkt.packetNumber} paired with Response #${matchingResp.packetNumber} (TxID 0x${qTransId.toString(16)}, RCODE=0 NoError).`,
          supportingPacketNumbers: [qPkt.packetNumber, matchingResp.packetNumber],
          endpoints: { src: qPkt.src, dst: matchingResp.src },
          measurements: [
            { label: 'Queried FQDN', value: qDomain },
            { label: 'Resolved Address', value: resp.answers.map((a) => a.data).join(', ') || 'CNAME' },
            { label: 'Lookup Time', value: `${rttMs.toFixed(1)} ms` },
          ],
          possibleExplanations: ['DNS resolver cache or authoritative hierarchy responded correctly'],
          alternativeExplanations: ['Local hosts file override or DNS proxy response'],
          limitations: 'Proves DNS resolution succeeded; does not indicate whether HTTP/HTTPS server on resolved IP is accessible.',
          recommendedNextSteps: ['Check connectivity to resolved IP addresses'],
          suggestedWindowsCommands: [`ping -n 2 ${resp.answers[0]?.data || qDomain}`],
        });
      }
    } else {
      dnsUnansweredCount++;
      findings.push({
        id: `FIND-DNS-NORESP-${qPkt.packetNumber}`,
        title: `DNS Query Sent Without Observed Response`,
        category: 'DNS Resolution',
        severity: 'Critical',
        confidence: 'Highly Probable',
        observation: `Client ${qPkt.src} queried DNS server ${qPkt.dst} for "${qDomain}" (TxID: 0x${qTransId.toString(16)}), but no matching response was captured.`,
        supportingEvidence: `Query observed in packet #${qPkt.packetNumber}. No UDP packet on port 53 matching transaction ID 0x${qTransId.toString(16)} returned.`,
        supportingPacketNumbers: [qPkt.packetNumber],
        endpoints: { src: qPkt.src, dst: qPkt.dst, srcPort: qPkt.srcPort, dstPort: 53 },
        measurements: [
          { label: 'Queried Domain', value: qDomain },
          { label: 'Transaction ID', value: `0x${qTransId.toString(16)}` },
        ],
        possibleExplanations: [
          'Configured DNS server is unreachable or experiencing outage',
          'UDP port 53 outbound or inbound is blocked by local or perimeter firewall',
          'Packet loss on wireless/WAN link caused loss of UDP datagram',
          'Capture stopped before DNS response was received',
        ],
        alternativeExplanations: [
          'DNS query sent over TCP fallback (port 53 TCP) not captured',
          'Local router DNS forwarder failed or is hanging',
        ],
        limitations: 'Does NOT definitively prove DNS server is dead; UDP is unreliable and firewalls frequently drop UDP port 53.',
        recommendedNextSteps: [
          `Test reachability to DNS server: ping -n 4 ${qPkt.dst}`,
          `Test DNS resolution directly: nslookup ${qDomain} ${qPkt.dst}`,
          `Switch to public fallback DNS resolver (e.g. 8.8.8.8, 1.1.1.1)`,
          'Inspect network adapter DNS settings in Windows: Get-DnsClientServerAddress',
        ],
        suggestedWindowsCommands: [
          `nslookup ${qDomain} ${qPkt.dst}`,
          `Test-NetConnection -ComputerName ${qPkt.dst} -Port 53`,
          `Get-DnsClientServerAddress`,
        ],
      });

      alerts.push({
        id: `ALERT-DNS-TIMEOUT-${qPkt.packetNumber}`,
        title: `DNS Server Unresponsive on Query`,
        severity: 'Critical',
        endpoint: `${qPkt.src} → ${qPkt.dst}:53`,
        observedValue: `0 responses for TxID 0x${qTransId.toString(16)}`,
        threshold: '1 missing DNS response',
        supportingPackets: [qPkt.packetNumber],
        reasonFlagged: `Queried domain "${qDomain}" received no response within analyzed capture window.`,
        benignExplanations: 'UDP drop on noisy connection, or capture window ended before resolution arrived.',
        suggestedInvestigation: `Verify DNS IP configuration and run nslookup ${qDomain} ${qPkt.dst}.`,
      });
    }
  });

  // 4. ICMP INVESTIGATION
  packets.forEach((p) => {
    if (p.icmp) {
      if (p.icmp.type === 3) {
        icmpErrorsCount++;
        timeline.push({
          id: `TL-ICMP-UNREACH-${p.packetNumber}`,
          packetNumber: p.packetNumber,
          relativeTimeMs: p.relativeTimeMs,
          timeFormatted: formatMs(p.relativeTimeMs),
          category: 'ICMP',
          severity: 'Critical',
          title: `ICMP Destination Unreachable (${p.icmp.codeDescription})`,
          description: `Router/Host ${p.src} notified ${p.dst} that target destination is unreachable`,
          src: p.src,
          dst: p.dst,
          protocol: 'ICMP',
          associatedPacketNumbers: [p.packetNumber],
        });

        findings.push({
          id: `FIND-ICMP-UNREACH-${p.packetNumber}`,
          title: `ICMP Destination Unreachable: ${p.icmp.codeDescription}`,
          category: 'ICMP & Reachability',
          severity: 'Critical',
          confidence: 'Confirmed',
          observation: `Gateway/Host ${p.src} generated an ICMP Destination Unreachable (Type 3, Code ${p.icmp.code}: ${p.icmp.codeDescription}) message to ${p.dst}.`,
          supportingEvidence: `Packet #${p.packetNumber} contains ICMP Type 3 Code ${p.icmp.code}.`,
          supportingPacketNumbers: [p.packetNumber],
          endpoints: { src: p.src, dst: p.dst },
          measurements: [
            { label: 'ICMP Type', value: '3 (Destination Unreachable)' },
            { label: 'ICMP Code', value: `${p.icmp.code} (${p.icmp.codeDescription})` },
          ],
          possibleExplanations: [
            p.icmp.code === 1
              ? 'Target host is offline or ARP resolution failed at final hop'
              : p.icmp.code === 3
              ? 'Target port is closed and no socket is listening'
              : p.icmp.code === 13
              ? 'Intermediate router firewall administratively filtered packet'
              : 'Routing or network path failure',
          ],
          alternativeExplanations: ['Local routing table misconfiguration or gateway failure'],
          limitations: 'ICMP messages are often generated by an intermediate router on behalf of the destination.',
          recommendedNextSteps: [
            `Trace the route to inspect which hop sent the unreachable message: tracert -d ${p.dst}`,
            `Check local IP routing table: route print`,
          ],
          suggestedWindowsCommands: [`tracert -d ${p.dst}`, `route print`],
        });
      } else if (p.icmp.type === 11) {
        icmpErrorsCount++;
        timeline.push({
          id: `TL-ICMP-TTL-${p.packetNumber}`,
          packetNumber: p.packetNumber,
          relativeTimeMs: p.relativeTimeMs,
          timeFormatted: formatMs(p.relativeTimeMs),
          category: 'ICMP',
          severity: 'Warning',
          title: `ICMP Time-to-Live Exceeded in Transit`,
          description: `Router ${p.src} discarded packet whose IPv4 TTL reached 0`,
          src: p.src,
          dst: p.dst,
          protocol: 'ICMP',
          associatedPacketNumbers: [p.packetNumber],
        });

        findings.push({
          id: `FIND-ICMP-TTL-${p.packetNumber}`,
          title: `ICMP Time-to-Live (TTL) Exceeded in Transit`,
          category: 'ICMP & Reachability',
          severity: 'Warning',
          confidence: 'Confirmed',
          observation: `Router ${p.src} discarded a packet because its IPv4 Time-to-Live (TTL) reached 0 in transit.`,
          supportingEvidence: `Packet #${p.packetNumber} contains ICMP Type 11 (TTL Exceeded), Code ${p.icmp.code}.`,
          supportingPacketNumbers: [p.packetNumber],
          endpoints: { src: p.src, dst: p.dst },
          measurements: [
            { label: 'ICMP Type', value: '11 (Time-to-Live Exceeded)' },
            { label: 'Reporting Gateway', value: p.src },
          ],
          possibleExplanations: [
            'Active traceroute probe intentionally using low TTL values (1, 2, 3...) to discover hops',
            'Routing loop between two or more routers continuously decrementing TTL until exhaustion',
            'Initial TTL configured too low on sending host for a long WAN path',
          ],
          alternativeExplanations: ['Asymmetrical routing or BGP convergence flap'],
          limitations: 'Traceroute routinely triggers Type 11 messages intentionally.',
          recommendedNextSteps: [
            'Check if source host was executing tracert or pathping',
            'Check routing tables on adjacent switches/routers if routing loop is suspected',
          ],
          suggestedWindowsCommands: [`tracert ${p.dst}`, `pathping ${p.dst}`],
        });
      }
    }
  });

  // 5. TRAFFIC CONCENTRATION & ANOMALIES
  if (metadata.topSources.length > 0 && metadata.totalPackets >= 10) {
    const top = metadata.topSources[0];
    const concentrationPct = (top.count / metadata.totalPackets) * 100;

    if (concentrationPct >= config.trafficConcentrationThresholdPercent) {
      findings.push({
        id: 'FIND-TRAF-CONC-001',
        title: `High Traffic Concentration on Endpoint ${top.ip}`,
        category: 'Traffic Concentration',
        protocol: 'IP / Mixed',
        severity: 'Warning',
        confidence: 'Confirmed',
        observation: `Endpoint ${top.ip} accounted for ${top.count} of ${metadata.totalPackets} packets (${concentrationPct.toFixed(1)}% of total traffic).`,
        supportingEvidence: `Configured threshold: ${config.trafficConcentrationThresholdPercent}%. Measured: ${concentrationPct.toFixed(1)}% (${top.bytes} bytes).`,
        supportingPacketNumbers: packets.filter((p) => p.src === top.ip).slice(0, 10).map((p) => p.packetNumber),
        endpoints: { src: top.ip, dst: 'Multiple' },
        measurements: [
          { label: 'Packet Share', value: `${top.count} pkts (${concentrationPct.toFixed(1)}%)` },
          { label: 'Byte Volume', value: `${(top.bytes / 1024).toFixed(1)} KB` },
          { label: 'Configured Threshold', value: `${config.trafficConcentrationThresholdPercent}%` },
        ],
        possibleExplanations: [
          'Large bulk data transfer, file download, or automated backup stream',
          'Heavy video streaming or web conferencing session',
          'Port scanning, SYN flooding, or high-rate automated probe activity',
        ],
        alternativeExplanations: [
          'Capture filter was focused on a single host or interface',
          'Software update (Windows Update, package manager) downloading patches',
        ],
        limitations: 'Traffic volume alone does NOT prove malicious activity. Legitimate file transfers naturally dominate packet counts.',
        recommendedNextSteps: [
          `Inspect destination ports associated with ${top.ip} to identify application type`,
          `Check process bindings on host: netstat -ano | findstr ${top.ip}`,
        ],
        suggestedWindowsCommands: [
          `netstat -ano | findstr ${top.ip}`,
          `Get-NetTCPConnection | Where-Object { $_.RemoteAddress -eq "${top.ip}" }`,
        ],
      });

      alerts.push({
        id: 'ALERT-TRAF-CONC-001',
        title: `Endpoint Traffic Concentration Warning`,
        severity: 'Warning',
        endpoint: top.ip,
        observedValue: `${concentrationPct.toFixed(1)}% (${top.count} pkts)`,
        threshold: `${config.trafficConcentrationThresholdPercent}%`,
        supportingPackets: packets.filter((p) => p.src === top.ip).slice(0, 5).map((p) => p.packetNumber),
        reasonFlagged: `Traffic from this single endpoint exceeded configured concentration threshold of ${config.trafficConcentrationThresholdPercent}%.`,
        benignExplanations: 'Standard bulk file transfers, streaming video, or backup jobs.',
        suggestedInvestigation: 'Review protocol breakdown and remote ports used by this host.',
      });
    }
  }

  // 6. TRAFFIC BURST ANOMALIES (synchronized with PacketFrequencyChart)
  if (trafficFrequency.burstWindows.length > 0) {
    trafficFrequency.burstWindows.forEach((bw) => {
      timeline.push({
        id: `TL-BURST-${bw.binIndex}`,
        packetNumber: bw.packetNumbers[0] || 1,
        relativeTimeMs: bw.binIndex * trafficFrequency.binSizeMs,
        timeFormatted: bw.timeLabel,
        category: 'Anomaly',
        severity: 'Warning',
        title: `Traffic Burst Detected (${bw.ratePerSec} pkts/s)`,
        description: `${bw.packetCount} ${bw.dominantProtocol} packets arrived in ${trafficFrequency.binSizeMs}ms window, exceeding statistical threshold ${trafficFrequency.burstThresholdRate} pkts/s.`,
        src: 'Multiple / Aggregate',
        dst: 'Capture Window',
        protocol: bw.dominantProtocol,
        associatedPacketNumbers: bw.packetNumbers,
      });
    });

    const firstBurst = trafficFrequency.burstWindows[0];
    findings.push({
      id: 'FIND-TRAF-BURST-001',
      title: `Statistical Traffic Burst Detected (${trafficFrequency.burstWindows.length} window${trafficFrequency.burstWindows.length > 1 ? 's' : ''})`,
      category: 'Traffic Anomaly',
      protocol: firstBurst.dominantProtocol,
      severity: 'Warning',
      confidence: 'Highly Probable',
      observation: `Packet arrival rate spiked to ${trafficFrequency.peakRatePerSec} pkts/s at ${firstBurst.timeLabel}, exceeding the statistical threshold of ${trafficFrequency.burstThresholdRate} pkts/s (mean + 1.6σ).`,
      supportingEvidence: `${firstBurst.packetCount} packets observed in ${trafficFrequency.binSizeMs}ms bin (${firstBurst.packetNumbers.map((n) => '#' + n).join(', ')}).`,
      supportingPacketNumbers: firstBurst.packetNumbers.slice(0, 10),
      endpoints: { src: 'Capture Interface', dst: 'Multiple' },
      measurements: [
        { label: 'Peak Bin Rate', value: `${trafficFrequency.peakRatePerSec} pkts/s` },
        { label: 'Burst Threshold', value: `${trafficFrequency.burstThresholdRate} pkts/s` },
        { label: 'Overall Average Rate', value: `${trafficFrequency.overallAverageRatePerSec} pkts/s` },
      ],
      possibleExplanations: [
        'Initial connection setup burst (DNS + TCP handshake + TLS negotiation)',
        'Application batch transfer, page load, or micro-burst on LAN',
        'Automated retry storm or port scan probe',
      ],
      alternativeExplanations: [
        'Normal short-window traffic clustering in a small capture sample',
      ],
      limitations: 'Statistical bursts measure packet arrival clustering within the capture; they do not inherently indicate malicious flooding.',
      recommendedNextSteps: [
        'Inspect packets in the highlighted burst window in Packet Explorer',
        'Check whether the burst corresponds to normal handshake setup or repeated retries',
      ],
    });

    alerts.push({
      id: 'ALERT-TRAF-BURST-001',
      title: `Packet Arrival Rate Burst Exceeded Threshold`,
      severity: 'Warning',
      endpoint: `Window @ ${firstBurst.timeLabel}`,
      observedValue: `${trafficFrequency.peakRatePerSec} pkts/s`,
      threshold: `> ${trafficFrequency.burstThresholdRate} pkts/s`,
      supportingPackets: firstBurst.packetNumbers.slice(0, 5),
      reasonFlagged: `Time-bucketed arrival rate strictly exceeded statistical threshold (μ_bin + 1.6σ).`,
      benignExplanations: 'Normal web page load, initial TCP/DNS handshake cluster, or short capture duration.',
      suggestedInvestigation: 'Click the burst window on the Dashboard timeline to inspect participating packets.',
    });
  }

  // 7. UDP COMMUNICATION CORRELATION WITH ICMP PORT UNREACHABLE
  if (udpPacketsTotal > 0 && icmpErrorsCount > 0) {
    const udpUnreachIcmp = packets.find((p) => p.icmp?.type === 3 && p.icmp?.code === 3);
    if (udpUnreachIcmp) {
      const sampleUdp = packets.find((p) => p.udp);
      findings.push({
        id: 'FIND-UDP-UNREACH-001',
        title: 'Possible UDP Communication Failure (ICMP Port Unreachable Observed)',
        category: 'UDP Communication',
        protocol: 'UDP / ICMP',
        severity: 'Warning',
        confidence: 'Highly Probable',
        observation: `${udpPacketsTotal} UDP packet(s) observed alongside ICMP Type 3 Code 3 (Port Unreachable) in packet #${udpUnreachIcmp.packetNumber}.`,
        supportingEvidence: `ICMP Port Unreachable from ${udpUnreachIcmp.src} to ${udpUnreachIcmp.dst}.`,
        supportingPacketNumbers: [udpUnreachIcmp.packetNumber, ...(sampleUdp ? [sampleUdp.packetNumber] : [])],
        endpoints: {
          src: sampleUdp?.src || udpUnreachIcmp.dst,
          dst: sampleUdp?.dst || udpUnreachIcmp.src,
          srcPort: sampleUdp?.srcPort,
          dstPort: sampleUdp?.dstPort,
        },
        possibleExplanations: [
          'Target UDP service/daemon is not listening on the destination port',
          'Host firewall rejected the UDP datagram with an ICMP Port Unreachable response',
        ],
        alternativeExplanations: ['Stale UDP probe or DNS/NTP query to a closed port'],
        limitations: 'UDP is connectionless; correlation requires checking whether the ICMP payload matches the preceding UDP port.',
        recommendedNextSteps: ['Verify target UDP service status and listening ports'],
        suggestedWindowsCommands: ['netstat -ano -p UDP'],
      });
    }
  }

  timeline.sort((a, b) =>
    a.relativeTimeMs !== b.relativeTimeMs ? a.relativeTimeMs - b.relativeTimeMs : a.packetNumber - b.packetNumber
  );

  let statusSummary: DiagnosticEngineResult['scorecard']['statusSummary'] =
    'No relevant issue detected in analyzed evidence';
  let statusColor = 'emerald';

  if (unansweredSynsCount > 0 || dnsUnansweredCount > 0 || icmpErrorsCount > 0) {
    statusSummary = 'Evidence suggests a possible problem';
    statusColor = 'rose';
  } else if (
    tcpResetsCount > 0 ||
    dnsErrorsCount > 0 ||
    halfOpenHandshakes > 0 ||
    findings.some((f) => f.severity === 'Warning')
  ) {
    statusSummary = 'Observation requires investigation';
    statusColor = 'amber';
  }

  // A. Separate Capture Integrity Evaluation
  const integrityReasons: string[] = [];
  let integrityScore = 100;
  const truncatedRatio = truncatedPackets.length / packets.length;

  if (truncatedPackets.length > 0) {
    integrityScore -= Math.min(50, Math.round(truncatedRatio * 60));
    integrityReasons.push(`${truncatedPackets.length}/${packets.length} packets truncated by snaplen.`);
  }
  if (metadata.hasMissingTimestamps) {
    integrityScore -= 30;
    integrityReasons.push('Missing or zeroed packet timestamps.');
  }
  if (metadata.hasNonMonotonicTimestamps) {
    integrityScore -= 15;
    integrityReasons.push('Non-monotonic (out-of-order) packet timestamps.');
  }
  const undecodedCount = metadata.protocolCounts['OTHER'] || 0;
  if (undecodedCount > packets.length * 0.3) {
    integrityScore -= 20;
    integrityReasons.push(`${undecodedCount} packets could not be decoded past link/IP layer.`);
  }
  if (metadata.durationMs === 0 || packets.length < 3) {
    integrityScore -= 15;
    integrityReasons.push('Very short or zero-span capture window.');
  }
  if (integrityReasons.length === 0) {
    integrityReasons.push('All packets intact with valid monotonic timestamps and complete headers.');
  }
  integrityScore = Math.max(0, integrityScore);

  let evidenceQualityRating: DiagnosticEngineResult['scorecard']['evidenceQualityRating'] = 'High';
  if (truncatedRatio > 0.3) {
    evidenceQualityRating = 'Severely Truncated';
  } else if (integrityScore < 65) {
    evidenceQualityRating = 'Moderate';
  } else if (metadata.durationMs < 100 && packets.length < 5) {
    evidenceQualityRating = 'Limited (Partial Capture)';
  }

  const captureIntegrity: CaptureIntegrityAssessment = {
    rating: evidenceQualityRating,
    score: integrityScore,
    reasons: integrityReasons,
  };

  // B. Separate Diagnostic Confidence Evaluation
  const confidenceReasons: string[] = [];
  let confidenceRating: DiagnosticConfidenceAssessment['rating'] = 'High';

  if (packets.length === 1) {
    confidenceRating = 'Low';
    confidenceReasons.push('Single-packet capture lacks bidirectional response context.');
  } else if (metadata.hasMissingTimestamps) {
    confidenceRating = 'Low';
    confidenceReasons.push('Missing timestamps prevent reliable RTT and rate correlation.');
  } else if (truncatedRatio > 0.3) {
    confidenceRating = 'Moderate';
    confidenceReasons.push('Truncated payloads limit upper-layer protocol verification.');
  } else if (unansweredSynsCount > 0 || dnsUnansweredCount > 0) {
    confidenceRating = 'Moderate';
    confidenceReasons.push('One-way traffic observed; absence of response cannot distinguish firewall drop from host offline.');
  } else if (handshakesObserved > 0 || (dnsQueriesTotal > 0 && dnsUnansweredCount === 0)) {
    confidenceRating = 'High';
    confidenceReasons.push('Bidirectional request/response pairs directly observed in capture.');
  } else {
    confidenceRating = 'Moderate';
    confidenceReasons.push('Partial protocol flows observed without full bidirectional pairing.');
  }

  const diagnosticConfidence: DiagnosticConfidenceAssessment = {
    rating: confidenceRating,
    reasons: confidenceReasons,
  };

  const limitationsNotice =
    'Notice: Diagnostics evaluate evidence strictly within this capture window. The absence of a packet within the capture buffer does not prove an endpoint is offline; firewall filtering, capture loss, or timing window cutoffs may apply.';

  return {
    findings,
    timeline,
    trafficFrequency,
    scorecard: {
      statusSummary,
      statusColor,
      metrics: {
        totalPackets: packets.length,
        totalBytes: metadata.totalBytes,
        durationMs: metadata.durationMs,
        handshakesObserved,
        halfOpenHandshakes,
        unansweredSyns: unansweredSynsCount,
        tcpRetransmissions: tcpRetransmissionsCount,
        tcpResets: tcpResetsCount,
        udpPacketsTotal,
        dnsQueriesTotal,
        dnsUnanswered: dnsUnansweredCount,
        dnsErrors: dnsErrorsCount,
        icmpErrors: icmpErrorsCount,
        burstCount: trafficFrequency.burstWindows.length,
        captureQualityIssues: captureQualityIssuesCount,
      },
      evidenceQualityRating,
      captureIntegrity,
      diagnosticConfidence,
      limitationsNotice,
    },
    alerts,
  };
}

function formatMs(ms: number): string {
  if (ms < 1000) return `+${ms.toFixed(1)}ms`;
  return `+${(ms / 1000).toFixed(3)}s`;
}
