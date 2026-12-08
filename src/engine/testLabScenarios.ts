/**
 * MyDCCN - Controlled Test Lab Scenarios
 * Section 11 of DCCN specification: 7 safe, reproducible, packet-level test scenarios
 * with deterministic PCAP byte generation and validation checks.
 */

import { TestLabScenario, TestExecutionResult } from '../types/network';
import { buildPcapFile, parsePcap } from './pcapParser';
import { runDiagnosticEngine } from './diagnosticEngine';

export const TEST_LAB_SCENARIOS: TestLabScenario[] = [
  {
    id: 'SCENARIO-1-TCP-HANDSHAKE',
    scenarioNumber: 1,
    name: 'Normal TCP Handshake',
    purpose: 'Verify complete observable 3-way TCP handshake detection without false failure classifications.',
    description: 'Generates a 3-packet sequence: SYN (Client -> Server), SYN-ACK (Server -> Client), and ACK (Client -> Server) with valid matching sequence/acknowledgement numbers.',
    expectedResult: 'Handshake is identified with all 3 packets (#1, #2, #3) linked. Confirmed status. Zero false drop/incomplete alerts.',
    samplePacketCount: 3,
    generateCapture: () => {
      return buildPcapFile([
        {
          srcIp: '192.168.1.50',
          dstIp: '142.250.190.46',
          protocol: 'TCP',
          srcPort: 54321,
          dstPort: 80,
          tcpSeq: 100000,
          tcpAck: 0,
          tcpFlags: { syn: true },
          timestampSec: 1700000000,
          timestampMicro: 10000,
        },
        {
          srcIp: '142.250.190.46',
          dstIp: '192.168.1.50',
          protocol: 'TCP',
          srcPort: 80,
          dstPort: 54321,
          tcpSeq: 500000,
          tcpAck: 100001,
          tcpFlags: { syn: true, ack: true },
          timestampSec: 1700000000,
          timestampMicro: 25000,
        },
        {
          srcIp: '192.168.1.50',
          dstIp: '142.250.190.46',
          protocol: 'TCP',
          srcPort: 54321,
          dstPort: 80,
          tcpSeq: 100001,
          tcpAck: 500001,
          tcpFlags: { ack: true },
          timestampSec: 1700000000,
          timestampMicro: 35000,
        },
      ]);
    },
  },
  {
    id: 'SCENARIO-2-TCP-SYN-DROP',
    scenarioNumber: 2,
    name: 'TCP SYN Without Observed Response',
    purpose: 'Verify that an unacknowledged SYN triggers an evidence-based finding without falsely stating the server is dead.',
    description: 'Generates an initial TCP SYN followed by 2 repeated retransmissions with increasing delays, with no SYN-ACK or RST response.',
    expectedResult: 'Identifies unacknowledged SYN and retransmissions. Clarifies that packet loss or firewall filtering may explain the absence.',
    samplePacketCount: 3,
    generateCapture: () => {
      return buildPcapFile([
        {
          srcIp: '10.0.0.15',
          dstIp: '198.51.100.25',
          protocol: 'TCP',
          srcPort: 49876,
          dstPort: 443,
          tcpSeq: 2000,
          tcpAck: 0,
          tcpFlags: { syn: true },
          timestampSec: 1700000010,
          timestampMicro: 0,
        },
        {
          srcIp: '10.0.0.15',
          dstIp: '198.51.100.25',
          protocol: 'TCP',
          srcPort: 49876,
          dstPort: 443,
          tcpSeq: 2000,
          tcpAck: 0,
          tcpFlags: { syn: true },
          timestampSec: 1700000011,
          timestampMicro: 0,
        },
        {
          srcIp: '10.0.0.15',
          dstIp: '198.51.100.25',
          protocol: 'TCP',
          srcPort: 49876,
          dstPort: 443,
          tcpSeq: 2000,
          tcpAck: 0,
          tcpFlags: { syn: true },
          timestampSec: 1700000013,
          timestampMicro: 0,
        },
      ]);
    },
  },
  {
    id: 'SCENARIO-3-DNS-RESOLUTION',
    scenarioNumber: 3,
    name: 'DNS Query and Matching Response',
    purpose: 'Verify DNS query/response association using 16-bit transaction IDs, domain extraction, and answer inspection.',
    description: 'Generates a standard DNS Query for "example.com" (TxID: 0x3f1a) followed by a valid response mapping to 93.184.216.34.',
    expectedResult: 'Links Query (#1) and Response (#2), identifies TxID 0x3f1a, extracts domain example.com and answer IP 93.184.216.34.',
    samplePacketCount: 2,
    generateCapture: () => {
      return buildPcapFile([
        {
          srcIp: '192.168.1.100',
          dstIp: '8.8.8.8',
          protocol: 'UDP',
          srcPort: 61234,
          dstPort: 53,
          dnsTransactionId: 0x3f1a,
          dnsIsResponse: false,
          dnsDomain: 'example.com',
          timestampSec: 1700000020,
          timestampMicro: 5000,
        },
        {
          srcIp: '8.8.8.8',
          dstIp: '192.168.1.100',
          protocol: 'UDP',
          srcPort: 53,
          dstPort: 61234,
          dnsTransactionId: 0x3f1a,
          dnsIsResponse: true,
          dnsDomain: 'example.com',
          dnsAnswerIp: '93.184.216.34',
          dnsRCode: 0,
          timestampSec: 1700000020,
          timestampMicro: 28000,
        },
      ]);
    },
  },
  {
    id: 'SCENARIO-4-DNS-UNANSWERED',
    scenarioNumber: 4,
    name: 'DNS Query Without Observed Response',
    purpose: 'Validate handling of dropped or unanswered DNS queries without falsely claiming total DNS service outage.',
    description: 'Generates a DNS Query for "internal-service.local" sent to a private resolver (10.10.10.1) with no response in the capture.',
    expectedResult: 'Reports unobserved DNS response for packet #1, TxID noted, explains UDP loss or firewall filtering limitations.',
    samplePacketCount: 1,
    generateCapture: () => {
      return buildPcapFile([
        {
          srcIp: '192.168.0.22',
          dstIp: '10.10.10.1',
          protocol: 'UDP',
          srcPort: 55443,
          dstPort: 53,
          dnsTransactionId: 0x8a9b,
          dnsIsResponse: false,
          dnsDomain: 'internal-service.local',
          timestampSec: 1700000030,
          timestampMicro: 12000,
        },
      ]);
    },
  },
  {
    id: 'SCENARIO-5-ICMP-ERROR',
    scenarioNumber: 5,
    name: 'ICMP Destination Unreachable / Time Exceeded',
    purpose: 'Verify accurate ICMP type and code decoding, identifying reachability and routing issues.',
    description: 'Generates an ICMP Type 3 Code 3 (Port Unreachable) error sent from intermediate host 172.16.1.1.',
    expectedResult: 'Identifies Destination Unreachable (Port Unreachable) in packet #1. Links to reporting gateway, recommends traceroute / socket check.',
    samplePacketCount: 1,
    generateCapture: () => {
      return buildPcapFile([
        {
          srcIp: '172.16.1.1',
          dstIp: '192.168.1.80',
          protocol: 'ICMP',
          icmpType: 3,
          icmpCode: 3,
          timestampSec: 1700000040,
          timestampMicro: 500,
        },
      ]);
    },
  },
  {
    id: 'SCENARIO-6-TRAFFIC-CONCENTRATION',
    scenarioNumber: 6,
    name: 'High-Volume Endpoint Concentration',
    purpose: 'Verify statistical traffic threshold detection while maintaining neutral, non-alarmist explanation.',
    description: 'Generates 20 packets where host 192.168.1.200 generates 16 packets (80% concentration) alongside baseline traffic.',
    expectedResult: 'Triggers traffic concentration alert (> 45% threshold), documents 80.0% concentration, notes benign streaming/backup causes.',
    samplePacketCount: 20,
    generateCapture: () => {
      const pkts = [];
      // 16 packets from high-volume source
      for (let i = 0; i < 16; i++) {
        pkts.push({
          srcIp: '192.168.1.200',
          dstIp: '104.244.42.1',
          protocol: 'TCP' as const,
          srcPort: 50000 + i,
          dstPort: 443,
          tcpSeq: 1000 + i * 100,
          tcpFlags: { ack: true, psh: true },
          timestampSec: 1700000050 + Math.floor(i / 5),
          timestampMicro: (i * 40000) % 1000000,
        });
      }
      // 4 packets from other sources
      for (let j = 0; j < 4; j++) {
        pkts.push({
          srcIp: `192.168.1.${10 + j}`,
          dstIp: '8.8.8.8',
          protocol: 'UDP' as const,
          srcPort: 40000 + j,
          dstPort: 53,
          timestampSec: 1700000052,
          timestampMicro: j * 100000,
        });
      }
      return buildPcapFile(pkts);
    },
  },
  {
    id: 'SCENARIO-7-INVALID-EMPTY',
    scenarioNumber: 7,
    name: 'Invalid or Empty Capture Handling',
    purpose: 'Verify robustness against corrupt or zero-byte captures without crashes or fabricated analysis.',
    description: 'Feeds an empty 0-byte buffer into the analysis engine to test boundary validation.',
    expectedResult: 'Engine catches short capture gracefully, generates clear error message, prevents application crash.',
    samplePacketCount: 0,
    generateCapture: () => new Uint8Array(0),
  },
];

export function executeScenarioTest(scenario: TestLabScenario): TestExecutionResult {
  const executedAt = new Date().toISOString();
  const matchedExpectations: string[] = [];
  const unmatchedExpectations: string[] = [];
  const detectedFindingIds: string[] = [];

  try {
    const rawCapture = scenario.generateCapture();

    if (scenario.id === 'SCENARIO-7-INVALID-EMPTY') {
      try {
        parsePcap(rawCapture, 'empty.pcap');
        unmatchedExpectations.push('Expected parser to reject empty buffer, but it succeeded.');
        return {
          scenarioId: scenario.id,
          executedAt,
          pass: false,
          observedSummary: 'Failed to throw expected error on empty buffer.',
          matchedExpectations,
          unmatchedExpectations,
          detectedFindingIds: [],
        };
      } catch (err) {
        matchedExpectations.push(`Gracefully caught expected error: ${(err as Error).message}`);
        return {
          scenarioId: scenario.id,
          executedAt,
          pass: true,
          observedSummary: 'Parser cleanly rejected invalid/empty capture as specified.',
          matchedExpectations,
          unmatchedExpectations,
          detectedFindingIds: [],
        };
      }
    }

    const { metadata, packets } = parsePcap(rawCapture, `${scenario.id}.pcap`);
    const diag = runDiagnosticEngine(packets, metadata);
    diag.findings.forEach((f) => detectedFindingIds.push(f.id));

    if (scenario.id === 'SCENARIO-1-TCP-HANDSHAKE') {
      const hsFinding = diag.findings.find((f) => f.id.startsWith('FIND-TCP-HS-'));
      if (hsFinding && hsFinding.supportingPacketNumbers.length === 3) {
        matchedExpectations.push('Complete TCP handshake identified across packets #1, #2, #3.');
      } else {
        unmatchedExpectations.push('Handshake finding was missing or packet link incomplete.');
      }
      if (diag.findings.some((f) => f.id.startsWith('FIND-TCP-NOSYNACK-'))) {
        unmatchedExpectations.push('Unexpected false drop finding generated.');
      } else {
        matchedExpectations.push('Zero false drop or incomplete connection warnings.');
      }
    } else if (scenario.id === 'SCENARIO-2-TCP-SYN-DROP') {
      const dropFinding = diag.findings.find((f) => f.id.startsWith('FIND-TCP-NOSYNACK-'));
      if (dropFinding && dropFinding.supportingPacketNumbers.length >= 3) {
        matchedExpectations.push('Unanswered SYN and retransmissions detected.');
      } else {
        unmatchedExpectations.push('Unanswered SYN finding missing.');
      }
      if (dropFinding?.limitations.includes('does NOT prove the server is offline')) {
        matchedExpectations.push('Limitations correctly explain firewall filtering & loss possibilities.');
      }
    } else if (scenario.id === 'SCENARIO-3-DNS-RESOLUTION') {
      const dnsOk = diag.findings.find((f) => f.id.startsWith('FIND-DNS-OK-'));
      if (dnsOk && dnsOk.supportingPacketNumbers.length === 2) {
        matchedExpectations.push('DNS Query and Response successfully paired.');
      } else {
        unmatchedExpectations.push('DNS Query/Response pairing failed.');
      }
    } else if (scenario.id === 'SCENARIO-4-DNS-UNANSWERED') {
      const dnsDrop = diag.findings.find((f) => f.id.startsWith('FIND-DNS-NORESP-'));
      if (dnsDrop) {
        matchedExpectations.push('Unanswered DNS query identified with packet link.');
      } else {
        unmatchedExpectations.push('Missing DNS response not identified.');
      }
    } else if (scenario.id === 'SCENARIO-5-ICMP-ERROR') {
      const icmpUnreach = diag.findings.find((f) => f.id.startsWith('FIND-ICMP-UNREACH-'));
      if (icmpUnreach) {
        matchedExpectations.push('ICMP Destination Unreachable decoded and linked.');
      } else {
        unmatchedExpectations.push('ICMP Destination Unreachable not detected.');
      }
    } else if (scenario.id === 'SCENARIO-6-TRAFFIC-CONCENTRATION') {
      const concFinding = diag.findings.find((f) => f.id === 'FIND-TRAF-CONC-001');
      if (concFinding) {
        matchedExpectations.push('High traffic concentration identified on endpoint 192.168.1.200.');
      } else {
        unmatchedExpectations.push('Traffic concentration alert not triggered.');
      }
      if (concFinding?.limitations.includes('Traffic volume alone does NOT prove malicious')) {
        matchedExpectations.push('Neutral, evidence-based limitations verified.');
      }
    }

    const pass = unmatchedExpectations.length === 0 && matchedExpectations.length > 0;
    return {
      scenarioId: scenario.id,
      executedAt,
      pass,
      observedSummary: pass
        ? `Scenario successfully verified: ${matchedExpectations.length} test assertions passed.`
        : `Scenario failed: ${unmatchedExpectations.join('; ')}`,
      matchedExpectations,
      unmatchedExpectations,
      detectedFindingIds,
    };
  } catch (err) {
    return {
      scenarioId: scenario.id,
      executedAt,
      pass: false,
      observedSummary: `Execution error: ${(err as Error).message}`,
      matchedExpectations,
      unmatchedExpectations: [(err as Error).message],
      detectedFindingIds,
    };
  }
}
