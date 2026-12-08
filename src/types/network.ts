/**
 * MyDCCN - Network Packet Analyzer & Evidence-Based Troubleshooting System
 * TypeScript Data Definitions & Types
 */

export type ProtocolType = 'TCP' | 'UDP' | 'ICMP' | 'DNS' | 'ARP' | 'IPv4' | 'IPv6' | 'HTTP' | 'TLS' | 'OTHER';

export interface MacAddress {
  raw: string; // e.g. "00:1a:2b:3c:4d:5e"
}

export interface IPv4Header {
  version: number;
  ihl: number;
  tos: number;
  totalLength: number;
  identification: number;
  flags: {
    reserved: boolean;
    dontFragment: boolean;
    moreFragments: boolean;
  };
  fragmentOffset: number;
  ttl: number;
  protocol: number; // 6 = TCP, 17 = UDP, 1 = ICMP
  protocolName: string;
  checksum: number;
  srcIp: string;
  dstIp: string;
}

export interface IPv6Header {
  version: number;
  trafficClass: number;
  flowLabel: number;
  payloadLength: number;
  nextHeader: number;
  hopLimit: number;
  srcIp: string;
  dstIp: string;
}

export interface TCPHeader {
  srcPort: number;
  dstPort: number;
  seqNumber: number;
  ackNumber: number;
  dataOffset: number; // in 32-bit words
  flags: {
    fin: boolean;
    syn: boolean;
    rst: boolean;
    psh: boolean;
    ack: boolean;
    urg: boolean;
    ece: boolean;
    cwr: boolean;
  };
  windowSize: number;
  checksum: number;
  urgentPointer: number;
  flagsSummary: string; // e.g. "[SYN, ACK]"
  isHandshakeSyn?: boolean;
  isHandshakeSynAck?: boolean;
  isHandshakeAck?: boolean;
  isReset?: boolean;
  isRetransmission?: boolean;
}

export interface UDPHeader {
  srcPort: number;
  dstPort: number;
  length: number;
  checksum: number;
}

export interface ICMPHeader {
  type: number;
  code: number;
  checksum: number;
  typeName: string;
  codeDescription?: string;
  identifier?: number;
  sequenceNumber?: number;
}

export interface DNSQuestion {
  name: string;
  type: number;
  typeName: string;
  class: number;
}

export interface DNSAnswer {
  name: string;
  type: number;
  typeName: string;
  ttl: number;
  data: string;
}

export interface DNSMessage {
  transactionId: number;
  isResponse: boolean;
  opcode: number;
  authoritative: boolean;
  truncated: boolean;
  recursionDesired: boolean;
  recursionAvailable: boolean;
  responseCode: number;
  responseCodeName: string;
  questions: DNSQuestion[];
  answers: DNSAnswer[];
}

export interface ARPHeader {
  hardwareType: number;
  protocolType: number;
  hardwareSize: number;
  protocolSize: number;
  opcode: number; // 1 = Request, 2 = Reply
  opcodeName: string;
  senderMac: string;
  senderIp: string;
  targetMac: string;
  targetIp: string;
}

export interface DecodedPacket {
  packetNumber: number; // 1-indexed
  timestampSeconds: number;
  timestampMicroseconds: number;
  relativeTimeMs: number; // relative to first packet in ms
  capturedLength: number;
  originalLength: number;
  isTruncated: boolean;
  
  // Link layer
  ethernet?: {
    srcMac: string;
    dstMac: string;
    etherType: number;
    etherTypeName: string;
  };
  
  // Network layer
  ipv4?: IPv4Header;
  ipv6?: IPv6Header;
  arp?: ARPHeader;
  
  // Transport layer
  tcp?: TCPHeader;
  udp?: UDPHeader;
  icmp?: ICMPHeader;
  
  // Application layer
  dns?: DNSMessage;
  
  // Summary classification
  protocol: ProtocolType;
  src: string;
  dst: string;
  srcPort?: number;
  dstPort?: number;
  info: string;
  rawPayload: Uint8Array;
}

export interface CaptureMetadata {
  filename: string;
  fileSizeBytes: number;
  magicNumber: string;
  versionMajor: number;
  versionMinor: number;
  snaplen: number;
  networkLinkType: number;
  networkLinkTypeName: string;
  totalPackets: number;
  totalBytes: number;
  startTime: number;
  endTime: number;
  durationMs: number;
  protocolCounts: Record<string, number>;
  topSources: { ip: string; count: number; bytes: number; percentage: number }[];
  topDestinations: { ip: string; count: number; bytes: number; percentage: number }[];
  ipConversationPairs: { pair: string; count: number; bytes: number }[];
  hasTruncatedPackets: boolean;
  hasMissingTimestamps: boolean;
  hasNonMonotonicTimestamps?: boolean;
  truncatedPacketCount?: number;
}

export type SeverityLevel = 'Critical' | 'Warning' | 'Informational' | 'Quality';
export type ConfidenceLevel = 'Confirmed' | 'Highly Probable' | 'Inconclusive' | 'Insufficient Capture';

export interface CaptureIntegrityAssessment {
  rating: 'High' | 'Moderate' | 'Limited (Partial Capture)' | 'Severely Truncated' | 'Empty';
  score: number; // 0-100
  reasons: string[];
}

export interface DiagnosticConfidenceAssessment {
  rating: 'High' | 'Moderate' | 'Low' | 'Insufficient';
  reasons: string[];
}

export interface DiagnosticFinding {
  id: string; // e.g. "FIND-TCP-001"
  title: string;
  category:
    | 'TCP Connection'
    | 'UDP Communication'
    | 'DNS Resolution'
    | 'ICMP & Reachability'
    | 'Traffic Concentration'
    | 'Traffic Anomaly'
    | 'Capture Quality';
  protocol?: string;
  severity: SeverityLevel;
  confidence: ConfidenceLevel;
  observation: string;
  supportingEvidence: string;
  supportingPacketNumbers: number[];
  endpoints?: {
    src: string;
    dst: string;
    srcPort?: number;
    dstPort?: number;
  };
  measurements?: {
    label: string;
    value: string;
  }[];
  possibleExplanations: string[];
  alternativeExplanations: string[];
  limitations: string;
  recommendedNextSteps: string[];
  suggestedWindowsCommands?: string[];
}

export interface TimelineEvent {
  id: string;
  packetNumber: number;
  relativeTimeMs: number;
  timeFormatted: string;
  category: 'DNS' | 'TCP Handshake' | 'TCP Teardown / Reset' | 'ICMP' | 'Retransmission' | 'Anomaly';
  severity: SeverityLevel;
  title: string;
  description: string;
  src: string;
  dst: string;
  protocol: string;
  associatedPacketNumbers: number[];
}

export interface GuidedStep {
  id: string;
  stepNumber: number;
  question: string;
  context: string;
  observedEvidence: string;
  options: {
    id: string;
    label: string;
    isCorrectAnswer: boolean;
    explanation: string;
  }[];
  userChoiceId?: string;
  verdictExplanation?: string;
  recommendedCommand?: string;
  commandExplanation?: string;
}

export interface GuidedScenario {
  id: string;
  title: string;
  description: string;
  applicableFindingCategory: string;
  steps: GuidedStep[];
}

export interface TestLabScenario {
  id: string;
  scenarioNumber: number;
  name: string;
  purpose: string;
  description: string;
  expectedResult: string;
  samplePacketCount: number;
  generateCapture: () => Uint8Array;
}

export interface TestExecutionResult {
  scenarioId: string;
  executedAt: string;
  pass: boolean;
  observedSummary: string;
  matchedExpectations: string[];
  unmatchedExpectations: string[];
  detectedFindingIds: string[];
}
