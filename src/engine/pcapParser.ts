/**
 * MyDCCN - Binary PCAP File Parser and Dissector Engine
 * Supports standard libpcap format (microsecond and nanosecond timestamps, big/little endian)
 * Ethernet II, IPv4, IPv6, ARP, TCP, UDP, ICMP, DNS dissection
 */

import {
  DecodedPacket,
  CaptureMetadata,
  ProtocolType,
  IPv4Header,
  TCPHeader,
  UDPHeader,
  ICMPHeader,
  DNSMessage,
  ARPHeader,
} from '../types/network';

// Standard PCAP magic numbers
export const PCAP_MAGIC_MICRO_LE = 0xd4c3b2a1;
export const PCAP_MAGIC_MICRO_BE = 0xa1b2c3d4;
export const PCAP_MAGIC_NANO_LE = 0x4d3cb2a1;
export const PCAP_MAGIC_NANO_BE = 0xa1b23c4d;

export interface ParseResult {
  metadata: CaptureMetadata;
  packets: DecodedPacket[];
  warnings: string[];
}

export function parsePcap(buffer: ArrayBuffer | Uint8Array, filename = 'capture.pcap'): ParseResult {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  const warnings: string[] = [];

  if (bytes.length < 24) {
    throw new Error('File is too short to be a valid PCAP file (minimum 24 bytes required for global header).');
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  // Read magic number in big-endian byte order (on-disk byte sequence):
  // Standard LE microsecond PCAP has bytes d4 c3 b2 a1 (0xd4c3b2a1 BE)
  // Standard BE microsecond PCAP has bytes a1 b2 c3 d4 (0xa1b2c3d4 BE)
  const rawMagic = view.getUint32(0, false);
  let isLittleEndian = true;
  let isNanosecond = false;

  if (rawMagic === PCAP_MAGIC_MICRO_LE) {
    isLittleEndian = true;
    isNanosecond = false;
  } else if (rawMagic === PCAP_MAGIC_MICRO_BE) {
    isLittleEndian = false;
    isNanosecond = false;
  } else if (rawMagic === PCAP_MAGIC_NANO_LE) {
    isLittleEndian = true;
    isNanosecond = true;
  } else if (rawMagic === PCAP_MAGIC_NANO_BE) {
    isLittleEndian = false;
    isNanosecond = true;
  } else {
    // Check if PCAPNG (0x0A0D0D0A)
    if (rawMagic === 0x0a0d0d0a) {
      return parsePcapNg(bytes, filename);
    }
    throw new Error(
      `Unsupported capture format. Magic header was 0x${rawMagic.toString(16).padStart(8, '0')}. Expected PCAP standard (0xa1b2c3d4 / 0xd4c3b2a1) or PCAPNG.`
    );
  }

  const versionMajor = view.getUint16(4, isLittleEndian);
  const versionMinor = view.getUint16(6, isLittleEndian);
  const snaplen = view.getUint32(16, isLittleEndian);
  const networkLinkType = view.getUint32(20, isLittleEndian);

  let linkTypeName = 'Ethernet (10/100/1000Mb)';
  if (networkLinkType === 1) linkTypeName = 'Ethernet (IEEE 802.3)';
  else if (networkLinkType === 0) linkTypeName = 'Null / Loopback';
  else if (networkLinkType === 12 || networkLinkType === 101) linkTypeName = 'Raw IPv4/IPv6';
  else if (networkLinkType === 113) linkTypeName = 'Linux Cooked Capture';

  let offset = 24;
  let packetIndex = 1;
  const packets: DecodedPacket[] = [];
  let firstTimestampMs: number | null = null;
  let prevTimestampMs: number | null = null;
  let hasMissingTimestamps = false;
  let hasNonMonotonicTimestamps = false;

  while (offset + 16 <= bytes.length) {
    const tsSec = view.getUint32(offset, isLittleEndian);
    const tsSub = view.getUint32(offset + 4, isLittleEndian);
    const inclLen = view.getUint32(offset + 8, isLittleEndian);
    const origLen = view.getUint32(offset + 12, isLittleEndian);

    offset += 16;

    if (inclLen > 262144) {
      warnings.push(`Packet #${packetIndex} has implausible length (${inclLen} bytes); stopping parse.`);
      break;
    }

    if (offset + inclLen > bytes.length) {
      warnings.push(
        `Packet #${packetIndex} truncated by file boundary. Available: ${bytes.length - offset}, indicated: ${inclLen}`
      );
      break;
    }

    const packetRaw = bytes.slice(offset, offset + inclLen);
    offset += inclLen;

    const tsMicro = isNanosecond ? Math.floor(tsSub / 1000) : tsSub;
    const packetTimeMs = tsSec * 1000 + tsMicro / 1000;

    if (tsSec === 0 && tsMicro === 0) {
      hasMissingTimestamps = true;
    }

    if (firstTimestampMs === null) {
      firstTimestampMs = packetTimeMs;
    }
    if (prevTimestampMs !== null && packetTimeMs < prevTimestampMs) {
      hasNonMonotonicTimestamps = true;
    }
    prevTimestampMs = packetTimeMs;

    const relativeTimeMs = Number(Math.max(0, packetTimeMs - firstTimestampMs).toFixed(3));
    const isTruncated = inclLen < origLen;

    // Dissect packet bytes based on link type
    const decoded = dissectPacket(
      packetIndex,
      packetRaw,
      tsSec,
      tsMicro,
      relativeTimeMs,
      inclLen,
      origLen,
      isTruncated,
      networkLinkType
    );

    packets.push(decoded);
    packetIndex++;
  }

  const metadata = buildCaptureMetadata({
    filename,
    fileSizeBytes: bytes.length,
    magicNumber: '0x' + rawMagic.toString(16),
    versionMajor,
    versionMinor,
    snaplen,
    networkLinkType,
    networkLinkTypeName: linkTypeName,
    packets,
    hasMissingTimestamps,
    hasNonMonotonicTimestamps,
  });

  return { metadata, packets, warnings };
}

function buildCaptureMetadata(params: {
  filename: string;
  fileSizeBytes: number;
  magicNumber: string;
  versionMajor: number;
  versionMinor: number;
  snaplen: number;
  networkLinkType: number;
  networkLinkTypeName: string;
  packets: DecodedPacket[];
  hasMissingTimestamps: boolean;
  hasNonMonotonicTimestamps: boolean;
}): CaptureMetadata {
  const {
    filename,
    fileSizeBytes,
    magicNumber,
    versionMajor,
    versionMinor,
    snaplen,
    networkLinkType,
    networkLinkTypeName,
    packets,
    hasMissingTimestamps,
    hasNonMonotonicTimestamps,
  } = params;

  const protocolCounts: Record<string, number> = {
    TCP: 0,
    UDP: 0,
    ICMP: 0,
    DNS: 0,
    ARP: 0,
    IPv4: 0,
    IPv6: 0,
    OTHER: 0,
  };

  const srcIpCounts: Record<string, { count: number; bytes: number }> = {};
  const dstIpCounts: Record<string, { count: number; bytes: number }> = {};
  const conversationCounts: Record<string, { count: number; bytes: number }> = {};
  let truncatedPacketCount = 0;

  packets.forEach((decoded) => {
    protocolCounts[decoded.protocol] = (protocolCounts[decoded.protocol] || 0) + 1;
    if (decoded.isTruncated) truncatedPacketCount++;

    if (decoded.src && decoded.src !== 'Unknown') {
      const srcRecord = srcIpCounts[decoded.src] || { count: 0, bytes: 0 };
      srcRecord.count++;
      srcRecord.bytes += decoded.capturedLength;
      srcIpCounts[decoded.src] = srcRecord;
    }

    if (decoded.dst && decoded.dst !== 'Unknown') {
      const dstRecord = dstIpCounts[decoded.dst] || { count: 0, bytes: 0 };
      dstRecord.count++;
      dstRecord.bytes += decoded.capturedLength;
      dstIpCounts[decoded.dst] = dstRecord;
    }

    if (decoded.src && decoded.dst && decoded.src !== 'Unknown' && decoded.dst !== 'Unknown') {
      const pair = [decoded.src, decoded.dst].sort().join(' <-> ');
      const conv = conversationCounts[pair] || { count: 0, bytes: 0 };
      conv.count++;
      conv.bytes += decoded.capturedLength;
      conversationCounts[pair] = conv;
    }
  });

  const totalBytes = packets.reduce((acc, p) => acc + p.capturedLength, 0);
  const startTime =
    packets.length > 0
      ? packets[0].timestampSeconds * 1000 + packets[0].timestampMicroseconds / 1000
      : 0;
  const endTime =
    packets.length > 0
      ? packets[packets.length - 1].timestampSeconds * 1000 +
        packets[packets.length - 1].timestampMicroseconds / 1000
      : 0;
  const durationMs = Number(Math.max(0, endTime - startTime).toFixed(3));

  const topSources = Object.entries(srcIpCounts)
    .map(([ip, data]) => ({
      ip,
      count: data.count,
      bytes: data.bytes,
      percentage: totalBytes > 0 ? Number(((data.bytes / totalBytes) * 100).toFixed(1)) : 0,
    }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 8);

  const topDestinations = Object.entries(dstIpCounts)
    .map(([ip, data]) => ({
      ip,
      count: data.count,
      bytes: data.bytes,
      percentage: totalBytes > 0 ? Number(((data.bytes / totalBytes) * 100).toFixed(1)) : 0,
    }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 8);

  const ipConversationPairs = Object.entries(conversationCounts)
    .map(([pair, data]) => ({
      pair,
      count: data.count,
      bytes: data.bytes,
    }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 8);

  return {
    filename,
    fileSizeBytes,
    magicNumber,
    versionMajor,
    versionMinor,
    snaplen,
    networkLinkType,
    networkLinkTypeName,
    totalPackets: packets.length,
    totalBytes,
    startTime,
    endTime,
    durationMs,
    protocolCounts,
    topSources,
    topDestinations,
    ipConversationPairs,
    hasTruncatedPackets: truncatedPacketCount > 0,
    truncatedPacketCount,
    hasMissingTimestamps: hasMissingTimestamps || (startTime === 0 && endTime === 0 && packets.length > 0),
    hasNonMonotonicTimestamps,
  };
}

/**
 * PCAPNG Section Header / Interface Description / Enhanced Packet Block parser
 */
function parsePcapNg(bytes: Uint8Array, filename: string): ParseResult {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const packets: DecodedPacket[] = [];
  const warnings: string[] = [];
  let offset = 0;
  let packetIndex = 1;
  let firstTimestampMs: number | null = null;
  let prevTimestampMs: number | null = null;
  let isLittleEndian = true;
  let hasMissingTimestamps = false;
  let hasNonMonotonicTimestamps = false;
  let snaplen = 65535;
  const interfaceLinkTypes: number[] = [];

  if (bytes.length < 28) {
    throw new Error('Invalid PCAPNG file: Section Header Block requires at least 28 bytes.');
  }

  // Determine endianness from SHB Byte-Order Magic at offset 8
  const bomLe = view.getUint32(8, true);
  if (bomLe === 0x1a2b3c4d) {
    isLittleEndian = true;
  } else if (view.getUint32(8, false) === 0x1a2b3c4d) {
    isLittleEndian = false;
  } else {
    throw new Error('Invalid PCAPNG Section Header Block: unrecognized byte-order magic.');
  }

  while (offset + 12 <= bytes.length) {
    const blockType = view.getUint32(offset, isLittleEndian);
    const blockLen = view.getUint32(offset + 4, isLittleEndian);
    if (blockLen < 12 || offset + blockLen > bytes.length) {
      warnings.push(`PCAPNG block at offset ${offset} has invalid length (${blockLen}); stopping.`);
      break;
    }

    // Section Header Block (0x0A0D0D0A)
    if (blockType === 0x0a0d0d0a && blockLen >= 28) {
      const shbBom = view.getUint32(offset + 8, true);
      if (shbBom === 0x1a2b3c4d) isLittleEndian = true;
      else if (view.getUint32(offset + 8, false) === 0x1a2b3c4d) isLittleEndian = false;
    }
    // Interface Description Block (0x00000001)
    else if (blockType === 0x00000001 && blockLen >= 20) {
      const linkType = view.getUint16(offset + 8, isLittleEndian);
      const ifSnaplen = view.getUint32(offset + 12, isLittleEndian);
      interfaceLinkTypes.push(linkType);
      if (ifSnaplen > 0) snaplen = ifSnaplen;
    }
    // Enhanced Packet Block (EPB) type 0x00000006
    else if (blockType === 0x00000006 && blockLen >= 32) {
      const ifaceId = view.getUint32(offset + 8, isLittleEndian);
      const tsHigh = view.getUint32(offset + 12, isLittleEndian);
      const tsLow = view.getUint32(offset + 16, isLittleEndian);
      const capLen = view.getUint32(offset + 20, isLittleEndian);
      const origLen = view.getUint32(offset + 24, isLittleEndian);

      const rawTimestamp = (BigInt(tsHigh) << BigInt(32)) | BigInt(tsLow);
      const tsSec = Number(rawTimestamp / BigInt(1_000_000));
      const tsMicro = Number(rawTimestamp % BigInt(1_000_000));
      const packetTimeMs = tsSec * 1000 + tsMicro / 1000;

      if (tsSec === 0 && tsMicro === 0) hasMissingTimestamps = true;
      if (firstTimestampMs === null) firstTimestampMs = packetTimeMs;
      if (prevTimestampMs !== null && packetTimeMs < prevTimestampMs) {
        hasNonMonotonicTimestamps = true;
      }
      prevTimestampMs = packetTimeMs;
      const relativeTimeMs = Number(Math.max(0, packetTimeMs - firstTimestampMs).toFixed(3));

      const packetOffset = offset + 28;
      if (packetOffset + capLen <= offset + blockLen - 4) {
        const packetRaw = bytes.slice(packetOffset, packetOffset + capLen);
        const linkType = interfaceLinkTypes[ifaceId] ?? 1;
        const decoded = dissectPacket(
          packetIndex,
          packetRaw,
          tsSec,
          tsMicro,
          relativeTimeMs,
          capLen,
          origLen,
          capLen < origLen,
          linkType
        );
        packets.push(decoded);
        packetIndex++;
      } else {
        warnings.push(`PCAPNG EPB #${packetIndex} exceeds block boundary.`);
      }
    }
    // Simple Packet Block (0x00000003)
    else if (blockType === 0x00000003 && blockLen >= 16) {
      const origLen = view.getUint32(offset + 8, isLittleEndian);
      const maxDataLen = blockLen - 16;
      const capLen = Math.min(origLen, maxDataLen);
      const packetOffset = offset + 12;
      if (capLen > 0 && packetOffset + capLen <= bytes.length) {
        hasMissingTimestamps = true;
        const packetRaw = bytes.slice(packetOffset, packetOffset + capLen);
        const linkType = interfaceLinkTypes[0] ?? 1;
        const decoded = dissectPacket(
          packetIndex,
          packetRaw,
          0,
          0,
          0,
          capLen,
          origLen,
          capLen < origLen,
          linkType
        );
        packets.push(decoded);
        packetIndex++;
      }
    }

    offset += blockLen;
  }

  const primaryLinkType = interfaceLinkTypes[0] ?? 1;
  let linkTypeName = 'PCAPNG Enhanced Capture';
  if (primaryLinkType === 1) linkTypeName = 'Ethernet (IEEE 802.3) [PCAPNG]';
  else if (primaryLinkType === 0) linkTypeName = 'Null / Loopback [PCAPNG]';
  else if (primaryLinkType === 12 || primaryLinkType === 101) linkTypeName = 'Raw IPv4/IPv6 [PCAPNG]';

  const metadata = buildCaptureMetadata({
    filename,
    fileSizeBytes: bytes.length,
    magicNumber: '0x0A0D0D0A (PCAPNG)',
    versionMajor: 1,
    versionMinor: 0,
    snaplen,
    networkLinkType: primaryLinkType,
    networkLinkTypeName: linkTypeName,
    packets,
    hasMissingTimestamps,
    hasNonMonotonicTimestamps,
  });

  return { metadata, packets, warnings };
}

/**
 * Dissect a single raw frame into Ethernet, IP, Transport, and Application layers
 */
export function dissectPacket(
  packetNumber: number,
  raw: Uint8Array,
  tsSec: number,
  tsMicro: number,
  relativeTimeMs: number,
  capturedLength: number,
  originalLength: number,
  isTruncated: boolean,
  networkLinkType: number
): DecodedPacket {
  let offset = 0;
  let ethSrc = '';
  let ethDst = '';
  let etherType = 0;
  let etherTypeName = 'Unknown';

  // 1. Link layer handling
  if (networkLinkType === 1) {
    // Ethernet II
    if (raw.length >= 14) {
      ethDst = formatMac(raw.slice(0, 6));
      ethSrc = formatMac(raw.slice(6, 12));
      etherType = (raw[12] << 8) | raw[13];
      offset = 14;

      // Handle 802.1Q VLAN tag
      if (etherType === 0x8100 && raw.length >= 18) {
        etherType = (raw[16] << 8) | raw[17];
        offset = 18;
      }

      if (etherType === 0x0800) etherTypeName = 'IPv4';
      else if (etherType === 0x86dd) etherTypeName = 'IPv6';
      else if (etherType === 0x0806) etherTypeName = 'ARP';
      else etherTypeName = `0x${etherType.toString(16).padStart(4, '0')}`;
    }
  } else if (networkLinkType === 12 || networkLinkType === 101) {
    // Raw IP
    const version = raw.length > 0 ? raw[0] >> 4 : 0;
    etherType = version === 6 ? 0x86dd : 0x0800;
    etherTypeName = version === 6 ? 'IPv6' : 'IPv4';
  } else if (networkLinkType === 113) {
    // Linux Cooked Capture (16 bytes header)
    if (raw.length >= 16) {
      etherType = (raw[14] << 8) | raw[15];
      offset = 16;
      if (etherType === 0x0800) etherTypeName = 'IPv4';
      else if (etherType === 0x86dd) etherTypeName = 'IPv6';
      else if (etherType === 0x0806) etherTypeName = 'ARP';
    }
  }

  let ipv4: IPv4Header | undefined;
  let ipv6: undefined;
  let arp: ARPHeader | undefined;
  let tcp: TCPHeader | undefined;
  let udp: UDPHeader | undefined;
  let icmp: ICMPHeader | undefined;
  let dns: DNSMessage | undefined;

  let protocol: ProtocolType = 'OTHER';
  let src = ethSrc || 'Unknown';
  let dst = ethDst || 'Unknown';
  let srcPort: number | undefined;
  let dstPort: number | undefined;
  let info = `Frame length ${capturedLength} bytes`;

  // 2. ARP parsing
  if (etherType === 0x0806 && raw.length >= offset + 28) {
    protocol = 'ARP';
    const hwType = (raw[offset] << 8) | raw[offset + 1];
    const protoType = (raw[offset + 2] << 8) | raw[offset + 3];
    const hwSize = raw[offset + 4];
    const protoSize = raw[offset + 5];
    const opcode = (raw[offset + 6] << 8) | raw[offset + 7];
    const senderMac = formatMac(raw.slice(offset + 8, offset + 14));
    const senderIp = formatIpv4(raw.slice(offset + 14, offset + 18));
    const targetMac = formatMac(raw.slice(offset + 18, offset + 24));
    const targetIp = formatIpv4(raw.slice(offset + 24, offset + 28));

    arp = {
      hardwareType: hwType,
      protocolType: protoType,
      hardwareSize: hwSize,
      protocolSize: protoSize,
      opcode,
      opcodeName: opcode === 1 ? 'Request' : opcode === 2 ? 'Reply' : `Opcode ${opcode}`,
      senderMac,
      senderIp,
      targetMac,
      targetIp,
    };

    src = senderIp;
    dst = opcode === 1 ? 'Broadcast' : targetIp;
    info = opcode === 1 ? `Who has ${targetIp}? Tell ${senderIp}` : `${senderIp} is at ${senderMac}`;
  }

  // 3. IPv4 parsing
  if (etherType === 0x0800 && raw.length >= offset + 20) {
    const vIhl = raw[offset];
    const version = vIhl >> 4;
    const ihl = (vIhl & 0x0f) * 4;
    const tos = raw[offset + 1];
    const totalLen = (raw[offset + 2] << 8) | raw[offset + 3];
    const ident = (raw[offset + 4] << 8) | raw[offset + 5];
    const flagsAndFrag = (raw[offset + 6] << 8) | raw[offset + 7];
    const flags = {
      reserved: (flagsAndFrag & 0x8000) !== 0,
      dontFragment: (flagsAndFrag & 0x4000) !== 0,
      moreFragments: (flagsAndFrag & 0x2000) !== 0,
    };
    const fragOffset = (flagsAndFrag & 0x1fff) * 8;
    const ttl = raw[offset + 8];
    const ipProto = raw[offset + 9];
    const checksum = (raw[offset + 10] << 8) | raw[offset + 11];
    const srcIp = formatIpv4(raw.slice(offset + 12, offset + 16));
    const dstIp = formatIpv4(raw.slice(offset + 16, offset + 20));

    let ipProtoName = `Proto ${ipProto}`;
    if (ipProto === 6) ipProtoName = 'TCP';
    else if (ipProto === 17) ipProtoName = 'UDP';
    else if (ipProto === 1) ipProtoName = 'ICMP';

    ipv4 = {
      version,
      ihl,
      tos,
      totalLength: totalLen,
      identification: ident,
      flags,
      fragmentOffset: fragOffset,
      ttl,
      protocol: ipProto,
      protocolName: ipProtoName,
      checksum,
      srcIp,
      dstIp,
    };

    src = srcIp;
    dst = dstIp;
    protocol = ipProto === 6 ? 'TCP' : ipProto === 17 ? 'UDP' : ipProto === 1 ? 'ICMP' : 'IPv4';

    const transportOffset = offset + ihl;

    // 4. Transport: TCP
    if (ipProto === 6 && raw.length >= transportOffset + 20) {
      const sPort = (raw[transportOffset] << 8) | raw[transportOffset + 1];
      const dPort = (raw[transportOffset + 2] << 8) | raw[transportOffset + 3];
      const seqNum =
        ((raw[transportOffset + 4] << 24) |
          (raw[transportOffset + 5] << 16) |
          (raw[transportOffset + 6] << 8) |
          raw[transportOffset + 7]) >>>
        0;
      const ackNum =
        ((raw[transportOffset + 8] << 24) |
          (raw[transportOffset + 9] << 16) |
          (raw[transportOffset + 10] << 8) |
          raw[transportOffset + 11]) >>>
        0;
      const dataOffsetWords = raw[transportOffset + 12] >> 4;
      const tcpHeaderLen = dataOffsetWords * 4;
      const flagsByte1 = raw[transportOffset + 12] & 0x0f;
      const flagsByte2 = raw[transportOffset + 13];

      const cwr = (flagsByte2 & 0x80) !== 0;
      const ece = (flagsByte2 & 0x40) !== 0;
      const urg = (flagsByte2 & 0x20) !== 0;
      const ack = (flagsByte2 & 0x10) !== 0;
      const psh = (flagsByte2 & 0x08) !== 0;
      const rst = (flagsByte2 & 0x04) !== 0;
      const syn = (flagsByte2 & 0x02) !== 0;
      const fin = (flagsByte2 & 0x01) !== 0;

      const flagList: string[] = [];
      if (syn && !ack) flagList.push('SYN');
      else if (syn && ack) flagList.push('SYN, ACK');
      else {
        if (syn) flagList.push('SYN');
        if (ack) flagList.push('ACK');
      }
      if (fin) flagList.push('FIN');
      if (rst) flagList.push('RST');
      if (psh) flagList.push('PSH');
      if (urg) flagList.push('URG');

      const flagsSummary = `[${flagList.join(', ')}]`;
      const winSize = (raw[transportOffset + 14] << 8) | raw[transportOffset + 15];
      const chksum = (raw[transportOffset + 16] << 8) | raw[transportOffset + 17];
      const urgPtr = (raw[transportOffset + 18] << 8) | raw[transportOffset + 19];

      tcp = {
        srcPort: sPort,
        dstPort: dPort,
        seqNumber: seqNum,
        ackNumber: ackNum,
        dataOffset: dataOffsetWords,
        flags: { fin, syn, rst, psh, ack, urg, ece, cwr },
        windowSize: winSize,
        checksum: chksum,
        urgentPointer: urgPtr,
        flagsSummary,
        isHandshakeSyn: syn && !ack,
        isHandshakeSynAck: syn && ack,
        isHandshakeAck: ack && !syn && !fin && !rst,
        isReset: rst,
      };

      srcPort = sPort;
      dstPort = dPort;

      // Identify HTTP / TLS suspected
      let appLayer = '';
      if (sPort === 80 || dPort === 80) appLayer = 'HTTP';
      else if (sPort === 443 || dPort === 443) appLayer = 'TLS/HTTPS';
      else if (sPort === 22 || dPort === 22) appLayer = 'SSH';

      info = `${sPort} → ${dPort} ${flagsSummary} Seq=${seqNum} Ack=${ackNum} Win=${winSize}${
        appLayer ? ` (${appLayer})` : ''
      }`;
    }

    // 5. Transport: UDP
    if (ipProto === 17 && raw.length >= transportOffset + 8) {
      const sPort = (raw[transportOffset] << 8) | raw[transportOffset + 1];
      const dPort = (raw[transportOffset + 2] << 8) | raw[transportOffset + 3];
      const udpLen = (raw[transportOffset + 4] << 8) | raw[transportOffset + 5];
      const chksum = (raw[transportOffset + 6] << 8) | raw[transportOffset + 7];

      udp = {
        srcPort: sPort,
        dstPort: dPort,
        length: udpLen,
        checksum: chksum,
      };

      srcPort = sPort;
      dstPort = dPort;
      info = `${sPort} → ${dPort} Len=${udpLen}`;

      // Check if DNS (port 53)
      if (sPort === 53 || dPort === 53) {
        const dnsPayload = raw.slice(transportOffset + 8);
        const parsedDns = parseDns(dnsPayload);
        if (parsedDns) {
          dns = parsedDns;
          protocol = 'DNS';
          if (parsedDns.isResponse) {
            const firstAns = parsedDns.answers.length > 0 ? ` -> ${parsedDns.answers[0].data}` : '';
            info = `Standard query response 0x${parsedDns.transactionId.toString(16)} ${parsedDns.responseCodeName}${firstAns}`;
          } else {
            const qname = parsedDns.questions.length > 0 ? parsedDns.questions[0].name : 'unknown';
            info = `Standard query 0x${parsedDns.transactionId.toString(16)} A ${qname}`;
          }
        }
      }
    }

    // 6. Network: ICMP
    if (ipProto === 1 && raw.length >= transportOffset + 4) {
      const icmpType = raw[transportOffset];
      const icmpCode = raw[transportOffset + 1];
      const icmpChksum = (raw[transportOffset + 2] << 8) | raw[transportOffset + 3];

      let typeName = `Type ${icmpType}`;
      let codeDesc = `Code ${icmpCode}`;
      let ident: number | undefined;
      let seqNum: number | undefined;

      if (icmpType === 8) {
        typeName = 'Echo (ping) Request';
        if (raw.length >= transportOffset + 8) {
          ident = (raw[transportOffset + 4] << 8) | raw[transportOffset + 5];
          seqNum = (raw[transportOffset + 6] << 8) | raw[transportOffset + 7];
          info = `Echo (ping) request id=0x${ident.toString(16)} seq=${seqNum}`;
        }
      } else if (icmpType === 0) {
        typeName = 'Echo (ping) Reply';
        if (raw.length >= transportOffset + 8) {
          ident = (raw[transportOffset + 4] << 8) | raw[transportOffset + 5];
          seqNum = (raw[transportOffset + 6] << 8) | raw[transportOffset + 7];
          info = `Echo (ping) reply id=0x${ident.toString(16)} seq=${seqNum}`;
        }
      } else if (icmpType === 3) {
        typeName = 'Destination Unreachable';
        if (icmpCode === 0) codeDesc = 'Net Unreachable';
        else if (icmpCode === 1) codeDesc = 'Host Unreachable';
        else if (icmpCode === 2) codeDesc = 'Protocol Unreachable';
        else if (icmpCode === 3) codeDesc = 'Port Unreachable';
        else if (icmpCode === 4) codeDesc = 'Fragmentation Needed and DF set';
        else if (icmpCode === 13) codeDesc = 'Communication Administratively Filtered';
        info = `Destination unreachable (${codeDesc})`;
      } else if (icmpType === 11) {
        typeName = 'Time-to-Live Exceeded';
        codeDesc = icmpCode === 0 ? 'Time to live exceeded in transit' : 'Fragment reassembly time exceeded';
        info = `Time-to-live exceeded (${codeDesc})`;
      }

      icmp = {
        type: icmpType,
        code: icmpCode,
        checksum: icmpChksum,
        typeName,
        codeDescription: codeDesc,
        identifier: ident,
        sequenceNumber: seqNum,
      };
    }
  }

  return {
    packetNumber,
    timestampSeconds: tsSec,
    timestampMicroseconds: tsMicro,
    relativeTimeMs,
    capturedLength,
    originalLength,
    isTruncated,
    ethernet: ethSrc ? { srcMac: ethSrc, dstMac: ethDst, etherType, etherTypeName } : undefined,
    ipv4,
    ipv6,
    arp,
    tcp,
    udp,
    icmp,
    dns,
    protocol,
    src,
    dst,
    srcPort,
    dstPort,
    info,
    rawPayload: raw,
  };
}

/**
 * Decode RFC 1035 DNS Payload
 */
export function parseDns(data: Uint8Array): DNSMessage | null {
  if (data.length < 12) return null;
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);

  const transactionId = view.getUint16(0, false);
  const flags = view.getUint16(2, false);
  const qdCount = view.getUint16(4, false);
  const anCount = view.getUint16(6, false);

  const isResponse = (flags & 0x8000) !== 0;
  const opcode = (flags >> 11) & 0x0f;
  const authoritative = (flags & 0x0400) !== 0;
  const truncated = (flags & 0x0200) !== 0;
  const recursionDesired = (flags & 0x0100) !== 0;
  const recursionAvailable = (flags & 0x0080) !== 0;
  const responseCode = flags & 0x000f;

  let rcodeName = 'No error';
  if (responseCode === 1) rcodeName = 'Format error';
  else if (responseCode === 2) rcodeName = 'Server failure (SERVFAIL)';
  else if (responseCode === 3) rcodeName = 'Name Error (NXDOMAIN)';
  else if (responseCode === 4) rcodeName = 'Not implemented';
  else if (responseCode === 5) rcodeName = 'Refused';

  let offset = 12;
  const questions: DNSMessage['questions'] = [];

  // Parse questions
  for (let i = 0; i < qdCount && offset < data.length; i++) {
    const { name, nextOffset } = readDnsName(data, offset);
    offset = nextOffset;
    if (offset + 4 <= data.length) {
      const qType = view.getUint16(offset, false);
      const qClass = view.getUint16(offset + 2, false);
      offset += 4;
      questions.push({
        name,
        type: qType,
        typeName: qType === 1 ? 'A' : qType === 28 ? 'AAAA' : qType === 5 ? 'CNAME' : qType === 15 ? 'MX' : `Type ${qType}`,
        class: qClass,
      });
    }
  }

  // Parse answers
  const answers: DNSMessage['answers'] = [];
  for (let i = 0; i < anCount && offset < data.length; i++) {
    const { name, nextOffset } = readDnsName(data, offset);
    offset = nextOffset;
    if (offset + 10 <= data.length) {
      const aType = view.getUint16(offset, false);
      const ttl = view.getUint32(offset + 4, false);
      const dataLen = view.getUint16(offset + 8, false);
      offset += 10;

      let answerData = '';
      if (aType === 1 && dataLen === 4 && offset + 4 <= data.length) {
        answerData = `${data[offset]}.${data[offset + 1]}.${data[offset + 2]}.${data[offset + 3]}`;
      } else if (aType === 5) {
        answerData = readDnsName(data, offset).name;
      } else {
        answerData = `Raw (${dataLen} bytes)`;
      }

      offset += dataLen;
      answers.push({
        name,
        type: aType,
        typeName: aType === 1 ? 'A' : aType === 28 ? 'AAAA' : aType === 5 ? 'CNAME' : `Type ${aType}`,
        ttl,
        data: answerData,
      });
    }
  }

  return {
    transactionId,
    isResponse,
    opcode,
    authoritative,
    truncated,
    recursionDesired,
    recursionAvailable,
    responseCode,
    responseCodeName: rcodeName,
    questions,
    answers,
  };
}

function readDnsName(data: Uint8Array, startOffset: number): { name: string; nextOffset: number } {
  let offset = startOffset;
  const parts: string[] = [];
  let jumped = false;
  let nextOffset = startOffset;
  let safety = 0;

  while (offset < data.length && safety++ < 64) {
    const len = data[offset];
    if (len === 0) {
      if (!jumped) nextOffset = offset + 1;
      break;
    }

    // Pointer check (top two bits 11)
    if ((len & 0xc0) === 0xc0) {
      if (offset + 1 >= data.length) break;
      const pointerOffset = ((len & 0x3f) << 8) | data[offset + 1];
      if (!jumped) nextOffset = offset + 2;
      jumped = true;
      offset = pointerOffset;
      continue;
    }

    offset += 1;
    if (offset + len <= data.length) {
      let label = '';
      for (let j = 0; j < len; j++) {
        label += String.fromCharCode(data[offset + j]);
      }
      parts.push(label);
      offset += len;
    } else {
      break;
    }
  }

  return { name: parts.join('.') || '<root>', nextOffset: jumped ? nextOffset : offset + 1 };
}

function formatMac(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join(':');
}

function formatIpv4(bytes: Uint8Array): string {
  return Array.from(bytes).join('.');
}

// -------------------------------------------------------------
// PCAP Buffer Builder / Synthesizer for Test Lab & Scenarios
// -------------------------------------------------------------

export interface PacketBuilderOptions {
  timestampSec?: number;
  timestampMicro?: number;
  srcMac?: string;
  dstMac?: string;
  srcIp?: string;
  dstIp?: string;
  ttl?: number;
  protocol?: 'TCP' | 'UDP' | 'ICMP' | 'ARP';
  srcPort?: number;
  dstPort?: number;
  tcpSeq?: number;
  tcpAck?: number;
  tcpFlags?: {
    syn?: boolean;
    ack?: boolean;
    fin?: boolean;
    rst?: boolean;
    psh?: boolean;
  };
  icmpType?: number;
  icmpCode?: number;
  icmpSeq?: number;
  dnsTransactionId?: number;
  dnsIsResponse?: boolean;
  dnsDomain?: string;
  dnsAnswerIp?: string;
  dnsRCode?: number;
}

export function buildPcapFile(packets: PacketBuilderOptions[]): Uint8Array {
  // Global header: 24 bytes
  const globalHeader = new Uint8Array(24);
  const gView = new DataView(globalHeader.buffer);
  gView.setUint32(0, PCAP_MAGIC_MICRO_BE, true); // writes bytes d4 c3 b2 a1 (standard little-endian PCAP)
  gView.setUint16(4, 2, true); // major 2
  gView.setUint16(6, 4, true); // minor 4
  gView.setUint32(8, 0, true); // tz
  gView.setUint32(12, 0, true); // sigfigs
  gView.setUint32(16, 65535, true); // snaplen
  gView.setUint32(20, 1, true); // Link type: Ethernet

  const packetBuffers: Uint8Array[] = [];

  packets.forEach((opt, idx) => {
    const rawFrame = buildRawFrame(opt);
    const pHeader = new Uint8Array(16);
    const pView = new DataView(pHeader.buffer);
    const sec = opt.timestampSec ?? 1700000000 + Math.floor(idx * 0.1);
    const micro = opt.timestampMicro ?? (idx * 50000) % 1000000;

    pView.setUint32(0, sec, true);
    pView.setUint32(4, micro, true);
    pView.setUint32(8, rawFrame.length, true); // incl_len
    pView.setUint32(12, rawFrame.length, true); // orig_len

    packetBuffers.push(pHeader);
    packetBuffers.push(rawFrame);
  });

  const totalLength = 24 + packetBuffers.reduce((sum, b) => sum + b.length, 0);
  const out = new Uint8Array(totalLength);
  out.set(globalHeader, 0);
  let cur = 24;
  for (const b of packetBuffers) {
    out.set(b, cur);
    cur += b.length;
  }
  return out;
}

function buildRawFrame(opt: PacketBuilderOptions): Uint8Array {
  const srcMacBytes = parseMacString(opt.srcMac || '00:11:22:33:44:55');
  const dstMacBytes = parseMacString(opt.dstMac || 'aa:bb:cc:dd:ee:ff');

  // Payload depends on protocol
  let l3Payload: Uint8Array;
  let ethType = 0x0800; // IPv4 default

  if (opt.protocol === 'ARP') {
    ethType = 0x0806;
    l3Payload = new Uint8Array(28);
    // ARP Request / Reply
    const av = new DataView(l3Payload.buffer);
    av.setUint16(0, 1); // Ethernet
    av.setUint16(2, 0x0800); // IPv4
    av.setUint8(4, 6);
    av.setUint8(5, 4);
    av.setUint16(6, 1); // Request
    l3Payload.set(srcMacBytes, 8);
    parseIpString(opt.srcIp || '192.168.1.10', l3Payload, 14);
    l3Payload.set(dstMacBytes, 18);
    parseIpString(opt.dstIp || '192.168.1.1', l3Payload, 24);
  } else {
    // IPv4 frame
    const protoCode = opt.protocol === 'TCP' ? 6 : opt.protocol === 'ICMP' ? 1 : 17;
    let l4Payload: Uint8Array;

    if (opt.protocol === 'TCP') {
      l4Payload = new Uint8Array(20);
      const tv = new DataView(l4Payload.buffer);
      tv.setUint16(0, opt.srcPort || 49152);
      tv.setUint16(2, opt.dstPort || 80);
      tv.setUint32(4, opt.tcpSeq || 1000);
      tv.setUint32(8, opt.tcpAck || 0);
      tv.setUint8(12, 0x50); // 5 words = 20 bytes
      let flags = 0;
      if (opt.tcpFlags?.fin) flags |= 0x01;
      if (opt.tcpFlags?.syn) flags |= 0x02;
      if (opt.tcpFlags?.rst) flags |= 0x04;
      if (opt.tcpFlags?.psh) flags |= 0x08;
      if (opt.tcpFlags?.ack) flags |= 0x10;
      tv.setUint8(13, flags);
      tv.setUint16(14, 64240); // window
      tv.setUint16(16, 0); // checksum
      tv.setUint16(18, 0); // urgent pointer
    } else if (opt.protocol === 'ICMP') {
      l4Payload = new Uint8Array(8);
      const iv = new DataView(l4Payload.buffer);
      iv.setUint8(0, opt.icmpType ?? 8);
      iv.setUint8(1, opt.icmpCode ?? 0);
      iv.setUint16(2, 0); // checksum
      iv.setUint16(4, 0x1234); // id
      iv.setUint16(6, opt.icmpSeq ?? 1);
    } else {
      // UDP / DNS
      let udpData: Uint8Array = new Uint8Array(0);
      if (opt.dnsDomain) {
        udpData = buildDnsPayload(
          opt.dnsTransactionId ?? 0x1a2b,
          opt.dnsIsResponse ?? false,
          opt.dnsDomain,
          opt.dnsAnswerIp,
          opt.dnsRCode ?? 0
        );
      }
      l4Payload = new Uint8Array(8 + udpData.length);
      const uv = new DataView(l4Payload.buffer);
      uv.setUint16(0, opt.srcPort || (opt.dnsIsResponse ? 53 : 53535));
      uv.setUint16(2, opt.dstPort || (opt.dnsIsResponse ? 53535 : 53));
      uv.setUint16(4, 8 + udpData.length);
      uv.setUint16(6, 0);
      l4Payload.set(udpData, 8);
    }

    // Wrap in IPv4 header (20 bytes)
    const ipTotalLen = 20 + l4Payload.length;
    const ipHeader = new Uint8Array(20);
    const ipv = new DataView(ipHeader.buffer);
    ipv.setUint8(0, 0x45); // IPv4, 5 words
    ipv.setUint8(1, 0); // TOS
    ipv.setUint16(2, ipTotalLen);
    ipv.setUint16(4, 0x5432); // ID
    ipv.setUint16(6, 0x4000); // DF set
    ipv.setUint8(8, opt.ttl || 64);
    ipv.setUint8(9, protoCode);
    ipv.setUint16(10, 0); // checksum
    parseIpString(opt.srcIp || '192.168.1.100', ipHeader, 12);
    parseIpString(opt.dstIp || '93.184.216.34', ipHeader, 16);

    l3Payload = new Uint8Array(20 + l4Payload.length);
    l3Payload.set(ipHeader, 0);
    l3Payload.set(l4Payload, 20);
  }

  // Combine Ethernet header + l3Payload
  const fullFrame = new Uint8Array(14 + l3Payload.length);
  fullFrame.set(dstMacBytes, 0);
  fullFrame.set(srcMacBytes, 6);
  fullFrame[12] = (ethType >> 8) & 0xff;
  fullFrame[13] = ethType & 0xff;
  fullFrame.set(l3Payload, 14);

  return fullFrame;
}

function buildDnsPayload(
  transId: number,
  isResponse: boolean,
  domain: string,
  answerIp?: string,
  rcode = 0
): Uint8Array {
  const parts = domain.split('.');
  const qnameBytes: number[] = [];
  for (const p of parts) {
    qnameBytes.push(p.length);
    for (let i = 0; i < p.length; i++) qnameBytes.push(p.charCodeAt(i));
  }
  qnameBytes.push(0); // root null byte

  const qBlockLen = qnameBytes.length + 4; // qname + qtype(2) + qclass(2)
  let ansLen = 0;
  if (isResponse && answerIp) {
    ansLen = 2 + 2 + 2 + 4 + 2 + 4; // namePtr(2) + type(2) + class(2) + ttl(4) + rdlen(2) + ip(4) = 16
  }

  const payload = new Uint8Array(12 + qBlockLen + ansLen);
  const v = new DataView(payload.buffer);
  v.setUint16(0, transId);
  const flags = isResponse ? 0x8180 | (rcode & 0x0f) : 0x0100; // standard query or standard response
  v.setUint16(2, flags);
  v.setUint16(4, 1); // 1 question
  v.setUint16(6, isResponse && answerIp ? 1 : 0); // answers
  v.setUint16(8, 0);
  v.setUint16(10, 0);

  let cur = 12;
  payload.set(new Uint8Array(qnameBytes), cur);
  cur += qnameBytes.length;
  v.setUint16(cur, 1); // Type A
  v.setUint16(cur + 2, 1); // Class IN
  cur += 4;

  if (isResponse && answerIp) {
    v.setUint16(cur, 0xc00c); // pointer to offset 12 (qname)
    v.setUint16(cur + 2, 1); // Type A
    v.setUint16(cur + 4, 1); // Class IN
    v.setUint32(cur + 6, 300); // TTL 300
    v.setUint16(cur + 10, 4); // Data length 4
    cur += 12;
    parseIpString(answerIp, payload, cur);
  }

  return payload;
}

function parseMacString(mac: string): Uint8Array {
  const hex = mac.split(':').map((h) => parseInt(h, 16));
  return new Uint8Array(hex.length === 6 ? hex : [0, 0, 0, 0, 0, 0]);
}

function parseIpString(ip: string, dest: Uint8Array, offset: number) {
  const parts = ip.split('.').map((p) => parseInt(p, 10));
  for (let i = 0; i < 4; i++) {
    dest[offset + i] = parts[i] || 0;
  }
}
