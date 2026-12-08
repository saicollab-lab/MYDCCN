import test from 'node:test';
import assert from 'node:assert/strict';
import { calculateTrafficFrequency } from './trafficFrequency';
import { DecodedPacket } from '../types/network';

function makeMockPacket(
  pktNum: number,
  relativeTimeMs: number,
  protocol: DecodedPacket['protocol'] = 'TCP'
): DecodedPacket {
  return {
    packetNumber: pktNum,
    timestampSeconds: 1700000000 + Math.floor(relativeTimeMs / 1000),
    timestampMicroseconds: (relativeTimeMs % 1000) * 1000,
    relativeTimeMs,
    capturedLength: 64,
    originalLength: 64,
    isTruncated: false,
    protocol,
    src: '192.168.1.10',
    dst: '192.168.1.1',
    info: 'Test packet',
    rawPayload: new Uint8Array(64),
  };
}

test('trafficFrequency: returns empty structure when packet list is empty', () => {
  const result = calculateTrafficFrequency([], 0);
  assert.equal(result.totalPackets, 0);
  assert.equal(result.bins.length, 0);
  assert.equal(result.overallAverageRatePerSec, 0);
  assert.equal(result.burstWindows.length, 0);
  assert.equal(result.hasZeroSpan, true);
});

test('trafficFrequency: handles single-packet / zero-duration capture without fabricating rate', () => {
  const packets = [makeMockPacket(1, 0)];
  const result = calculateTrafficFrequency(packets, 0);
  assert.equal(result.totalPackets, 1);
  assert.equal(result.hasZeroSpan, true);
  assert.equal(result.overallAverageRatePerSec, 0);
  assert.equal(result.peakRatePerSec, 0);
  assert.equal(result.burstWindows.length, 0);
});

test('trafficFrequency: computes exact rate for 3 packets over 0.03s (100 pkts/s) with no false burst', () => {
  const packets = [
    makeMockPacket(1, 0),
    makeMockPacket(2, 15),
    makeMockPacket(3, 30),
  ];
  const result = calculateTrafficFrequency(packets, 30);
  assert.equal(result.hasZeroSpan, false);
  assert.equal(result.overallAverageRatePerSec, 100);
  assert.equal(result.burstWindows.length, 0);
});

test('trafficFrequency: groups packets into time bins and detects genuine burst strictly above threshold', () => {
  // 5 packets in first 200ms, 1 packet at 800ms, 1 packet at 1600ms
  const packets = [
    makeMockPacket(1, 10),
    makeMockPacket(2, 40),
    makeMockPacket(3, 80),
    makeMockPacket(4, 120),
    makeMockPacket(5, 160),
    makeMockPacket(6, 800),
    makeMockPacket(7, 1600),
  ];

  const result = calculateTrafficFrequency(packets, 1600);
  assert.equal(result.totalPackets, 7);
  assert.ok(result.bins.length >= 3);

  const bin0 = result.bins[0];
  assert.equal(bin0.packetCount, 5);
  assert.deepEqual(bin0.packetNumbers, [1, 2, 3, 4, 5]);

  // Burst anomaly detected for the initial spike and strictly above threshold
  assert.ok(result.burstWindows.length >= 1);
  assert.equal(result.burstWindows[0].binIndex, 0);
  assert.ok(result.burstWindows[0].ratePerSec > result.burstThresholdRate);
});

test('trafficFrequency: correctly tallies protocol counts across bins', () => {
  const packets = [
    makeMockPacket(1, 100, 'TCP'),
    makeMockPacket(2, 150, 'UDP'),
    makeMockPacket(3, 250, 'DNS'),
    makeMockPacket(4, 350, 'ICMP'),
  ];

  const result = calculateTrafficFrequency(packets, 400);
  assert.equal(result.totalPackets, 4);
  const totalTcp = result.bins.reduce((s, b) => s + b.tcpCount, 0);
  const totalUdp = result.bins.reduce((s, b) => s + b.udpCount, 0);
  const totalDns = result.bins.reduce((s, b) => s + b.dnsCount, 0);
  const totalIcmp = result.bins.reduce((s, b) => s + b.icmpCount, 0);

  assert.equal(totalTcp, 1);
  assert.equal(totalUdp, 1);
  assert.equal(totalDns, 1);
  assert.equal(totalIcmp, 1);
});

test('trafficFrequency: guarantees peakRatePerSec >= overallAverageRatePerSec on 25ms handshake', () => {
  // Mirrors Scenario 1: 3 packets at 10ms, 25ms, 35ms (25ms span -> 120 pkts/s)
  const packets = [
    makeMockPacket(1, 10),
    makeMockPacket(2, 25),
    makeMockPacket(3, 35),
  ];
  const result = calculateTrafficFrequency(packets, 25);
  assert.equal(result.overallAverageRatePerSec, 120);
  assert.ok(
    result.peakRatePerSec >= result.overallAverageRatePerSec,
    `Expected peak (${result.peakRatePerSec}) >= avg (${result.overallAverageRatePerSec})`
  );
  assert.equal(result.burstWindows.length, 0);
});

test('trafficFrequency: suppresses burst anomalies when duration <= 0.5s even with > 5 packets', () => {
  // 8 packets within 0.4s (400ms) -> duration <= 0.5s so bursts must not trigger
  const packets = [
    makeMockPacket(1, 0),
    makeMockPacket(2, 5),
    makeMockPacket(3, 10),
    makeMockPacket(4, 15),
    makeMockPacket(5, 20),
    makeMockPacket(6, 25),
    makeMockPacket(7, 200),
    makeMockPacket(8, 400),
  ];
  const result = calculateTrafficFrequency(packets, 400);
  assert.equal(result.burstThresholdRate, 0);
  assert.equal(result.burstWindows.length, 0);
});

