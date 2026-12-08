import test from 'node:test';
import assert from 'node:assert/strict';
import { parsePcap, buildPcapFile } from './pcapParser';

test('pcapParser: throws error on empty or short buffer', () => {
  const shortBuffer = new Uint8Array([0xa1, 0xb2, 0xc3]);
  assert.throws(() => parsePcap(shortBuffer), /too short/);
});

test('pcapParser: builds and parses valid libpcap Ethernet/IPv4/TCP frames', () => {
  const rawPcap = buildPcapFile([
    {
      srcIp: '192.168.1.10',
      dstIp: '93.184.216.34',
      protocol: 'TCP',
      srcPort: 45000,
      dstPort: 80,
      tcpSeq: 1000,
      tcpFlags: { syn: true },
      timestampSec: 1700000000,
      timestampMicro: 5000,
    },
    {
      srcIp: '93.184.216.34',
      dstIp: '192.168.1.10',
      protocol: 'TCP',
      srcPort: 80,
      dstPort: 45000,
      tcpSeq: 5000,
      tcpAck: 1001,
      tcpFlags: { syn: true, ack: true },
      timestampSec: 1700000000,
      timestampMicro: 25000,
    },
  ]);

  const result = parsePcap(rawPcap, 'test_handshake.pcap');

  assert.equal(result.packets.length, 2);
  assert.equal(result.metadata.totalPackets, 2);
  assert.equal(result.metadata.versionMajor, 2);
  assert.equal(result.metadata.versionMinor, 4);

  const p1 = result.packets[0];
  assert.equal(p1.packetNumber, 1);
  assert.equal(p1.src, '192.168.1.10');
  assert.equal(p1.dst, '93.184.216.34');
  assert.equal(p1.protocol, 'TCP');
  assert.equal(p1.tcp?.srcPort, 45000);
  assert.equal(p1.tcp?.dstPort, 80);
  assert.equal(p1.tcp?.flags.syn, true);
  assert.equal(p1.tcp?.flags.ack, false);
  assert.equal(p1.tcp?.isHandshakeSyn, true);

  const p2 = result.packets[1];
  assert.equal(p2.packetNumber, 2);
  assert.equal(p2.tcp?.flags.syn, true);
  assert.equal(p2.tcp?.flags.ack, true);
  assert.equal(p2.tcp?.isHandshakeSynAck, true);
  assert.equal(p2.relativeTimeMs, 20); // 25ms - 5ms = 20ms
});

test('pcapParser: decodes DNS queries and answers', () => {
  const rawPcap = buildPcapFile([
    {
      srcIp: '192.168.1.5',
      dstIp: '8.8.8.8',
      protocol: 'UDP',
      srcPort: 54321,
      dstPort: 53,
      dnsTransactionId: 0x4a2c,
      dnsIsResponse: false,
      dnsDomain: 'mydccn.dev',
      timestampSec: 1700000001,
      timestampMicro: 0,
    },
    {
      srcIp: '8.8.8.8',
      dstIp: '192.168.1.5',
      protocol: 'UDP',
      srcPort: 53,
      dstPort: 54321,
      dnsTransactionId: 0x4a2c,
      dnsIsResponse: true,
      dnsDomain: 'mydccn.dev',
      dnsAnswerIp: '1.2.3.4',
      dnsRCode: 0,
      timestampSec: 1700000001,
      timestampMicro: 15000,
    },
  ]);

  const { packets } = parsePcap(rawPcap);
  assert.equal(packets.length, 2);

  const q = packets[0];
  assert.equal(q.protocol, 'DNS');
  assert.equal(q.dns?.transactionId, 0x4a2c);
  assert.equal(q.dns?.isResponse, false);
  assert.equal(q.dns?.questions[0].name, 'mydccn.dev');

  const r = packets[1];
  assert.equal(r.protocol, 'DNS');
  assert.equal(r.dns?.transactionId, 0x4a2c);
  assert.equal(r.dns?.isResponse, true);
  assert.equal(r.dns?.answers[0].data, '1.2.3.4');
});
