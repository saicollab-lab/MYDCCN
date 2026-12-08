import React, { useState } from 'react';
import { DecodedPacket } from '../types/network';
import { HexViewer } from './HexViewer';
import { X, Network, Server, ArrowRightLeft, ShieldAlert, Cpu } from 'lucide-react';

interface PacketDetailModalProps {
  packet: DecodedPacket;
  onClose: () => void;
  onSelectPacket?: (pktNum: number) => void;
}

export const PacketDetailModal: React.FC<PacketDetailModalProps> = ({ packet, onClose }) => {
  const [activeTab, setActiveTab] = useState<'layers' | 'hex'>('layers');

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-xs p-4">
      <div className="bg-slate-900 border border-slate-700 w-full max-w-4xl max-h-[90vh] rounded-xl flex flex-col shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800 bg-slate-950/70">
          <div className="flex items-center gap-3">
            <span className="px-2.5 py-1 bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 font-mono text-sm font-semibold rounded">
              Packet #{packet.packetNumber}
            </span>
            <span className="font-semibold text-slate-200">{packet.info}</span>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-white p-1 rounded-md hover:bg-slate-800 transition-colors cursor-pointer"
            aria-label="Close packet details"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Sub-bar */}
        <div className="flex items-center justify-between px-6 py-2.5 bg-slate-900 border-b border-slate-800 text-xs text-slate-400">
          <div className="flex gap-6">
            <div>
              <span className="text-slate-500">Relative Time: </span>
              <span className="font-mono text-slate-300">+{packet.relativeTimeMs.toFixed(2)} ms</span>
            </div>
            <div>
              <span className="text-slate-500">Wire Length: </span>
              <span className="font-mono text-slate-300">{packet.originalLength} bytes</span>
            </div>
            <div>
              <span className="text-slate-500">Captured: </span>
              <span className="font-mono text-slate-300">{packet.capturedLength} bytes</span>
            </div>
            {packet.isTruncated && (
              <span className="text-amber-400 flex items-center gap-1">
                <ShieldAlert className="w-3.5 h-3.5" /> Truncated Frame
              </span>
            )}
          </div>
          <div className="flex bg-slate-950 p-0.5 rounded border border-slate-800">
            <button
              onClick={() => setActiveTab('layers')}
              className={`px-3 py-1 rounded text-xs font-medium transition-colors cursor-pointer ${
                activeTab === 'layers' ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Protocol Tree
            </button>
            <button
              onClick={() => setActiveTab('hex')}
              className={`px-3 py-1 rounded text-xs font-medium transition-colors cursor-pointer ${
                activeTab === 'hex' ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Hex & ASCII Dump
            </button>
          </div>
        </div>

        {/* Content Body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-4">
          {activeTab === 'hex' ? (
            <div>
              <div className="text-xs text-slate-400 mb-2 font-mono">
                Total payload size: {packet.rawPayload.length} bytes
              </div>
              <HexViewer data={packet.rawPayload} maxBytes={512} />
            </div>
          ) : (
            <div className="space-y-4">
              {/* Layer 2: Ethernet II */}
              {packet.ethernet && (
                <div className="border border-slate-800 bg-slate-950/40 rounded-lg p-4">
                  <div className="flex items-center gap-2 text-sm font-semibold text-cyan-400 mb-3">
                    <Cpu className="w-4 h-4 text-cyan-500" />
                    Layer 2 — Ethernet II Frame
                  </div>
                  <div className="grid grid-cols-2 md:grid-cols-3 gap-3 text-xs font-mono">
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">Source MAC</span>
                      <span className="text-slate-200">{packet.ethernet.srcMac}</span>
                    </div>
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">Destination MAC</span>
                      <span className="text-slate-200">{packet.ethernet.dstMac}</span>
                    </div>
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">EtherType</span>
                      <span className="text-slate-200">
                        0x{packet.ethernet.etherType.toString(16).padStart(4, '0')} ({packet.ethernet.etherTypeName})
                      </span>
                    </div>
                  </div>
                </div>
              )}

              {/* Layer 3: ARP */}
              {packet.arp && (
                <div className="border border-slate-800 bg-slate-950/40 rounded-lg p-4">
                  <div className="flex items-center gap-2 text-sm font-semibold text-amber-400 mb-3">
                    <Network className="w-4 h-4 text-amber-500" />
                    Layer 3 — Address Resolution Protocol (ARP)
                  </div>
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs font-mono">
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">Opcode</span>
                      <span className="text-amber-300">{packet.arp.opcodeName} ({packet.arp.opcode})</span>
                    </div>
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">Sender IP</span>
                      <span className="text-slate-200">{packet.arp.senderIp}</span>
                    </div>
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">Target IP</span>
                      <span className="text-slate-200">{packet.arp.targetIp}</span>
                    </div>
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">Sender MAC</span>
                      <span className="text-slate-200">{packet.arp.senderMac}</span>
                    </div>
                  </div>
                </div>
              )}

              {/* Layer 3: IPv4 */}
              {packet.ipv4 && (
                <div className="border border-slate-800 bg-slate-950/40 rounded-lg p-4">
                  <div className="flex items-center gap-2 text-sm font-semibold text-blue-400 mb-3">
                    <Network className="w-4 h-4 text-blue-500" />
                    Layer 3 — Internet Protocol Version 4 (IPv4)
                  </div>
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs font-mono">
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">Source IP</span>
                      <span className="text-blue-300 font-bold">{packet.ipv4.srcIp}</span>
                    </div>
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">Destination IP</span>
                      <span className="text-blue-300 font-bold">{packet.ipv4.dstIp}</span>
                    </div>
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">Protocol</span>
                      <span className="text-slate-200">{packet.ipv4.protocolName} ({packet.ipv4.protocol})</span>
                    </div>
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">Time to Live (TTL)</span>
                      <span className="text-slate-200">{packet.ipv4.ttl} hops</span>
                    </div>
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">Total Length</span>
                      <span className="text-slate-200">{packet.ipv4.totalLength} bytes</span>
                    </div>
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">Flags</span>
                      <span className="text-slate-200">{packet.ipv4.flags.dontFragment ? 'DF (Don\'t Fragment)' : 'None'}</span>
                    </div>
                  </div>
                </div>
              )}

              {/* Layer 4: TCP */}
              {packet.tcp && (
                <div className="border border-slate-800 bg-slate-950/40 rounded-lg p-4">
                  <div className="flex items-center gap-2 text-sm font-semibold text-emerald-400 mb-3">
                    <ArrowRightLeft className="w-4 h-4 text-emerald-500" />
                    Layer 4 — Transmission Control Protocol (TCP)
                  </div>
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs font-mono">
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">Source Port</span>
                      <span className="text-emerald-300 font-bold">{packet.tcp.srcPort}</span>
                    </div>
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">Destination Port</span>
                      <span className="text-emerald-300 font-bold">{packet.tcp.dstPort}</span>
                    </div>
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800 col-span-2">
                      <span className="text-slate-500 block text-[10px]">Flags</span>
                      <span className="text-emerald-300 font-semibold">{packet.tcp.flagsSummary}</span>
                    </div>
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">Sequence Number</span>
                      <span className="text-slate-200">{packet.tcp.seqNumber}</span>
                    </div>
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">Acknowledgment Number</span>
                      <span className="text-slate-200">{packet.tcp.ackNumber}</span>
                    </div>
                  </div>
                </div>
              )}

              {/* Layer 4: UDP */}
              {packet.udp && (
                <div className="border border-slate-800 bg-slate-950/40 rounded-lg p-4">
                  <div className="flex items-center gap-2 text-sm font-semibold text-purple-400 mb-3">
                    <ArrowRightLeft className="w-4 h-4 text-purple-500" />
                    Layer 4 — User Datagram Protocol (UDP)
                  </div>
                  <div className="grid grid-cols-2 md:grid-cols-3 gap-3 text-xs font-mono">
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">Source Port</span>
                      <span className="text-purple-300 font-bold">{packet.udp.srcPort}</span>
                    </div>
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">Destination Port</span>
                      <span className="text-purple-300 font-bold">{packet.udp.dstPort}</span>
                    </div>
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">Length</span>
                      <span className="text-slate-200">{packet.udp.length} bytes</span>
                    </div>
                  </div>
                </div>
              )}

              {/* Layer 4: ICMP */}
              {packet.icmp && (
                <div className="border border-slate-800 bg-slate-950/40 rounded-lg p-4">
                  <div className="flex items-center gap-2 text-sm font-semibold text-rose-400 mb-3">
                    <ShieldAlert className="w-4 h-4 text-rose-500" />
                    Layer 3/4 — Internet Control Message Protocol (ICMP)
                  </div>
                  <div className="grid grid-cols-2 gap-3 text-xs font-mono">
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">Message Type</span>
                      <span className="text-rose-300 font-bold">
                        {packet.icmp.typeName} (Type {packet.icmp.type})
                      </span>
                    </div>
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">Code</span>
                      <span className="text-slate-200">
                        {packet.icmp.codeDescription} (Code {packet.icmp.code})
                      </span>
                    </div>
                  </div>
                </div>
              )}

              {/* Layer 7: DNS */}
              {packet.dns && (
                <div className="border border-slate-800 bg-slate-950/40 rounded-lg p-4">
                  <div className="flex items-center gap-2 text-sm font-semibold text-amber-400 mb-3">
                    <Server className="w-4 h-4 text-amber-500" />
                    Layer 7 — Domain Name System (DNS)
                  </div>
                  <div className="grid grid-cols-2 md:grid-cols-3 gap-3 text-xs font-mono mb-3">
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">Transaction ID</span>
                      <span className="text-amber-300 font-bold">0x{packet.dns.transactionId.toString(16)}</span>
                    </div>
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">Message Type</span>
                      <span className="text-slate-200">{packet.dns.isResponse ? 'Response' : 'Standard Query'}</span>
                    </div>
                    <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 block text-[10px]">Response Code</span>
                      <span className={packet.dns.responseCode === 0 ? 'text-emerald-400' : 'text-rose-400 font-bold'}>
                        {packet.dns.responseCodeName} ({packet.dns.responseCode})
                      </span>
                    </div>
                  </div>
                  {packet.dns.answers.length > 0 && (
                    <div className="mt-2 text-xs">
                      <span className="text-slate-400 font-semibold block mb-1">Answers:</span>
                      {packet.dns.answers.map((ans, idx) => (
                        <div key={idx} className="bg-slate-900 p-2 rounded border border-slate-800 font-mono text-emerald-300 flex justify-between">
                          <span>{ans.name} &rarr; {ans.data}</span>
                          <span className="text-slate-500">TTL: {ans.ttl}s</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="px-6 py-3 border-t border-slate-800 bg-slate-950 flex justify-end">
          <button
            onClick={onClose}
            className="px-4 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium rounded-md transition-colors cursor-pointer"
          >
            Close Details
          </button>
        </div>
      </div>
    </div>
  );
};
