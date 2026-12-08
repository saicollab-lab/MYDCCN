import React, { useState, useMemo } from 'react';
import { DecodedPacket } from '../types/network';
import { Search, Filter, Download, Eye, ChevronLeft, ChevronRight, X } from 'lucide-react';
import { exportPacketsToCsv } from '../utils/exportUtils';

interface PacketExplorerProps {
  packets: DecodedPacket[];
  selectedPacketNumber?: number;
  onInspectPacket: (packet: DecodedPacket) => void;
}

export const PacketExplorer: React.FC<PacketExplorerProps> = ({
  packets,
  selectedPacketNumber,
  onInspectPacket,
}) => {
  const [searchTerm, setSearchTerm] = useState('');
  const [protocolFilter, setProtocolFilter] = useState<string>('ALL');
  const [ipFilter, setIpFilter] = useState('');
  const [portFilter, setPortFilter] = useState('');
  const [tcpFlagFilter, setTcpFlagFilter] = useState<string>('ALL');
  const [currentPage, setCurrentPage] = useState(1);
  const pageSize = 50;

  const filteredPackets = useMemo(() => {
    return packets.filter((p) => {
      if (protocolFilter !== 'ALL' && p.protocol !== protocolFilter) {
        return false;
      }
      if (ipFilter) {
        const needle = ipFilter.toLowerCase().trim();
        const srcMatch = p.src.toLowerCase().includes(needle);
        const dstMatch = p.dst.toLowerCase().includes(needle);
        if (!srcMatch && !dstMatch) return false;
      }
      if (portFilter) {
        const portNum = parseInt(portFilter.trim(), 10);
        if (p.srcPort !== portNum && p.dstPort !== portNum) {
          return false;
        }
      }
      if (tcpFlagFilter !== 'ALL' && p.tcp) {
        if (tcpFlagFilter === 'SYN' && !p.tcp.flags.syn) return false;
        if (tcpFlagFilter === 'SYN-ACK' && (!p.tcp.flags.syn || !p.tcp.flags.ack)) return false;
        if (tcpFlagFilter === 'RST' && !p.tcp.flags.rst) return false;
        if (tcpFlagFilter === 'FIN' && !p.tcp.flags.fin) return false;
      }
      if (searchTerm) {
        const q = searchTerm.toLowerCase();
        const infoMatch = p.info.toLowerCase().includes(q);
        const srcMatch = p.src.toLowerCase().includes(q);
        const dstMatch = p.dst.toLowerCase().includes(q);
        const protoMatch = p.protocol.toLowerCase().includes(q);
        const pktNumMatch = p.packetNumber.toString() === q.replace('#', '');
        if (!infoMatch && !srcMatch && !dstMatch && !protoMatch && !pktNumMatch) return false;
      }
      return true;
    });
  }, [packets, protocolFilter, ipFilter, portFilter, tcpFlagFilter, searchTerm]);

  const totalPages = Math.ceil(filteredPackets.length / pageSize) || 1;
  const currentPackets = useMemo(() => {
    const start = (currentPage - 1) * pageSize;
    return filteredPackets.slice(start, start + pageSize);
  }, [filteredPackets, currentPage, pageSize]);

  const clearFilters = () => {
    setSearchTerm('');
    setProtocolFilter('ALL');
    setIpFilter('');
    setPortFilter('');
    setTcpFlagFilter('ALL');
    setCurrentPage(1);
  };

  const hasActiveFilters =
    searchTerm || protocolFilter !== 'ALL' || ipFilter || portFilter || tcpFlagFilter !== 'ALL';

  return (
    <div className="space-y-4">
      {/* Search & Filter Toolbar */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 shadow-xs space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="relative flex-1 min-w-[240px]">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => {
                setSearchTerm(e.target.value);
                setCurrentPage(1);
              }}
              placeholder="Search by packet #, IP, protocol info, domain..."
              className="w-full bg-slate-950 border border-slate-700 text-xs text-slate-200 pl-9 pr-8 py-2 rounded-lg focus:outline-hidden focus:border-cyan-500 placeholder:text-slate-500"
            />
            {searchTerm && (
              <button
                onClick={() => setSearchTerm('')}
                className="absolute right-2.5 top-2.5 text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          <button
            onClick={() => exportPacketsToCsv(filteredPackets)}
            disabled={filteredPackets.length === 0}
            className="flex items-center gap-1.5 px-3 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs font-medium rounded-lg transition-colors cursor-pointer disabled:opacity-50"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export CSV ({filteredPackets.length})</span>
          </button>
        </div>

        {/* Filter controls row */}
        <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-slate-800/80 text-xs">
          <div className="flex items-center gap-1.5 text-slate-400">
            <Filter className="w-3.5 h-3.5" />
            <span>Filters:</span>
          </div>

          <select
            value={protocolFilter}
            onChange={(e) => {
              setProtocolFilter(e.target.value);
              setCurrentPage(1);
            }}
            className="bg-slate-950 border border-slate-700 text-slate-200 px-2 py-1 rounded text-xs focus:outline-hidden"
            aria-label="Filter by protocol"
          >
            <option value="ALL">All Protocols</option>
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
            <option value="ICMP">ICMP</option>
            <option value="DNS">DNS</option>
            <option value="ARP">ARP</option>
            <option value="IPv4">IPv4</option>
          </select>

          <input
            type="text"
            value={ipFilter}
            onChange={(e) => {
              setIpFilter(e.target.value);
              setCurrentPage(1);
            }}
            placeholder="Filter IP..."
            className="w-28 bg-slate-950 border border-slate-700 text-slate-200 px-2 py-1 rounded text-xs focus:outline-hidden placeholder:text-slate-500"
          />

          <input
            type="number"
            value={portFilter}
            onChange={(e) => {
              setPortFilter(e.target.value);
              setCurrentPage(1);
            }}
            placeholder="Port..."
            className="w-20 bg-slate-950 border border-slate-700 text-slate-200 px-2 py-1 rounded text-xs focus:outline-hidden placeholder:text-slate-500"
          />

          <select
            value={tcpFlagFilter}
            onChange={(e) => {
              setTcpFlagFilter(e.target.value);
              setCurrentPage(1);
            }}
            className="bg-slate-950 border border-slate-700 text-slate-200 px-2 py-1 rounded text-xs focus:outline-hidden"
            aria-label="Filter by TCP flag"
          >
            <option value="ALL">All TCP Flags</option>
            <option value="SYN">SYN</option>
            <option value="SYN-ACK">SYN-ACK</option>
            <option value="RST">RST</option>
            <option value="FIN">FIN</option>
          </select>

          {hasActiveFilters && (
            <button
              onClick={clearFilters}
              className="text-cyan-400 hover:text-cyan-300 font-medium ml-auto flex items-center gap-1 cursor-pointer"
            >
              <X className="w-3 h-3" />
              <span>Reset Filters</span>
            </button>
          )}
        </div>
      </div>

      {/* Packet Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950 text-slate-400 border-b border-slate-800 select-none">
              <tr>
                <th className="py-2.5 px-3 w-16">No.</th>
                <th className="py-2.5 px-3 w-24">Time (ms)</th>
                <th className="py-2.5 px-3 w-40">Source</th>
                <th className="py-2.5 px-3 w-40">Destination</th>
                <th className="py-2.5 px-3 w-20">Protocol</th>
                <th className="py-2.5 px-3 w-16">Length</th>
                <th className="py-2.5 px-3">Information</th>
                <th className="py-2.5 px-3 w-16 text-center">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-slate-300">
              {currentPackets.map((p) => {
                const isSelected = selectedPacketNumber === p.packetNumber;
                const protoColor =
                  p.protocol === 'TCP'
                    ? 'text-emerald-400 bg-emerald-950/60 border-emerald-800'
                    : p.protocol === 'UDP'
                    ? 'text-purple-400 bg-purple-950/60 border-purple-800'
                    : p.protocol === 'DNS'
                    ? 'text-amber-400 bg-amber-950/60 border-amber-800'
                    : p.protocol === 'ICMP'
                    ? 'text-rose-400 bg-rose-950/60 border-rose-800'
                    : p.protocol === 'ARP'
                    ? 'text-blue-400 bg-blue-950/60 border-blue-800'
                    : 'text-slate-400 bg-slate-800 border-slate-700';

                return (
                  <tr
                    key={p.packetNumber}
                    onClick={() => onInspectPacket(p)}
                    className={`hover:bg-slate-800/60 cursor-pointer transition-colors ${
                      isSelected ? 'bg-cyan-950/40 border-l-2 border-l-cyan-400' : ''
                    }`}
                  >
                    <td className="py-2 px-3 text-slate-400 font-semibold">{p.packetNumber}</td>
                    <td className="py-2 px-3 text-slate-400">+{p.relativeTimeMs.toFixed(2)}</td>
                    <td className="py-2 px-3 text-cyan-300 truncate max-w-[150px]">
                      {p.src}
                      {p.srcPort ? `:${p.srcPort}` : ''}
                    </td>
                    <td className="py-2 px-3 text-indigo-300 truncate max-w-[150px]">
                      {p.dst}
                      {p.dstPort ? `:${p.dstPort}` : ''}
                    </td>
                    <td className="py-2 px-3">
                      <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold border ${protoColor}`}>
                        {p.protocol}
                      </span>
                    </td>
                    <td className="py-2 px-3 text-slate-400">{p.capturedLength}</td>
                    <td className="py-2 px-3 text-slate-200 truncate max-w-[340px]">
                      {p.info}
                    </td>
                    <td className="py-2 px-3 text-center">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          onInspectPacket(p);
                        }}
                        className="p-1 hover:bg-slate-700 text-slate-400 hover:text-cyan-300 rounded transition-colors cursor-pointer"
                        title="View Packet Dissection"
                        aria-label={`Inspect packet ${p.packetNumber}`}
                      >
                        <Eye className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                );
              })}

              {currentPackets.length === 0 && (
                <tr>
                  <td colSpan={8} className="py-10 text-center text-slate-500 italic">
                    {packets.length === 0
                      ? 'No packets loaded. Upload a PCAP or select a sample scenario above.'
                      : 'No packets match the active filter criteria.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {totalPages > 1 && (
          <div className="px-4 py-3 bg-slate-950 border-t border-slate-800 flex items-center justify-between text-xs text-slate-400">
            <div>
              Showing {(currentPage - 1) * pageSize + 1} to{' '}
              {Math.min(currentPage * pageSize, filteredPackets.length)} of {filteredPackets.length} packets
            </div>
            <div className="flex items-center gap-1.5">
              <button
                onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                disabled={currentPage === 1}
                className="p-1 rounded bg-slate-900 border border-slate-700 disabled:opacity-40 hover:bg-slate-800 transition-colors cursor-pointer"
                aria-label="Previous page"
              >
                <ChevronLeft className="w-4 h-4" />
              </button>
              <span className="font-mono text-slate-300">
                Page {currentPage} of {totalPages}
              </span>
              <button
                onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                disabled={currentPage === totalPages}
                className="p-1 rounded bg-slate-900 border border-slate-700 disabled:opacity-40 hover:bg-slate-800 transition-colors cursor-pointer"
                aria-label="Next page"
              >
                <ChevronRight className="w-4 h-4" />
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
