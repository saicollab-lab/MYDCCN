import React, { useState } from 'react';
import { TimelineEvent } from '../types/network';
import { Filter, Eye } from 'lucide-react';

interface InvestigationTimelineViewProps {
  timeline: TimelineEvent[];
  onSelectPacket: (pktNum: number) => void;
}

export const InvestigationTimelineView: React.FC<InvestigationTimelineViewProps> = ({
  timeline,
  onSelectPacket,
}) => {
  const [selectedCategory, setSelectedCategory] = useState<string>('ALL');
  const [endpointSearch, setEndpointSearch] = useState('');

  const filteredTimeline = timeline.filter((item) => {
    if (selectedCategory !== 'ALL' && item.category !== selectedCategory) return false;
    if (endpointSearch) {
      const q = endpointSearch.toLowerCase();
      const match = item.src.toLowerCase().includes(q) || item.dst.toLowerCase().includes(q);
      if (!match) return false;
    }
    return true;
  });

  return (
    <div className="space-y-5">
      {/* Filters Bar */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2 text-xs">
          <Filter className="w-3.5 h-3.5 text-slate-400" />
          <span className="text-slate-400">Event Category:</span>
          <select
            value={selectedCategory}
            onChange={(e) => setSelectedCategory(e.target.value)}
            className="bg-slate-950 border border-slate-700 text-slate-200 px-2.5 py-1 rounded-md text-xs focus:outline-hidden"
            aria-label="Filter timeline events by category"
          >
            <option value="ALL">All Categories ({timeline.length})</option>
            <option value="TCP Handshake">TCP Handshake</option>
            <option value="TCP Teardown / Reset">TCP Teardown / Reset</option>
            <option value="DNS">DNS</option>
            <option value="ICMP">ICMP</option>
            <option value="Retransmission">Retransmission</option>
            <option value="Anomaly">Anomaly</option>
          </select>
        </div>

        <input
          type="text"
          value={endpointSearch}
          onChange={(e) => setEndpointSearch(e.target.value)}
          placeholder="Filter by endpoint IP..."
          className="w-48 bg-slate-950 border border-slate-700 text-slate-200 px-2.5 py-1 rounded-md text-xs focus:outline-hidden placeholder:text-slate-500"
        />
      </div>

      {/* Chronological Timeline Track */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6">
        <div className="relative border-l-2 border-slate-800 ml-4 space-y-6">
          {filteredTimeline.map((item, idx) => {
            const isCritical = item.severity === 'Critical';
            const isWarning = item.severity === 'Warning';

            const dotColor = isCritical
              ? 'bg-rose-500 border-rose-900 shadow-rose-500/20'
              : isWarning
              ? 'bg-amber-500 border-amber-900 shadow-amber-500/20'
              : 'bg-cyan-500 border-cyan-900 shadow-cyan-500/20';

            return (
              <div key={item.id || idx} className="relative pl-6 group">
                <div
                  className={`absolute -left-[9px] top-1.5 w-4 h-4 rounded-full border-2 shadow-md transition-transform group-hover:scale-125 ${dotColor}`}
                ></div>

                <div
                  className={`border rounded-lg p-4 transition-colors ${
                    isCritical
                      ? 'bg-rose-950/20 border-rose-900/60'
                      : isWarning
                      ? 'bg-amber-950/20 border-amber-900/60'
                      : 'bg-slate-950/50 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 mb-1.5">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs font-bold text-cyan-400 bg-slate-900 px-2 py-0.5 rounded border border-slate-800">
                        {item.timeFormatted}
                      </span>
                      <span
                        className={`text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded ${
                          item.category === 'TCP Handshake'
                            ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                            : item.category === 'DNS'
                            ? 'bg-purple-950 text-purple-300 border border-purple-800'
                            : item.category === 'ICMP'
                            ? 'bg-rose-950 text-rose-300 border border-rose-800'
                            : 'bg-slate-800 text-slate-300'
                        }`}
                      >
                        {item.category}
                      </span>
                    </div>

                    <div className="flex items-center gap-1.5 font-mono text-xs text-slate-400">
                      <span>Packets:</span>
                      {item.associatedPacketNumbers.map((pkt) => (
                        <button
                          key={pkt}
                          onClick={() => onSelectPacket(pkt)}
                          className="px-1.5 py-0.5 bg-slate-800 hover:bg-cyan-900/60 text-cyan-300 rounded border border-slate-700 transition-colors cursor-pointer"
                        >
                          #{pkt}
                        </button>
                      ))}
                    </div>
                  </div>

                  <h4 className="text-sm font-bold text-slate-100">{item.title}</h4>
                  <p className="text-xs text-slate-300 mt-1 leading-relaxed">{item.description}</p>

                  <div className="mt-2.5 pt-2 border-t border-slate-800/80 flex items-center justify-between text-xs text-slate-400 font-mono">
                    <div className="flex items-center gap-1.5">
                      <span className="text-slate-500">Endpoints:</span>
                      <span className="text-slate-300">{item.src}</span>
                      <span className="text-slate-600">&rarr;</span>
                      <span className="text-slate-300">{item.dst}</span>
                    </div>

                    <button
                      onClick={() => onSelectPacket(item.packetNumber)}
                      className="text-cyan-400 hover:text-cyan-300 flex items-center gap-1 font-sans text-xs cursor-pointer"
                    >
                      <Eye className="w-3.5 h-3.5" />
                      <span>Inspect Packet #{item.packetNumber}</span>
                    </button>
                  </div>
                </div>
              </div>
            );
          })}

          {filteredTimeline.length === 0 && (
            <div className="text-xs text-slate-500 italic py-4">
              No timeline events recorded for this selection.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
