/**
 * MyDCCN - Packet Frequency Over Time Component
 * Interactive Recharts visualization:
 * - Linear LineChart for continuous rate (Packets/Sec) & Volume (KB)
 * - BarChart for discrete packet counts per time bin (Packets/Bin)
 * - Highlights statistical burst anomalies strictly exceeding threshold
 */

import React, { useState, useMemo } from 'react';
import {
  ResponsiveContainer,
  LineChart,
  Line,
  BarChart,
  Bar,
  Cell,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
} from 'recharts';
import { DecodedPacket } from '../types/network';
import {
  calculateTrafficFrequency,
  TrafficFrequencyAnalysis,
} from '../engine/trafficFrequency';
import {
  TrendingUp,
  AlertTriangle,
  Activity,
  Clock,
  Sparkles,
  Info,
} from 'lucide-react';

interface PacketFrequencyChartProps {
  packets: DecodedPacket[];
  durationMs: number;
  analysis?: TrafficFrequencyAnalysis;
  onSelectPacket?: (pktNum: number) => void;
}

type MetricMode = 'rate' | 'count' | 'bytes';

export const PacketFrequencyChart: React.FC<PacketFrequencyChartProps> = ({
  packets,
  durationMs,
  analysis: providedAnalysis,
  onSelectPacket,
}) => {
  const [metricMode, setMetricMode] = useState<MetricMode>('rate');

  const analysis = useMemo(() => {
    return providedAnalysis ?? calculateTrafficFrequency(packets, durationMs);
  }, [providedAnalysis, packets, durationMs]);

  const {
    bins,
    binSizeMs,
    observedSpanMs,
    hasZeroSpan,
    overallAverageRatePerSec,
    meanBinRatePerSec,
    peakRatePerSec,
    burstThresholdRate,
    burstWindows,
  } = analysis;

  // Format chart data for Recharts
  const chartData = useMemo(() => {
    return bins.map((bin) => ({
      time: bin.timeLabel,
      rate: bin.ratePerSec,
      count: bin.packetCount,
      kb: Number((bin.bytes / 1024).toFixed(2)),
      isBurst: bin.isBurst,
      burstRatio: bin.burstRatio,
      tcp: bin.tcpCount,
      udp: bin.udpCount,
      icmp: bin.icmpCount,
      dns: bin.dnsCount,
      other: bin.otherCount,
      packetNumbers: bin.packetNumbers,
      binIndex: bin.binIndex,
    }));
  }, [bins]);

  // Custom Dot for Line to highlight burst anomalies
  const renderCustomDot = (props: any) => {
    const { cx, cy, payload } = props;
    if (cx === undefined || cy === undefined) return <g key={`empty-${payload?.binIndex}`} />;
    if (!payload.isBurst) {
      return (
        <circle
          key={`dot-${payload.binIndex}`}
          cx={cx}
          cy={cy}
          r={3}
          fill="#06b6d4"
          opacity={0.75}
        />
      );
    }

    return (
      <g key={`burst-dot-${payload.binIndex}`} className="cursor-pointer">
        <circle
          cx={cx}
          cy={cy}
          r={8}
          fill="#f43f5e"
          fillOpacity={0.25}
          className="animate-ping"
        />
        <circle
          cx={cx}
          cy={cy}
          r={5}
          fill="#f43f5e"
          stroke="#ffe4e6"
          strokeWidth={2}
        />
      </g>
    );
  };

  const activeDataKey = metricMode === 'rate' ? 'rate' : metricMode === 'count' ? 'count' : 'kb';
  const yAxisLabel =
    metricMode === 'rate'
      ? 'Rate (pkts/s)'
      : metricMode === 'count'
      ? 'Packets'
      : 'Volume (KB)';

  const handleChartClick = (e: any) => {
    if (e?.activePayload?.[0]?.payload?.packetNumbers?.[0] && onSelectPacket) {
      onSelectPacket(e.activePayload[0].payload.packetNumbers[0]);
    }
  };

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm space-y-4">
      {/* Chart Top Header & Metric View Selector */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-3">
        <div>
          <div className="flex items-center gap-2 flex-wrap">
            <TrendingUp className="w-4 h-4 text-cyan-400" />
            <h3 className="text-sm font-bold text-slate-100">
              Packet Frequency &amp; Anomaly Timeline
            </h3>
            {burstWindows.length > 0 && (
              <span className="flex items-center gap-1 text-[11px] font-bold px-2 py-0.5 rounded bg-rose-950/70 border border-rose-800 text-rose-300">
                <AlertTriangle className="w-3 h-3 text-rose-400" />
                <span>
                  {burstWindows.length} Burst{burstWindows.length > 1 ? 's' : ''} Detected
                </span>
              </span>
            )}
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            {hasZeroSpan
              ? 'Single-timestamp or empty capture — arrival rate requires at least 2 packets across a non-zero time span.'
              : `Observed span: ${(observedSpanMs / 1000).toFixed(3)}s across ${bins.length} time bins (${binSizeMs}ms/bin).`}
          </p>
        </div>

        {/* View Toggle */}
        <div className="flex bg-slate-950 p-1 rounded-lg border border-slate-800 text-xs self-start sm:self-auto">
          <button
            onClick={() => setMetricMode('rate')}
            className={`px-2.5 py-1 rounded font-medium transition-colors cursor-pointer ${
              metricMode === 'rate'
                ? 'bg-cyan-600 text-white shadow-xs'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Packets / Sec
          </button>
          <button
            onClick={() => setMetricMode('count')}
            className={`px-2.5 py-1 rounded font-medium transition-colors cursor-pointer ${
              metricMode === 'count'
                ? 'bg-cyan-600 text-white shadow-xs'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Packets / Bin
          </button>
          <button
            onClick={() => setMetricMode('bytes')}
            className={`px-2.5 py-1 rounded font-medium transition-colors cursor-pointer ${
              metricMode === 'bytes'
                ? 'bg-cyan-600 text-white shadow-xs'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Volume (KB)
          </button>
        </div>
      </div>

      {/* Summary KPI Row */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-2.5 text-xs font-mono">
        <div className="bg-slate-950/80 p-2.5 rounded-lg border border-slate-800 flex items-center justify-between">
          <div className="space-y-0.5">
            <span className="text-slate-500 text-[10px] uppercase tracking-wider block">
              Average Rate
            </span>
            {hasZeroSpan ? (
              <span className="text-slate-400 font-bold text-sm">
                N/A <span className="text-[10px] text-slate-500">(0s span)</span>
              </span>
            ) : (
              <span className="text-slate-200 font-bold text-sm">
                {overallAverageRatePerSec}{' '}
                <span className="text-[10px] text-slate-400">pkts/s</span>
              </span>
            )}
          </div>
          <Activity className="w-4 h-4 text-cyan-400 opacity-60" />
        </div>

        <div className="bg-slate-950/80 p-2.5 rounded-lg border border-slate-800 flex items-center justify-between">
          <div className="space-y-0.5">
            <span className="text-slate-500 text-[10px] uppercase tracking-wider block">
              Peak Bin Rate
            </span>
            {hasZeroSpan ? (
              <span className="text-slate-400 font-bold text-sm">
                N/A <span className="text-[10px] text-slate-500">(0s span)</span>
              </span>
            ) : (
              <span className="text-cyan-300 font-bold text-sm">
                {peakRatePerSec}{' '}
                <span className="text-[10px] text-slate-400">pkts/s</span>
              </span>
            )}
          </div>
          <TrendingUp className="w-4 h-4 text-emerald-400 opacity-60" />
        </div>

        <div className="bg-slate-950/80 p-2.5 rounded-lg border border-slate-800 flex items-center justify-between">
          <div className="space-y-0.5">
            <span className="text-slate-500 text-[10px] uppercase tracking-wider block">
              Burst Threshold
            </span>
            {burstThresholdRate > 0 ? (
              <span className="text-rose-400 font-bold text-sm">
                {burstThresholdRate}{' '}
                <span className="text-[10px] text-slate-400">pkts/s</span>
              </span>
            ) : (
              <span className="text-slate-400 font-bold text-sm">
                None <span className="text-[10px] text-slate-500">(Baseline)</span>
              </span>
            )}
          </div>
          <AlertTriangle
            className={`w-4 h-4 ${
              burstWindows.length > 0 ? 'text-rose-400 opacity-80' : 'text-slate-600'
            }`}
          />
        </div>

        <div className="bg-slate-950/80 p-2.5 rounded-lg border border-slate-800 flex items-center justify-between">
          <div className="space-y-0.5">
            <span className="text-slate-500 text-[10px] uppercase tracking-wider block">
              Bin Resolution
            </span>
            <span className="text-slate-300 font-bold text-sm">
              {hasZeroSpan ? 'Single' : binSizeMs}{' '}
              <span className="text-[10px] text-slate-400">
                {hasZeroSpan ? 'event' : 'ms/bin'}
              </span>
            </span>
          </div>
          <Clock className="w-4 h-4 text-indigo-400 opacity-60" />
        </div>
      </div>

      {/* Main Recharts Visualization */}
      <div className="w-full h-64 select-none">
        {packets.length === 0 ? (
          <div className="h-full flex flex-col items-center justify-center text-slate-500 text-xs bg-slate-950/50 rounded-lg border border-slate-800/80 p-4 text-center">
            <Info className="w-5 h-5 text-slate-600 mb-2" />
            <span>No packets in capture buffer. Upload a PCAP/PCAPNG file or load a scenario to chart traffic.</span>
          </div>
        ) : hasZeroSpan && metricMode === 'rate' ? (
          <div className="h-full flex flex-col items-center justify-center text-slate-400 text-xs bg-slate-950/50 rounded-lg border border-slate-800/80 p-4 text-center space-y-1.5">
            <Info className="w-5 h-5 text-cyan-500/80" />
            <span className="font-semibold text-slate-200">
              {packets.length} packet observed at t = 0.0s (0.000s span)
            </span>
            <span className="text-slate-500 max-w-md">
              Arrival rate (pkts/s) cannot be computed from a single timestamp. Switch to &quot;Packets / Bin&quot; or &quot;Volume (KB)&quot; to inspect discrete counts.
            </span>
          </div>
        ) : metricMode === 'count' ? (
          <ResponsiveContainer width="100%" height="100%">
            <BarChart
              data={chartData}
              margin={{ top: 10, right: 20, left: -10, bottom: 0 }}
              onClick={handleChartClick}
            >
              <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" vertical={false} />
              <XAxis
                dataKey="time"
                stroke="#64748b"
                fontSize={10}
                tickLine={false}
                axisLine={{ stroke: '#334155' }}
              />
              <YAxis
                stroke="#64748b"
                fontSize={10}
                tickLine={false}
                axisLine={{ stroke: '#334155' }}
                allowDecimals={false}
                label={{
                  value: yAxisLabel,
                  angle: -90,
                  position: 'insideLeft',
                  fill: '#64748b',
                  fontSize: 10,
                  offset: 15,
                }}
              />
              <Tooltip content={<CustomTooltip />} cursor={{ fill: 'rgba(6, 182, 212, 0.08)' }} />
              <Bar dataKey="count" radius={[4, 4, 0, 0]} isAnimationActive={false}>
                {chartData.map((entry) => (
                  <Cell
                    key={`bar-${entry.binIndex}`}
                    fill={entry.isBurst ? '#f43f5e' : '#06b6d4'}
                    className="cursor-pointer"
                  />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        ) : (
          <ResponsiveContainer width="100%" height="100%">
            <LineChart
              data={chartData}
              margin={{ top: 20, right: 24, left: -10, bottom: 4 }}
              onClick={handleChartClick}
            >
              <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" vertical={false} />
              <XAxis
                dataKey="time"
                stroke="#64748b"
                fontSize={10}
                tickLine={false}
                axisLine={{ stroke: '#334155' }}
              />
              <YAxis
                stroke="#64748b"
                fontSize={10}
                tickLine={false}
                axisLine={{ stroke: '#334155' }}
                allowDecimals={metricMode === 'bytes'}
                label={{
                  value: yAxisLabel,
                  angle: -90,
                  position: 'insideLeft',
                  fill: '#64748b',
                  fontSize: 10,
                  offset: 15,
                }}
              />
              <Tooltip content={<CustomTooltip />} />

              {/* Baseline Mean Rate Line */}
              {metricMode === 'rate' && meanBinRatePerSec > 0 && (
                <ReferenceLine
                  y={meanBinRatePerSec}
                  stroke="#64748b"
                  strokeDasharray="4 4"
                  label={{
                    value: `Bin Avg (${meanBinRatePerSec})`,
                    fill: '#94a3b8',
                    fontSize: 10,
                    position: 'insideBottomRight',
                    dy: 12,
                  }}
                />
              )}

              {/* Statistical Burst Anomaly Threshold Line */}
              {metricMode === 'rate' && burstThresholdRate > 0 && (
                <ReferenceLine
                  y={burstThresholdRate}
                  stroke="#f43f5e"
                  strokeDasharray="3 3"
                  strokeOpacity={0.85}
                  label={{
                    value: `Burst Threshold (${burstThresholdRate})`,
                    fill: '#f43f5e',
                    fontSize: 10,
                    position: 'insideTopRight',
                    dy: -6,
                  }}
                />
              )}

              <Line
                type="linear"
                dataKey={activeDataKey}
                stroke="#06b6d4"
                strokeWidth={2}
                dot={renderCustomDot}
                activeDot={{ r: 6, fill: '#38bdf8', stroke: '#0369a1', strokeWidth: 2 }}
                isAnimationActive={false}
              />
            </LineChart>
          </ResponsiveContainer>
        )}
      </div>

      {/* Detected Traffic Bursts Panel */}
      {burstWindows.length > 0 && (
        <div className="bg-slate-950/70 border border-rose-900/40 rounded-lg p-3 text-xs">
          <div className="flex items-center gap-1.5 font-bold text-rose-300 mb-2">
            <Sparkles className="w-3.5 h-3.5 text-rose-400" />
            <span>Identified Traffic Burst Windows (Click to Inspect)</span>
          </div>

          <div className="flex flex-wrap gap-2">
            {burstWindows.map((bw) => (
              <div
                key={bw.binIndex}
                className="bg-slate-900 border border-slate-800 hover:border-rose-700/80 p-2 rounded-md font-mono flex items-center gap-2.5 transition-colors"
              >
                <div className="text-left">
                  <span className="text-slate-400 block text-[10px]">Time {bw.timeLabel}</span>
                  <span className="text-rose-400 font-bold">{bw.ratePerSec} pkts/s</span>
                  <span className="text-slate-500 text-[10px] ml-1">
                    ({bw.packetCount} pkts, {bw.dominantProtocol})
                  </span>
                </div>

                {onSelectPacket && bw.packetNumbers.length > 0 && (
                  <button
                    onClick={() => onSelectPacket(bw.packetNumbers[0])}
                    className="px-2 py-1 bg-rose-950 hover:bg-rose-900 text-rose-300 rounded text-[10px] font-semibold border border-rose-800 transition-colors cursor-pointer"
                    title={`Inspect packet #${bw.packetNumbers[0]}`}
                  >
                    Packet #{bw.packetNumbers[0]}
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};

interface CustomTooltipProps {
  active?: boolean;
  payload?: any[];
  label?: string;
}

const CustomTooltip: React.FC<CustomTooltipProps> = ({ active, payload, label }) => {
  if (!active || !payload || !payload.length) return null;
  const data = payload[0].payload;

  return (
    <div className="bg-slate-950/95 border border-slate-700 p-3 rounded-lg shadow-xl text-xs font-mono text-slate-200 z-50 min-w-[200px]">
      <div className="flex items-center justify-between border-b border-slate-800 pb-1.5 mb-2 font-bold text-cyan-300">
        <span>Time: {label}</span>
        {data.isBurst && (
          <span className="px-1.5 py-0.5 bg-rose-950 text-rose-300 rounded text-[10px] border border-rose-800 font-sans font-bold">
            Traffic Burst
          </span>
        )}
      </div>

      <div className="space-y-1">
        <div className="flex justify-between">
          <span className="text-slate-400">Packet Rate:</span>
          <span className="text-cyan-300 font-bold">{data.rate} pkts/s</span>
        </div>
        <div className="flex justify-between">
          <span className="text-slate-400">Packets in Window:</span>
          <span className="text-slate-100 font-bold">{data.count}</span>
        </div>
        <div className="flex justify-between">
          <span className="text-slate-400">Volume:</span>
          <span className="text-slate-200">{data.kb} KB</span>
        </div>

        {/* Protocol Breakdown in this bin */}
        <div className="pt-1.5 mt-1 border-t border-slate-800/80 text-[10px] text-slate-400 space-y-0.5">
          <div className="text-[10px] font-bold text-slate-500 uppercase tracking-wider mb-0.5">
            Protocols:
          </div>
          {data.tcp > 0 && <div className="text-emerald-400">TCP: {data.tcp} pkts</div>}
          {data.udp > 0 && <div className="text-purple-400">UDP: {data.udp} pkts</div>}
          {data.dns > 0 && <div className="text-amber-400">DNS: {data.dns} pkts</div>}
          {data.icmp > 0 && <div className="text-rose-400">ICMP: {data.icmp} pkts</div>}
          {data.other > 0 && <div className="text-slate-400">Other: {data.other} pkts</div>}
        </div>

        {data.packetNumbers?.length > 0 && (
          <div className="pt-1 mt-1 border-t border-slate-800/80 text-[10px] text-slate-500">
            Packets: {data.packetNumbers.slice(0, 4).map((p: number) => `#${p}`).join(', ')}
            {data.packetNumbers.length > 4 ? ` +${data.packetNumbers.length - 4} more` : ''}
          </div>
        )}
      </div>
    </div>
  );
};
