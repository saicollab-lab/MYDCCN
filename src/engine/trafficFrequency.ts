/**
 * MyDCCN - Traffic Frequency & Anomaly Analysis Engine
 * Calculates time-bucketed packet rates, volume trends, protocol distribution over time,
 * and statistical burst anomaly detection grounded in actual packet timestamps.
 */

import { DecodedPacket } from '../types/network';

export interface TrafficTimeBin {
  binIndex: number;
  startTimeMs: number;
  endTimeMs: number;
  timeLabel: string;
  packetCount: number;
  bytes: number;
  ratePerSec: number;
  tcpCount: number;
  udpCount: number;
  icmpCount: number;
  dnsCount: number;
  otherCount: number;
  isBurst: boolean;
  burstRatio?: number;
  packetNumbers: number[];
}

export interface TrafficFrequencyAnalysis {
  bins: TrafficTimeBin[];
  binSizeMs: number;
  observedSpanMs: number;
  hasZeroSpan: boolean;
  overallAverageRatePerSec: number;
  meanBinRatePerSec: number;
  stdDevRatePerSec: number;
  /** @deprecated Alias for overallAverageRatePerSec */
  meanRatePerSec: number;
  peakRatePerSec: number;
  burstThresholdRate: number;
  totalPackets: number;
  burstBinsCount: number;
  burstWindows: {
    binIndex: number;
    timeLabel: string;
    packetCount: number;
    ratePerSec: number;
    packetNumbers: number[];
    dominantProtocol: string;
  }[];
}

export function calculateTrafficFrequency(
  packets: DecodedPacket[],
  durationMs: number,
  targetBinCount = 30
): TrafficFrequencyAnalysis {
  if (packets.length === 0) {
    return {
      bins: [],
      binSizeMs: 1000,
      observedSpanMs: 0,
      hasZeroSpan: true,
      overallAverageRatePerSec: 0,
      meanBinRatePerSec: 0,
      stdDevRatePerSec: 0,
      meanRatePerSec: 0,
      peakRatePerSec: 0,
      burstThresholdRate: 0,
      totalPackets: 0,
      burstBinsCount: 0,
      burstWindows: [],
    };
  }

  // Actual observed interval from first to last packet
  const minRelativeMs = packets.reduce((min, p) => Math.min(min, p.relativeTimeMs), packets[0].relativeTimeMs);
  const maxRelativeMs = packets.reduce((max, p) => Math.max(max, p.relativeTimeMs), packets[0].relativeTimeMs);
  const computedSpanMs = Math.max(0, maxRelativeMs - minRelativeMs);
  const observedSpanMs = durationMs > 0 ? durationMs : computedSpanMs;
  const totalDurationSeconds = observedSpanMs / 1000;
  const hasZeroSpan = packets.length < 2 || !Number.isFinite(totalDurationSeconds) || totalDurationSeconds <= 0;

  // Rule 1: Standard Average Rate = totalPackets / totalDurationSeconds (0 if invalid/zero)
  const overallAverageRatePerSec = hasZeroSpan
    ? 0
    : Number((packets.length / totalDurationSeconds).toFixed(1));

  // Handle single-packet or zero-duration captures safely without fabricating a rate
  if (hasZeroSpan) {
    const totalBytes = packets.reduce((acc, p) => acc + p.capturedLength, 0);
    const singleBin: TrafficTimeBin = {
      binIndex: 0,
      startTimeMs: 0,
      endTimeMs: 0,
      timeLabel: '0.0s',
      packetCount: packets.length,
      bytes: totalBytes,
      ratePerSec: 0,
      tcpCount: packets.filter((p) => p.protocol === 'TCP').length,
      udpCount: packets.filter((p) => p.protocol === 'UDP').length,
      icmpCount: packets.filter((p) => p.protocol === 'ICMP').length,
      dnsCount: packets.filter((p) => p.protocol === 'DNS').length,
      otherCount: packets.filter((p) => !['TCP', 'UDP', 'ICMP', 'DNS'].includes(p.protocol)).length,
      isBurst: false,
      packetNumbers: packets.map((p) => p.packetNumber),
    };

    return {
      bins: [singleBin],
      binSizeMs: 0,
      observedSpanMs: 0,
      hasZeroSpan: true,
      overallAverageRatePerSec: 0,
      meanBinRatePerSec: 0,
      stdDevRatePerSec: 0,
      meanRatePerSec: 0,
      peakRatePerSec: 0,
      burstThresholdRate: 0,
      totalPackets: packets.length,
      burstBinsCount: 0,
      burstWindows: [],
    };
  }

  // Choose nominal bin width based on observed span, then partition [0, observedSpanMs]
  // into exact equal-width bins so that sum(binDurations) === observedSpanMs.
  // Because sum(binDurations) === totalDurationSeconds, mean(binRates) === overallAverageRate
  // and Math.max(...binRates) >= overallAverageRatePerSec is mathematically guaranteed.
  let nominalBinMs = 1000;
  if (observedSpanMs <= 50) {
    nominalBinMs = 5;
  } else if (observedSpanMs <= 200) {
    nominalBinMs = 25;
  } else if (observedSpanMs <= 2000) {
    nominalBinMs = 200;
  } else if (observedSpanMs <= 6000) {
    nominalBinMs = 500;
  } else if (observedSpanMs <= 30000) {
    nominalBinMs = 1000;
  } else {
    nominalBinMs = Math.max(1000, Math.ceil(observedSpanMs / targetBinCount / 500) * 500);
  }

  const numBins = Math.max(1, Math.min(targetBinCount, Math.round(observedSpanMs / nominalBinMs) || 1));
  const binSizeMs = Number((observedSpanMs / numBins).toFixed(3));
  const binDurationSeconds = binSizeMs / 1000;
  const bins: TrafficTimeBin[] = [];

  for (let i = 0; i < numBins; i++) {
    const start = i * binSizeMs;
    const end = (i + 1) * binSizeMs;
    bins.push({
      binIndex: i,
      startTimeMs: start,
      endTimeMs: end,
      timeLabel: formatTimeLabel(start / 1000, binSizeMs),
      packetCount: 0,
      bytes: 0,
      ratePerSec: 0,
      tcpCount: 0,
      udpCount: 0,
      icmpCount: 0,
      dnsCount: 0,
      otherCount: 0,
      isBurst: false,
      packetNumbers: [],
    });
  }

  // Populate packets into bins using actual relative timestamps
  packets.forEach((p) => {
    const offsetMs = Math.max(0, p.relativeTimeMs - minRelativeMs);
    const rawIndex = Math.floor(offsetMs / binSizeMs);
    const binIdx = Math.min(rawIndex, numBins - 1);
    const bin = bins[binIdx];
    if (bin) {
      bin.packetCount++;
      bin.bytes += p.capturedLength;
      bin.packetNumbers.push(p.packetNumber);

      if (p.protocol === 'TCP') bin.tcpCount++;
      else if (p.protocol === 'UDP') bin.udpCount++;
      else if (p.protocol === 'ICMP') bin.icmpCount++;
      else if (p.protocol === 'DNS') bin.dnsCount++;
      else bin.otherCount++;
    }
  });

  // Rule 2: Binned Rates = binPacketCount / binDurationInSeconds
  bins.forEach((b) => {
    b.ratePerSec = Number((b.packetCount / binDurationSeconds).toFixed(1));
  });

  // Rule 3: Peak Rate strictly = Math.max(...binRates)
  const rates = bins.map((b) => b.ratePerSec);
  const peakRate = rates.length > 0 ? Math.max(...rates) : 0;

  // Statistical anomaly detection across bins: mean and standard deviation
  const meanBinRate = rates.reduce((sum, r) => sum + r, 0) / rates.length;
  const variance = rates.reduce((sum, r) => sum + Math.pow(r - meanBinRate, 2), 0) / rates.length;
  const stdDev = Math.sqrt(variance);

  // Rule 4: Only evaluate burst anomalies if total capture duration > 0.5s AND total packets > 5
  const canDetectBursts =
    totalDurationSeconds > 0.5 &&
    packets.length > 5 &&
    bins.length >= 3 &&
    stdDev > 0.5;

  const burstThreshold = canDetectBursts
    ? Math.max(Number((meanBinRate + 1.6 * stdDev).toFixed(1)), 4)
    : 0;

  const burstWindows: TrafficFrequencyAnalysis['burstWindows'] = [];

  bins.forEach((b) => {
    if (
      canDetectBursts &&
      burstThreshold > 0 &&
      b.ratePerSec > burstThreshold &&
      b.packetCount >= 3
    ) {
      b.isBurst = true;
      b.burstRatio = meanBinRate > 0 ? Number((b.ratePerSec / meanBinRate).toFixed(1)) : 1;

      // Identify dominant protocol in burst
      let dominant = 'TCP';
      let maxP = b.tcpCount;
      if (b.udpCount > maxP) {
        dominant = 'UDP';
        maxP = b.udpCount;
      }
      if (b.dnsCount > maxP) {
        dominant = 'DNS';
        maxP = b.dnsCount;
      }
      if (b.icmpCount > maxP) {
        dominant = 'ICMP';
        maxP = b.icmpCount;
      }
      if (b.otherCount > maxP) {
        dominant = 'OTHER';
      }

      burstWindows.push({
        binIndex: b.binIndex,
        timeLabel: b.timeLabel,
        packetCount: b.packetCount,
        ratePerSec: b.ratePerSec,
        packetNumbers: b.packetNumbers,
        dominantProtocol: dominant,
      });
    }
  });

  return {
    bins,
    binSizeMs: Number(binSizeMs.toFixed(1)),
    observedSpanMs,
    hasZeroSpan: false,
    overallAverageRatePerSec,
    meanBinRatePerSec: Number(meanBinRate.toFixed(1)),
    stdDevRatePerSec: Number(stdDev.toFixed(1)),
    meanRatePerSec: overallAverageRatePerSec,
    peakRatePerSec: peakRate,
    burstThresholdRate: burstThreshold,
    totalPackets: packets.length,
    burstBinsCount: burstWindows.length,
    burstWindows,
  };
}

function formatTimeLabel(sec: number, binSizeMs: number): string {
  if (binSizeMs < 100) return `${(sec * 1000).toFixed(0)}ms`;
  if (sec < 60) return `${sec.toFixed(1)}s`;
  const m = Math.floor(sec / 60);
  const s = Math.floor(sec % 60);
  return `${m}m${s}s`;
}
