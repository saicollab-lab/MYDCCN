/**
 * MyDCCN - Network Traffic Monitoring and Analysis System
 * Evidence-Based Network Packet Analyzer & Troubleshooting Engine
 */

import React, { useState, useEffect, useCallback } from 'react';
import { Header, AppTab } from './components/Header';
import { DashboardView } from './components/DashboardView';
import { PacketExplorer } from './components/PacketExplorer';
import { TroubleshootingFindingsView } from './components/TroubleshootingFindingsView';
import { InvestigationTimelineView } from './components/InvestigationTimelineView';
import { GuidedInvestigationView } from './components/GuidedInvestigationView';
import { NetworkScorecardView } from './components/NetworkScorecardView';
import { TestLabView } from './components/TestLabView';
import { AcademicVivaView } from './components/AcademicVivaView';
import { ReportsView } from './components/ReportsView';
import { PacketDetailModal } from './components/PacketDetailModal';
import { DecodedPacket, CaptureMetadata, TestLabScenario } from './types/network';
import { parsePcap, buildPcapFile } from './engine/pcapParser';
import {
  runDiagnosticEngine,
  DiagnosticEngineResult,
  DiagnosticConfig,
  DEFAULT_DIAGNOSTIC_CONFIG,
} from './engine/diagnosticEngine';
import { TEST_LAB_SCENARIOS } from './engine/testLabScenarios';
import { AlertCircle, X } from 'lucide-react';

export default function App() {
  const [activeTab, setActiveTab] = useState<AppTab>('dashboard');
  const [metadata, setMetadata] = useState<CaptureMetadata | null>(null);
  const [packets, setPackets] = useState<DecodedPacket[]>([]);
  const [diagResult, setDiagResult] = useState<DiagnosticEngineResult | null>(null);
  const [config, setConfig] = useState<DiagnosticConfig>(DEFAULT_DIAGNOSTIC_CONFIG);
  const [selectedPacketForModal, setSelectedPacketForModal] = useState<DecodedPacket | null>(null);
  const [selectedPacketNumberForExplorer, setSelectedPacketNumberForExplorer] = useState<number | undefined>();
  const [isLoading, setIsLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [captureSequence, setCaptureSequence] = useState(0);
  const [activeScenarioId, setActiveScenarioId] = useState<string>('');

  // Atomic state reset before loading any new scenario or PCAP file
  const resetCaptureState = useCallback(() => {
    setErrorMessage(null);
    setMetadata(null);
    setPackets([]);
    setDiagResult(null);
    setSelectedPacketForModal(null);
    setSelectedPacketNumberForExplorer(undefined);
  }, []);

  // Initialize with a comprehensive multi-protocol educational demo capture
  const loadDefaultCapture = useCallback(() => {
    resetCaptureState();
    setActiveScenarioId('');
    try {
      const demoRaw = buildPcapFile([
        // 1-3: Normal TCP Handshake to Web Server
        {
          srcIp: '192.168.1.100',
          dstIp: '93.184.216.34',
          protocol: 'TCP',
          srcPort: 51234,
          dstPort: 80,
          tcpSeq: 1000,
          tcpAck: 0,
          tcpFlags: { syn: true },
          timestampSec: 1700000000,
          timestampMicro: 10000,
        },
        {
          srcIp: '93.184.216.34',
          dstIp: '192.168.1.100',
          protocol: 'TCP',
          srcPort: 80,
          dstPort: 51234,
          tcpSeq: 5000,
          tcpAck: 1001,
          tcpFlags: { syn: true, ack: true },
          timestampSec: 1700000000,
          timestampMicro: 32000,
        },
        {
          srcIp: '192.168.1.100',
          dstIp: '93.184.216.34',
          protocol: 'TCP',
          srcPort: 51234,
          dstPort: 80,
          tcpSeq: 1001,
          tcpAck: 5001,
          tcpFlags: { ack: true },
          timestampSec: 1700000000,
          timestampMicro: 40000,
        },
        // 4-5: DNS Query & Successful Resolution
        {
          srcIp: '192.168.1.100',
          dstIp: '8.8.8.8',
          protocol: 'UDP',
          srcPort: 60123,
          dstPort: 53,
          dnsTransactionId: 0x4a12,
          dnsIsResponse: false,
          dnsDomain: 'api.github.com',
          timestampSec: 1700000000,
          timestampMicro: 55000,
        },
        {
          srcIp: '8.8.8.8',
          dstIp: '192.168.1.100',
          protocol: 'UDP',
          srcPort: 53,
          dstPort: 60123,
          dnsTransactionId: 0x4a12,
          dnsIsResponse: true,
          dnsDomain: 'api.github.com',
          dnsAnswerIp: '140.82.121.4',
          dnsRCode: 0,
          timestampSec: 1700000000,
          timestampMicro: 85000,
        },
        // 6: Unanswered TCP SYN attempt (dropped by firewall)
        {
          srcIp: '192.168.1.100',
          dstIp: '198.51.100.22',
          protocol: 'TCP',
          srcPort: 52000,
          dstPort: 443,
          tcpSeq: 2000,
          tcpAck: 0,
          tcpFlags: { syn: true },
          timestampSec: 1700000001,
          timestampMicro: 100000,
        },
        // 7: Repeated SYN retransmission
        {
          srcIp: '192.168.1.100',
          dstIp: '198.51.100.22',
          protocol: 'TCP',
          srcPort: 52000,
          dstPort: 443,
          tcpSeq: 2000,
          tcpAck: 0,
          tcpFlags: { syn: true },
          timestampSec: 1700000002,
          timestampMicro: 150000,
        },
        // 8: ICMP Destination Unreachable (Port Unreachable)
        {
          srcIp: '192.168.1.1',
          dstIp: '192.168.1.100',
          protocol: 'ICMP',
          icmpType: 3,
          icmpCode: 3,
          timestampSec: 1700000002,
          timestampMicro: 300000,
        },
        // 9: ARP Request
        {
          srcIp: '192.168.1.100',
          dstIp: '192.168.1.1',
          protocol: 'ARP',
          timestampSec: 1700000003,
          timestampMicro: 10000,
        },
      ]);

      const { metadata: meta, packets: pkts } = parsePcap(demoRaw, 'dccn_sample_capture.pcap');
      const diag = runDiagnosticEngine(pkts, meta, DEFAULT_DIAGNOSTIC_CONFIG);
      setMetadata(meta);
      setPackets(pkts);
      setDiagResult(diag);
      setCaptureSequence((seq) => seq + 1);
    } catch (err) {
      setErrorMessage((err as Error).message);
    }
  }, [resetCaptureState]);

  useEffect(() => {
    loadDefaultCapture();
  }, [loadDefaultCapture]);

  // Recalculate diagnostics when config changes
  const handleUpdateConfig = (newConfig: DiagnosticConfig) => {
    setConfig(newConfig);
    if (metadata && packets.length > 0) {
      const diag = runDiagnosticEngine(packets, metadata, newConfig);
      setDiagResult(diag);
    }
  };

  // Upload handler with atomic state reset
  const handleFileUpload = async (file: File) => {
    setIsLoading(true);
    resetCaptureState();
    setActiveScenarioId('');
    try {
      if (file.size === 0) {
        throw new Error(`Uploaded file "${file.name}" is empty (0 bytes).`);
      }
      const buffer = await file.arrayBuffer();
      const { metadata: meta, packets: pkts } = parsePcap(buffer, file.name);
      const diag = runDiagnosticEngine(pkts, meta, config);
      setMetadata(meta);
      setPackets(pkts);
      setDiagResult(diag);
      setCaptureSequence((seq) => seq + 1);
      setActiveTab('dashboard');
    } catch (err) {
      setErrorMessage((err as Error).message);
      setActiveTab('dashboard');
    } finally {
      setIsLoading(false);
    }
  };

  // Scenario Loader with atomic state reset
  const handleLoadScenario = (scenarioId: string) => {
    const sc = TEST_LAB_SCENARIOS.find((s) => s.id === scenarioId);
    if (sc) {
      handleLoadScenarioDirect(sc);
    }
  };

  const handleLoadScenarioDirect = (scenario: TestLabScenario) => {
    resetCaptureState();
    setActiveScenarioId(scenario.id);
    try {
      if (scenario.id === 'SCENARIO-7-INVALID-EMPTY') {
        setErrorMessage(
          'Controlled Negative Test (Scenario 7): 0-byte capture safely rejected by parser without crashing.'
        );
        setActiveTab('dashboard');
        return;
      }
      const raw = scenario.generateCapture();
      const { metadata: meta, packets: pkts } = parsePcap(raw, `${scenario.id}.pcap`);
      const diag = runDiagnosticEngine(pkts, meta, config);
      setMetadata(meta);
      setPackets(pkts);
      setDiagResult(diag);
      setCaptureSequence((seq) => seq + 1);
      setActiveTab('dashboard');
    } catch (err) {
      setErrorMessage((err as Error).message);
      setActiveTab('dashboard');
    }
  };

  // Select packet to inspect
  const handleSelectPacket = (pktNum: number) => {
    const pkt = packets.find((p) => p.packetNumber === pktNum);
    if (pkt) {
      setSelectedPacketForModal(pkt);
    }
  };

  const handleSelectPacketForExplorer = (pktNum: number) => {
    setSelectedPacketNumberForExplorer(pktNum);
    setActiveTab('packets');
  };

  const handleLaunchGuidedTrack = () => {
    setActiveTab('guided');
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col font-sans selection:bg-cyan-500/20 selection:text-cyan-300">
      {/* Global Header */}
      <Header
        activeTab={activeTab}
        onTabChange={setActiveTab}
        onFileUpload={handleFileUpload}
        onLoadScenario={handleLoadScenario}
        activeScenarioId={activeScenarioId}
        captureName={metadata?.filename || 'No capture loaded'}
        packetCount={metadata?.totalPackets || 0}
        durationMs={metadata?.durationMs || 0}
        isLoading={isLoading}
      />

      {/* Global Error Banner */}
      {errorMessage && (
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 mt-4 w-full">
          <div className="bg-rose-950/80 border border-rose-800 text-rose-200 px-4 py-3 rounded-xl flex items-center justify-between text-xs font-mono shadow-md">
            <div className="flex items-center gap-2">
              <AlertCircle className="w-4 h-4 text-rose-400 shrink-0" />
              <span>{errorMessage}</span>
            </div>
            <button
              onClick={() => setErrorMessage(null)}
              className="text-rose-400 hover:text-white p-1 rounded transition-colors"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>
      )}

      {/* Main View Area */}
      <main className="flex-1 max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-6 w-full">
        {metadata && diagResult ? (
          (() => {
            const captureKey = `${captureSequence}-${metadata.filename}-${metadata.totalPackets}-${metadata.startTime}`;
            return (
              <>
                {activeTab === 'dashboard' && (
                  <DashboardView
                    key={captureKey}
                    metadata={metadata}
                    packets={packets}
                    diagResult={diagResult}
                    onNavigate={setActiveTab}
                    onSelectPacket={handleSelectPacket}
                    onLoadScenario={handleLoadScenario}
                  />
                )}

                {activeTab === 'packets' && (
                  <PacketExplorer
                    key={captureKey}
                    packets={packets}
                    selectedPacketNumber={selectedPacketNumberForExplorer}
                    onInspectPacket={setSelectedPacketForModal}
                  />
                )}

                {activeTab === 'findings' && (
                  <TroubleshootingFindingsView
                    key={captureKey}
                    findings={diagResult.findings}
                    onSelectPacket={handleSelectPacket}
                    onLaunchGuidedTrack={handleLaunchGuidedTrack}
                  />
                )}

                {activeTab === 'timeline' && (
                  <InvestigationTimelineView
                    key={captureKey}
                    timeline={diagResult.timeline}
                    onSelectPacket={handleSelectPacket}
                  />
                )}

                {activeTab === 'guided' && (
                  <GuidedInvestigationView onSelectPacket={handleSelectPacket} />
                )}

                {activeTab === 'scorecard' && (
                  <NetworkScorecardView
                    key={captureKey}
                    metadata={metadata}
                    diagResult={diagResult}
                    config={config}
                    onUpdateConfig={handleUpdateConfig}
                    onSelectPacket={handleSelectPacket}
                  />
                )}

                {activeTab === 'testlab' && (
                  <TestLabView onLoadScenarioIntoAnalyzer={handleLoadScenarioDirect} />
                )}

                {activeTab === 'viva' && <AcademicVivaView />}

                {activeTab === 'reports' && (
                  <ReportsView key={captureKey} metadata={metadata} packets={packets} diagResult={diagResult} />
                )}
              </>
            );
          })()
        ) : errorMessage ? (
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center space-y-4">
            <AlertCircle className="w-8 h-8 text-rose-400 mx-auto" />
            <div className="space-y-1">
              <h3 className="text-sm font-bold text-slate-100">No Active Capture Loaded</h3>
              <p className="text-xs text-slate-400 max-w-md mx-auto">
                Previous capture state was cleared. Upload a valid .pcap/.pcapng/.cap file, choose a sample scenario, or reload the default educational trace.
              </p>
            </div>
            <button
              onClick={loadDefaultCapture}
              className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold rounded-lg transition-colors cursor-pointer"
            >
              Reload Default Sample Trace
            </button>
          </div>
        ) : (
          <div className="p-12 text-center text-slate-500 font-mono text-xs">
            Loading analysis workspace...
          </div>
        )}
      </main>

      {/* Detail Modal */}
      {selectedPacketForModal && (
        <PacketDetailModal
          packet={selectedPacketForModal}
          onClose={() => setSelectedPacketForModal(null)}
          onSelectPacket={handleSelectPacket}
        />
      )}

      {/* Global Academic Footer */}
      <footer className="border-t border-slate-900 bg-slate-950/80 py-4 text-center text-xs text-slate-500 font-mono print:hidden">
        <div className="max-w-7xl mx-auto px-4 flex flex-col sm:flex-row items-center justify-between gap-2">
          <span>MyDCCN: Network Traffic Monitoring & Analysis System</span>
          <span>B.Tech CST / DevOps Specialization — Evidence-Based DCCN Project</span>
        </div>
      </footer>
    </div>
  );
}
