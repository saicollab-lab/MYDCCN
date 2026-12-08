import React, { useRef } from 'react';
import {
  Upload,
  Activity,
  Search,
  AlertTriangle,
  Clock,
  HelpCircle,
  FileText,
  FlaskConical,
  BookOpen,
  Sliders,
} from 'lucide-react';
import { TEST_LAB_SCENARIOS } from '../engine/testLabScenarios';

export type AppTab =
  | 'dashboard'
  | 'packets'
  | 'findings'
  | 'timeline'
  | 'guided'
  | 'scorecard'
  | 'testlab'
  | 'viva'
  | 'reports';

interface HeaderProps {
  activeTab: AppTab;
  onTabChange: (tab: AppTab) => void;
  onFileUpload: (file: File) => void;
  onLoadScenario: (scenarioId: string) => void;
  activeScenarioId: string;
  captureName: string;
  packetCount: number;
  durationMs: number;
  isLoading: boolean;
}

export const Header: React.FC<HeaderProps> = ({
  activeTab,
  onTabChange,
  onFileUpload,
  onLoadScenario,
  activeScenarioId,
  captureName,
  packetCount,
  durationMs,
  isLoading,
}) => {
  const fileInputRef = useRef<HTMLInputElement>(null);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      onFileUpload(e.target.files[0]);
      e.target.value = '';
    }
  };

  const navItems: { id: AppTab; label: string; icon: React.ReactNode }[] = [
    { id: 'dashboard', label: 'Dashboard', icon: <Activity className="w-4 h-4" /> },
    { id: 'packets', label: 'Packet Explorer', icon: <Search className="w-4 h-4" /> },
    { id: 'findings', label: 'Troubleshooting Findings', icon: <AlertTriangle className="w-4 h-4" /> },
    { id: 'timeline', label: 'Investigation Timeline', icon: <Clock className="w-4 h-4" /> },
    { id: 'guided', label: 'Guided Mode', icon: <HelpCircle className="w-4 h-4" /> },
    { id: 'scorecard', label: 'Scorecard & Alerts', icon: <Sliders className="w-4 h-4" /> },
    { id: 'testlab', label: 'Controlled Test Lab', icon: <FlaskConical className="w-4 h-4" /> },
    { id: 'viva', label: 'Methodology & Viva', icon: <BookOpen className="w-4 h-4" /> },
    { id: 'reports', label: 'Reports', icon: <FileText className="w-4 h-4" /> },
  ];

  return (
    <header className="bg-slate-900 border-b border-slate-800 sticky top-0 z-40 shadow-md print:hidden">
      {/* Top Banner */}
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-3.5 flex flex-wrap items-center justify-between gap-4">
        {/* Project Branding */}
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-gradient-to-br from-cyan-500 to-blue-600 flex items-center justify-center shadow-lg shadow-cyan-500/20 text-white font-black text-lg">
            M
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-lg font-bold text-slate-100 tracking-tight">
                MyDCCN
              </h1>
              <span className="text-xs font-semibold px-2 py-0.5 rounded bg-cyan-950 border border-cyan-800 text-cyan-400">
                Network Packet Analyzer
              </span>
            </div>
            <p className="text-xs text-slate-400">
              Network Traffic Monitoring and Analysis System with Evidence-Based Troubleshooting
            </p>
          </div>
        </div>

        {/* Capture Metadata / Controls */}
        <div className="flex flex-col sm:flex-row sm:items-center sm:flex-wrap gap-2.5 w-full lg:w-auto lg:justify-end">
          <div className="flex items-center gap-2 bg-slate-950/80 px-2.5 sm:px-3 py-1.5 rounded-md border border-slate-800 text-xs font-mono w-full sm:w-auto justify-between sm:justify-start">
            <div className="flex items-center gap-2 min-w-0">
              <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse shrink-0"></span>
              <span className="text-slate-400 truncate max-w-[140px] sm:max-w-[160px]" title={captureName}>
                {captureName}
              </span>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <span className="text-slate-600">|</span>
              <span className="text-cyan-400 font-bold whitespace-nowrap">{packetCount} pkts</span>
              <span className="text-slate-600">|</span>
              <span className="text-slate-400 whitespace-nowrap">{(durationMs / 1000).toFixed(2)}s</span>
            </div>
          </div>

          <div className="grid grid-cols-[1fr_auto] sm:flex sm:items-center gap-2 w-full sm:w-auto">
            <select
              className="bg-slate-950 text-slate-200 text-xs border border-slate-700 rounded-md px-2.5 py-1.5 hover:border-cyan-500 focus:outline-hidden focus:ring-1 focus:ring-cyan-500 transition-colors cursor-pointer w-full sm:w-auto min-w-0"
              value={activeScenarioId}
              onChange={(e) => {
                if (e.target.value) {
                  onLoadScenario(e.target.value);
                }
              }}
              aria-label="Load preset scenario"
            >
              <option value="" disabled>
                Load Sample Scenario...
              </option>
              {TEST_LAB_SCENARIOS.map((sc) => (
                <option key={sc.id} value={sc.id}>
                  Scenario {sc.scenarioNumber}: {sc.name}
                </option>
              ))}
            </select>

            <input
              ref={fileInputRef}
              type="file"
              accept=".pcap,.pcapng,.cap"
              className="hidden"
              onChange={handleFileChange}
            />
            <button
              onClick={() => fileInputRef.current?.click()}
              disabled={isLoading}
              className="flex items-center justify-center gap-1.5 px-3 py-1.5 bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white text-xs font-medium rounded-md shadow-sm transition-all cursor-pointer disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <Upload className={`w-3.5 h-3.5 ${isLoading ? 'animate-bounce' : ''}`} />
              <span>{isLoading ? 'Parsing...' : 'Upload PCAP'}</span>
            </button>
          </div>
        </div>
      </div>

      {/* Navigation Tabs */}
      <div className="relative max-w-7xl mx-auto border-t border-slate-800/80">
        <nav
          aria-label="Primary navigation"
          className="px-4 sm:px-6 lg:px-8 flex items-center space-x-1 overflow-x-auto whitespace-nowrap scroll-smooth py-1.5 nav-scroll pr-10 lg:pr-8"
        >
          {navItems.map((item) => {
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => onTabChange(item.id)}
                className={`flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-md whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                  isActive
                    ? 'bg-slate-800 text-cyan-400 font-semibold border-b-2 border-cyan-400'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
                }`}
              >
                {item.icon}
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>
        {/* Subtle right-edge scroll fade indicator on narrow screens */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-y-0 right-0 w-8 bg-gradient-to-l from-slate-900 to-transparent lg:hidden"
        />
      </div>
    </header>
  );
};
