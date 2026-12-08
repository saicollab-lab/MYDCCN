import React, { useState } from 'react';
import { TEST_LAB_SCENARIOS, executeScenarioTest } from '../engine/testLabScenarios';
import { TestLabScenario, TestExecutionResult } from '../types/network';
import {
  Play,
  CheckCircle2,
  XCircle,
  Layers,
} from 'lucide-react';

interface TestLabViewProps {
  onLoadScenarioIntoAnalyzer: (scenario: TestLabScenario) => void;
}

export const TestLabView: React.FC<TestLabViewProps> = ({ onLoadScenarioIntoAnalyzer }) => {
  const [results, setResults] = useState<Record<string, TestExecutionResult>>({});
  const [isRunningAll, setIsRunningAll] = useState(false);

  const handleRunSingleTest = (scenario: TestLabScenario) => {
    const res = executeScenarioTest(scenario);
    setResults((prev) => ({ ...prev, [scenario.id]: res }));
  };

  const handleRunAll = () => {
    setIsRunningAll(true);
    const newResults: Record<string, TestExecutionResult> = {};
    TEST_LAB_SCENARIOS.forEach((sc) => {
      newResults[sc.id] = executeScenarioTest(sc);
    });
    setResults(newResults);
    setIsRunningAll(false);
  };

  const totalRun = Object.keys(results).length;
  const passedCount = Object.values(results).filter((r) => r.pass).length;

  return (
    <div className="space-y-6">
      {/* Test Lab Header & Run All Button */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-sm">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 mb-1">
              <span className="font-bold text-xs uppercase tracking-wider px-2 py-0.5 rounded bg-purple-950 border border-purple-800 text-purple-400">
                Core Feature 8
              </span>
              <h2 className="text-lg font-bold text-slate-100">Controlled Test Lab & Validation Suite</h2>
            </div>
            <p className="text-xs text-slate-400 max-w-2xl leading-relaxed">
              Execute 7 controlled, reproducible PCAP test scenarios with deterministic packet-level assertions.
              Validates handshake detection, dropped SYNs, DNS matching, ICMP errors, traffic concentration, and
              boundary safety without external network dependencies.
            </p>
          </div>

          <div className="flex items-center gap-3">
            {totalRun > 0 && (
              <div className="text-right font-mono text-xs">
                <span className="text-slate-400">Passed: </span>
                <span className="text-emerald-400 font-bold">
                  {passedCount} / {totalRun}
                </span>
              </div>
            )}
            <button
              onClick={handleRunAll}
              disabled={isRunningAll}
              className="flex items-center gap-2 px-4 py-2 bg-gradient-to-r from-purple-600 to-indigo-600 hover:from-purple-500 hover:to-indigo-500 text-white text-xs font-semibold rounded-lg shadow-sm transition-all cursor-pointer disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5 fill-current" />
              <span>Run All 7 Scenarios</span>
            </button>
          </div>
        </div>
      </div>

      {/* Scenarios Grid */}
      <div className="space-y-4">
        {TEST_LAB_SCENARIOS.map((scenario) => {
          const testResult = results[scenario.id];

          return (
            <div
              key={scenario.id}
              className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-xs transition-colors hover:border-slate-700"
            >
              {/* Header */}
              <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
                <div className="flex items-center gap-2.5">
                  <span className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 font-mono text-xs font-bold text-purple-400">
                    Scenario #{scenario.scenarioNumber}
                  </span>
                  <h3 className="text-sm font-bold text-slate-100">{scenario.name}</h3>
                </div>

                <div className="flex items-center gap-2">
                  {testResult ? (
                    <span
                      className={`flex items-center gap-1 px-2.5 py-0.5 rounded text-xs font-bold border ${
                        testResult.pass
                          ? 'bg-emerald-950/60 border-emerald-700 text-emerald-300'
                          : 'bg-rose-950/60 border-rose-700 text-rose-300'
                      }`}
                    >
                      {testResult.pass ? (
                        <>
                          <CheckCircle2 className="w-3.5 h-3.5" /> Passed
                        </>
                      ) : (
                        <>
                          <XCircle className="w-3.5 h-3.5" /> Failed
                        </>
                      )}
                    </span>
                  ) : (
                    <span className="text-xs text-slate-500 italic">Not Yet Executed</span>
                  )}

                  <button
                    onClick={() => handleRunSingleTest(scenario)}
                    className="px-3 py-1 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-md text-xs font-medium transition-colors cursor-pointer"
                  >
                    Run Test
                  </button>

                  <button
                    onClick={() => onLoadScenarioIntoAnalyzer(scenario)}
                    className="flex items-center gap-1 px-3 py-1 bg-cyan-700/60 hover:bg-cyan-600 text-cyan-200 border border-cyan-600/60 rounded-md text-xs font-medium transition-colors cursor-pointer"
                    title="Load this scenario capture into Packet Explorer & Dashboard"
                  >
                    <Layers className="w-3.5 h-3.5" />
                    <span>Load Into Analyzer</span>
                  </button>
                </div>
              </div>

              {/* Description & Purpose */}
              <p className="text-xs text-slate-300 leading-relaxed mb-3">{scenario.description}</p>

              {/* Details */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-sans">
                <div className="bg-slate-950/70 p-3 rounded-lg border border-slate-800">
                  <span className="text-slate-400 font-semibold block text-[11px] uppercase tracking-wider mb-1">
                    Validation Purpose
                  </span>
                  <p className="text-slate-300 leading-relaxed">{scenario.purpose}</p>
                </div>

                <div className="bg-slate-950/70 p-3 rounded-lg border border-slate-800">
                  <span className="text-cyan-400 font-semibold block text-[11px] uppercase tracking-wider mb-1">
                    Expected Empirical Result
                  </span>
                  <p className="text-slate-200 leading-relaxed">{scenario.expectedResult}</p>
                </div>
              </div>

              {/* Live Output */}
              {testResult && (
                <div className="mt-3 pt-3 border-t border-slate-800 text-xs">
                  <div className="flex items-center gap-2 mb-1.5 font-mono">
                    <span className="text-slate-500">Execution Result:</span>
                    <span className={testResult.pass ? 'text-emerald-400 font-semibold' : 'text-rose-400 font-semibold'}>
                      {testResult.observedSummary}
                    </span>
                  </div>

                  {testResult.matchedExpectations.length > 0 && (
                    <div className="space-y-0.5 mt-1 font-mono text-[11px] text-emerald-400">
                      {testResult.matchedExpectations.map((m, idx) => (
                        <div key={idx} className="flex items-center gap-1.5">
                          <CheckCircle2 className="w-3 h-3 shrink-0" />
                          <span>{m}</span>
                        </div>
                      ))}
                    </div>
                  )}

                  {testResult.unmatchedExpectations.length > 0 && (
                    <div className="space-y-0.5 mt-1 font-mono text-[11px] text-rose-400">
                      {testResult.unmatchedExpectations.map((u, idx) => (
                        <div key={idx} className="flex items-center gap-1.5">
                          <XCircle className="w-3 h-3 shrink-0" />
                          <span>{u}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
};
