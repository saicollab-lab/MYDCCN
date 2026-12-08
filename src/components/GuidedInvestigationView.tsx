import React, { useState } from 'react';
import { GUIDED_INVESTIGATION_TRACKS } from '../engine/guidedScenarios';
import {
  HelpCircle,
  CheckCircle2,
  XCircle,
  Terminal,
  ArrowRight,
  RotateCcw,
  ShieldCheck,
  Search,
} from 'lucide-react';

interface GuidedInvestigationViewProps {
  onSelectPacket: (pktNum: number) => void;
  defaultCategory?: string;
}

export const GuidedInvestigationView: React.FC<GuidedInvestigationViewProps> = ({
  onSelectPacket,
  defaultCategory,
}) => {
  const [selectedTrackIndex, setSelectedTrackIndex] = useState(0);
  const [currentStepIndex, setCurrentStepIndex] = useState(0);
  const [selectedAnswers, setSelectedAnswers] = useState<Record<string, string>>({});
  const [showExplanation, setShowExplanation] = useState<Record<string, boolean>>({});

  const track = GUIDED_INVESTIGATION_TRACKS[selectedTrackIndex];
  const step = track.steps[currentStepIndex];

  const handleSelectOption = (optionId: string) => {
    setSelectedAnswers((prev) => ({ ...prev, [step.id]: optionId }));
    setShowExplanation((prev) => ({ ...prev, [step.id]: true }));
  };

  const handleResetTrack = () => {
    setSelectedAnswers({});
    setShowExplanation({});
    setCurrentStepIndex(0);
  };

  const currentChoiceId = selectedAnswers[step.id];
  const currentOption = step.options.find((o) => o.id === currentChoiceId);

  return (
    <div className="space-y-6">
      {/* Track Selection Tabs */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
        <span className="text-xs font-semibold text-slate-400 block mb-2 uppercase tracking-wider">
          Select Guided Troubleshooting Track:
        </span>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
          {GUIDED_INVESTIGATION_TRACKS.map((t, idx) => {
            const isSelected = idx === selectedTrackIndex;
            return (
              <button
                key={t.id}
                onClick={() => {
                  setSelectedTrackIndex(idx);
                  handleResetTrack();
                }}
                className={`p-3 rounded-lg text-left border transition-all cursor-pointer ${
                  isSelected
                    ? 'bg-cyan-950/40 border-cyan-500/60 text-white'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200 hover:bg-slate-900'
                }`}
              >
                <div className="font-bold text-xs text-cyan-400 mb-1">{t.title.split(':')[0]}</div>
                <div className="text-xs font-medium text-slate-200 leading-tight">
                  {t.title.split(':')[1]}
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Main Guided Wizard Card */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-md">
        <div className="flex items-center justify-between border-b border-slate-800 pb-4 mb-6">
          <div>
            <div className="flex items-center gap-2">
              <span className="px-2.5 py-0.5 rounded bg-cyan-900/60 text-cyan-300 font-bold text-xs border border-cyan-800">
                Step {step.stepNumber} of {track.steps.length}
              </span>
              <h2 className="text-base font-bold text-slate-100">{track.title}</h2>
            </div>
            <p className="text-xs text-slate-400 mt-1">{track.description}</p>
          </div>

          <button
            onClick={handleResetTrack}
            className="flex items-center gap-1 text-xs text-slate-400 hover:text-slate-200 py-1 px-2.5 rounded bg-slate-800 transition-colors cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Restart Track</span>
          </button>
        </div>

        {/* Step Context & Evidence Presentation */}
        <div className="space-y-4">
          <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-4">
            <div className="flex items-center gap-2 text-xs font-bold text-cyan-400 uppercase tracking-wider mb-2">
              <Search className="w-4 h-4 text-cyan-500" />
              Observed Network Evidence
            </div>
            <p className="text-xs text-slate-200 leading-relaxed font-medium">{step.context}</p>
            <div className="mt-3 p-3 bg-slate-900 rounded border border-slate-800 text-xs font-mono text-cyan-300">
              {step.observedEvidence}
            </div>
          </div>

          {/* Diagnostic Question */}
          <div className="bg-slate-950/40 border border-slate-800/80 rounded-lg p-4">
            <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2 mb-3">
              <HelpCircle className="w-4 h-4 text-amber-400" />
              {step.question}
            </h3>

            {/* Options */}
            <div className="space-y-2">
              {step.options.map((option) => {
                const isChosen = currentChoiceId === option.id;
                const isAnswered = showExplanation[step.id];

                let optionStyle = 'bg-slate-900 border-slate-800 text-slate-200 hover:border-slate-700';
                if (isAnswered) {
                  if (option.isCorrectAnswer) {
                    optionStyle = 'bg-emerald-950/40 border-emerald-600/70 text-emerald-200 font-medium';
                  } else if (isChosen && !option.isCorrectAnswer) {
                    optionStyle = 'bg-rose-950/40 border-rose-600/70 text-rose-200 font-medium';
                  }
                }

                return (
                  <button
                    key={option.id}
                    onClick={() => handleSelectOption(option.id)}
                    className={`w-full text-left p-3.5 rounded-lg border text-xs transition-all flex items-start gap-3 cursor-pointer ${optionStyle}`}
                  >
                    <div className="w-5 h-5 rounded-full border border-slate-600 flex items-center justify-center font-bold text-[11px] shrink-0 mt-0.5">
                      {option.id.replace('OPT-', '')}
                    </div>
                    <div className="flex-1 leading-relaxed">{option.label}</div>
                    {isAnswered && (
                      <div className="shrink-0 mt-0.5">
                        {option.isCorrectAnswer ? (
                          <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                        ) : isChosen ? (
                          <XCircle className="w-4 h-4 text-rose-400" />
                        ) : null}
                      </div>
                    )}
                  </button>
                );
              })}
            </div>
          </div>

          {/* Verdict Box */}
          {showExplanation[step.id] && currentOption && (
            <div
              className={`p-4 rounded-lg border text-xs leading-relaxed transition-all ${
                currentOption.isCorrectAnswer
                  ? 'bg-emerald-950/30 border-emerald-800/80 text-emerald-200'
                  : 'bg-rose-950/30 border-rose-800/80 text-rose-200'
              }`}
            >
              <div className="flex items-center gap-2 font-bold mb-1.5">
                {currentOption.isCorrectAnswer ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                ) : (
                  <XCircle className="w-4 h-4 text-rose-400" />
                )}
                <span>
                  {currentOption.isCorrectAnswer
                    ? 'Technically Sound Reasoning'
                    : 'Fallacy / Insufficient Evidence Warning'}
                </span>
              </div>
              <p className="text-slate-200">{currentOption.explanation}</p>
              {step.verdictExplanation && (
                <p className="mt-2 text-slate-300 font-medium">{step.verdictExplanation}</p>
              )}
            </div>
          )}

          {step.recommendedCommand && (
            <div className="bg-slate-950 border border-slate-800 rounded-lg p-4">
              <div className="flex items-center gap-2 text-xs font-semibold text-cyan-400 mb-2">
                <Terminal className="w-4 h-4" />
                <span>Windows 10 Practical Verification Command</span>
              </div>
              <div className="p-3 bg-slate-900 border border-slate-800 rounded font-mono text-xs text-cyan-300 select-all">
                {step.recommendedCommand}
              </div>
              <p className="text-xs text-slate-400 mt-2">{step.commandExplanation}</p>
            </div>
          )}
        </div>

        {/* Stepper Footer */}
        <div className="mt-6 pt-4 border-t border-slate-800 flex justify-between items-center">
          <button
            onClick={() => setCurrentStepIndex((prev) => Math.max(0, prev - 1))}
            disabled={currentStepIndex === 0}
            className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold rounded-lg transition-colors disabled:opacity-30 cursor-pointer"
          >
            Previous Step
          </button>

          {currentStepIndex < track.steps.length - 1 ? (
            <button
              onClick={() => setCurrentStepIndex((prev) => prev + 1)}
              disabled={!selectedAnswers[step.id]}
              className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold rounded-lg transition-colors flex items-center gap-1.5 shadow-sm disabled:opacity-40 cursor-pointer"
            >
              <span>Next Investigation Step</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          ) : (
            <div className="flex items-center gap-2 text-emerald-400 text-xs font-bold">
              <ShieldCheck className="w-4 h-4" />
              <span>Track Investigation Completed</span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
