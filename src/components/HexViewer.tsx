import React from 'react';

interface HexViewerProps {
  data: Uint8Array;
  maxBytes?: number;
}

export const HexViewer: React.FC<HexViewerProps> = ({ data, maxBytes = 256 }) => {
  const displayBytes = data.slice(0, maxBytes);
  const rows: { offset: string; hex: string[]; ascii: string }[] = [];

  for (let i = 0; i < displayBytes.length; i += 16) {
    const chunk = displayBytes.slice(i, i + 16);
    const hex: string[] = [];
    let ascii = '';

    for (let j = 0; j < 16; j++) {
      if (j < chunk.length) {
        const byte = chunk[j];
        hex.push(byte.toString(16).padStart(2, '0'));
        ascii += byte >= 32 && byte <= 126 ? String.fromCharCode(byte) : '.';
      } else {
        hex.push('  ');
        ascii += ' ';
      }
    }

    rows.push({
      offset: i.toString(16).padStart(4, '0'),
      hex,
      ascii,
    });
  }

  return (
    <div className="font-mono text-xs bg-slate-900 border border-slate-800 rounded-lg p-3 overflow-x-auto text-slate-300">
      <div className="flex border-b border-slate-800 pb-1 mb-1 font-semibold text-slate-500 select-none">
        <span className="w-14">Offset</span>
        <span className="w-80">00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F</span>
        <span className="pl-4">ASCII</span>
      </div>
      <div className="space-y-0.5">
        {rows.map((row, idx) => (
          <div key={idx} className="flex hover:bg-slate-800/50 py-0.5 rounded px-1">
            <span className="w-14 text-slate-500 select-none">{row.offset}</span>
            <span className="w-80 font-mono text-cyan-400">
              {row.hex.slice(0, 8).join(' ')} &nbsp;{row.hex.slice(8, 16).join(' ')}
            </span>
            <span className="pl-4 text-emerald-400 select-none">{row.ascii}</span>
          </div>
        ))}
      </div>
      {data.length > maxBytes && (
        <div className="mt-2 text-slate-500 text-[11px] italic">
          Showing first {maxBytes} of {data.length} bytes
        </div>
      )}
    </div>
  );
};
