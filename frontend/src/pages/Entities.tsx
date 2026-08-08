import { useEffect, useState, useCallback } from 'react';
import { Crosshair, RotateCcw } from 'lucide-react';
import { api } from '../lib/api';
import { CytoscapeGraph } from '../components/CytoscapeGraph';

function riskColor(score: number): string {
  if (score >= 70) return 'text-threat-critical';
  if (score >= 40) return 'text-threat-suspicious';
  return 'text-muted';
}

export function Entities() {
  const [graph, setGraph] = useState<{ nodes: any[]; edges: any[] }>({ nodes: [], edges: [] });
  const [selected, setSelected] = useState<any>(null);
  const [minRisk, setMinRisk] = useState(0);
  const [focusedEntityId, setFocusedEntityId] = useState<string | null>(null);

  const load = useCallback(async () => {
    const g = await api.entityGraph(
      focusedEntityId ? { centerEntityId: focusedEntityId } : { minRisk }
    );
    setGraph(g);
  }, [minRisk, focusedEntityId]);

  useEffect(() => { load(); }, [load]);

  async function openEntity(id: string) {
    const detail = await api.entity(id);
    setSelected(detail);
  }

  function focusNeighborhood() {
    if (selected) setFocusedEntityId(selected.id);
  }

  function resetView() {
    setFocusedEntityId(null);
    setSelected(null);
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-lg font-semibold text-ink">Entity Risk Graph</h1>
          <p className="text-sm text-muted">
            {focusedEntityId
              ? `Focused on ${selected?.label || 'entity'}'s immediate neighborhood.`
              : 'Users, hosts, processes, IPs, domains, and files — sized and bordered by risk.'}
          </p>
        </div>
        <div className="flex items-center gap-3">
          {focusedEntityId ? (
            <button
              onClick={resetView}
              className="flex items-center gap-1.5 rounded border border-hairline px-3 py-1.5 text-xs font-mono text-muted hover:bg-panel-raised"
            >
              <RotateCcw size={13} /> RESET VIEW
            </button>
          ) : (
            <div className="flex items-center gap-2 text-xs font-mono text-muted">
              <span>MIN RISK</span>
              <input
                type="range" min={0} max={90} step={10} value={minRisk}
                onChange={(e) => setMinRisk(Number(e.target.value))}
                className="w-32 accent-signal"
              />
              <span className="text-ink">{minRisk}</span>
            </div>
          )}
        </div>
      </div>

      <div className="grid grid-cols-3 gap-6" style={{ height: '600px' }}>
        <div className="col-span-2 overflow-hidden rounded-lg border border-hairline bg-panel">
          {graph.nodes.length === 0 ? (
            <div className="flex h-full items-center justify-center text-sm text-muted">
              No entities observed yet — run a live telemetry agent (see collectors/live_agent) to populate the graph.
            </div>
          ) : (
            <CytoscapeGraph nodes={graph.nodes} edges={graph.edges} onNodeClick={openEntity} />
          )}
        </div>

        <div className="rounded-lg border border-hairline bg-panel p-5">
          <h2 className="mb-3 text-sm font-medium text-ink">Entity Detail</h2>
          {!selected && <p className="text-sm text-muted">Click a node to see its neighbors.</p>}
          {selected && (
            <div className="space-y-3">
              <div>
                <div className="font-mono text-sm text-ink">{selected.label}</div>
                <div className={`font-mono text-xs ${riskColor(selected.risk_score)}`}>risk: {selected.risk_score.toFixed(1)}</div>
              </div>

              <button
                onClick={focusNeighborhood}
                disabled={focusedEntityId === selected.id}
                className="flex w-full items-center justify-center gap-1.5 rounded bg-signal/15 px-3 py-1.5 text-xs font-mono text-signal ring-1 ring-signal/30 hover:bg-signal/25 disabled:opacity-40"
              >
                <Crosshair size={13} /> {focusedEntityId === selected.id ? 'FOCUSED' : 'FOCUS 1-HOP NEIGHBORHOOD'}
              </button>

              <div className="space-y-1.5">
                <div className="text-xs font-mono tracking-wide text-muted">NEIGHBORS</div>
                {(selected.neighbors || []).map((n: any) => (
                  <div
                    key={n.id}
                    onClick={() => openEntity(n.id)}
                    className="cursor-pointer rounded bg-panel-raised px-2.5 py-1.5 text-xs hover:bg-hairline"
                  >
                    <span className="text-signal">{n.relationship}</span> → <span className="font-mono text-ink">{n.label}</span>
                  </div>
                ))}
                {(!selected.neighbors || selected.neighbors.length === 0) && (
                  <p className="text-xs text-muted">No relationships recorded.</p>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
