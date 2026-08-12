import { useEffect, useState, useCallback, useRef } from 'react';
import { useParams, Link } from 'react-router-dom';
import { ArrowLeft, Play, Pause, SkipBack, SkipForward, Sparkles } from 'lucide-react';
import { api } from '../lib/api';
import type { LeadDetail } from '../lib/types';
import { ClassificationBadge, ThreatScoreDial } from '../components/ThreatScore';

const STATUS_FLOW = ['NEW', 'ACKNOWLEDGED', 'INVESTIGATING', 'ESCALATED', 'CLOSED'];

export function InvestigationDetail() {
  const { id } = useParams<{ id: string }>();
  const [lead, setLead] = useState<LeadDetail | null>(null);
  const [note, setNote] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [verdict, setVerdict] = useState('');
  const [replay, setReplay] = useState<any>(null);
  const [replayStep, setReplayStep] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1000);
  const [aiSummary, setAiSummary] = useState<{ status: string; text: string | null; reason: string | null } | null>(null);
  const [aiLoading, setAiLoading] = useState(false);
  const playRef = useRef<number | null>(null);

  const load = useCallback(async () => {
    if (!id) return;
    try {
      const l = await api.lead(id);
      setLead(l);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load investigation');
    }
  }, [id]);

  useEffect(() => {
    load();
  }, [load]);

  useEffect(() => {
    if (!id) return;
    api.investigationReplay(id).then(setReplay);
  }, [id]);

  useEffect(() => {
    if (playing && replay && replayStep < replay.total_steps - 1) {
      playRef.current = window.setTimeout(() => setReplayStep((s) => s + 1), speed);
    } else if (playing) {
      setPlaying(false);
    }
    return () => {
      if (playRef.current) clearTimeout(playRef.current);
    };
  }, [playing, replayStep, replay, speed]);

  async function runAiSummary() {
    if (!id) return;
    setAiLoading(true);
    try {
      const res: any = await api.aiSummarizeLead(id);
      setAiSummary(res);
    } finally {
      setAiLoading(false);
    }
  }

  async function changeStatus(status: string) {
    if (!id) return;
    await api.updateLeadStatus(id, status, status === 'CLOSED' ? verdict : undefined);
    load();
  }

  async function changeAssignment(analyst?: string) {
    if (!id) return;
    await api.assignLead(id, analyst);
    load();
  }

  async function submitNote() {
    if (!id || !note.trim()) return;
    await api.addLeadNote(id, note.trim());
    setNote('');
    load();
  }

  if (error) return <div className="text-sm text-threat-critical">{error}</div>;
  if (!lead) return <div className="text-sm text-muted">Loading investigation…</div>;

  return (
    <div className="space-y-6">
      <Link to="/investigations" className="flex w-fit items-center gap-1.5 text-xs text-muted hover:text-ink">
        <ArrowLeft size={14} /> back to investigations
      </Link>

      <div className="flex flex-wrap gap-3 break-all items-start justify-between rounded-lg border border-hairline bg-panel p-5">
        <div className="space-y-2">
          <div className="flex items-center gap-2">
            <ClassificationBadge classification={lead.priority} />
            <span className="text-xs font-mono text-muted">{lead.id}</span>
          </div>
          <button className="rounded bg-signal px-3 py-2 text-sm font-semibold text-black"
            onClick={() => api.downloadReport(lead.id).catch(e => setError(e.message))}>Download PDF report</button>
          <h1 className="text-xl font-semibold text-ink">{lead.title}</h1>
          <div className="flex flex-wrap gap-x-6 gap-y-1 text-xs text-muted">
            <span>Hosts: <span className="font-mono text-ink">{lead.affected_hosts.join(', ') || '—'}</span></span>
            <span>Users: <span className="font-mono text-ink">{lead.affected_users.join(', ') || '—'}</span></span>
            <span>Evidence: <span className="font-mono text-ink">{lead.evidence_count} events</span></span>
          </div>
          <div className="flex flex-wrap gap-1.5 pt-1">
            {lead.mappings.map((t) => (
              <span key={t.id} className="rounded bg-panel-raised px-2 py-0.5 font-mono text-[11px] text-muted ring-1 ring-hairline">
                {t.tactic} / {t.id} {t.name}
              </span>
            ))}
          </div>
        </div>
        <ThreatScoreDial score={lead.threat_score} />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="min-w-0 lg:col-span-2 space-y-6">
          {lead.attack_story && (
            <div className="rounded-lg border border-hairline bg-panel p-5">
              <div className="mb-3 flex items-center justify-between">
                <h2 className="text-sm font-medium text-ink">Attack Story</h2>
                <button
                  onClick={runAiSummary}
                  disabled={aiLoading}
                  className="flex items-center gap-1.5 rounded bg-panel-raised px-2.5 py-1 text-[11px] font-mono text-signal hover:bg-signal/15 disabled:opacity-50"
                >
                  <Sparkles size={12} /> {aiLoading ? 'Thinking…' : 'AI Summarize'}
                </button>
              </div>
              {aiSummary && (
                <div className="mb-4 rounded bg-panel-raised p-3 text-sm">
                  {aiSummary.status === 'NOT_CONFIGURED' ? (
                    <p className="text-muted">AI Copilot not configured — set ANTHROPIC_API_KEY on the backend to enable this.</p>
                  ) : aiSummary.status === 'ERROR' ? (
                    <p className="text-threat-critical">AI Copilot error: {aiSummary.reason}</p>
                  ) : (
                    <p className="text-ink">{aiSummary.text}</p>
                  )}
                </div>
              )}
              <ol className="space-y-3 border-l border-hairline pl-4">
                {lead.attack_story.narrative.map((step, i) => (
                  <li key={i} className="relative">
                    <span className="absolute -left-[21px] top-1 h-2 w-2 rounded-full bg-signal" />
                    <div className="text-xs font-mono text-muted">
                      {step.time ? new Date(step.time).toLocaleTimeString() : '—'}
                    </div>
                    <div className="text-sm text-ink">{step.description}</div>
                  </li>
                ))}
              </ol>
              <div className="mt-4 text-xs text-muted">
                Confidence: <span className="font-mono text-ink">{(lead.attack_story.confidence * 100).toFixed(0)}%</span>
                {' · '}
                {lead.attack_story.event_sequence.length} correlated events
              </div>
            </div>
          )}

          {replay?.steps?.length > 0 && <section className="rounded-lg border border-hairline bg-panel p-4">
            <h2 className="mb-2 text-sm font-medium">Evidence and process lineage</h2>
            {replay.steps.map((e: any) => <details key={e.event_id} className="border-t border-hairline py-2 text-xs break-all">
              <summary className="cursor-pointer">{new Date(e.time).toLocaleString()} · {e.description} · {e.origin?.record || e.event_id}</summary>
              {e.process && <p className="py-2 text-signal">{e.parent || 'Unknown parent'} ({e.parent_pid ?? '?'}) → {e.process} ({e.pid ?? '?'})</p>}
              <pre className="whitespace-pre-wrap">{JSON.stringify({ channel: e.origin?.channel, evidence: e.evidence, reasons: e.reasons, baseline: e.origin?.baseline }, null, 2)}</pre>
            </details>)}
          </section>}
          {replay && replay.total_steps > 0 && (
            <div className="rounded-lg border border-hairline bg-panel p-5">
              <h2 className="mb-3 text-sm font-medium text-ink">Investigation Replay</h2>
              <div className="mb-3 flex items-center gap-2">
                <button
                  onClick={() => setReplayStep((s) => Math.max(0, s - 1))}
                  className="rounded border border-hairline p-2 text-muted hover:bg-panel-raised"
                >
                  <SkipBack size={14} />
                </button>
                <button
                  onClick={() => setPlaying((p) => !p)}
                  className="rounded bg-signal/15 p-2 text-signal ring-1 ring-signal/30 hover:bg-signal/25"
                >
                  {playing ? <Pause size={14} /> : <Play size={14} />}
                </button>
                <button
                  onClick={() => setReplayStep((s) => Math.min(replay.total_steps - 1, s + 1))}
                  className="rounded border border-hairline p-2 text-muted hover:bg-panel-raised"
                >
                  <SkipForward size={14} />
                </button>
                <span className="font-mono text-xs text-muted">
                  step {replayStep + 1} / {replay.total_steps}
                </span>
                <select
                  value={speed}
                  onChange={(e) => setSpeed(Number(e.target.value))}
                  className="ml-auto rounded border border-hairline bg-panel-raised px-2 py-1 text-xs text-ink"
                >
                  <option value={2000}>0.5x</option>
                  <option value={1000}>1x</option>
                  <option value={400}>2x</option>
                  <option value={150}>4x</option>
                </select>
              </div>
              <input
                type="range" min={0} max={replay.total_steps - 1} value={replayStep}
                onChange={(e) => setReplayStep(Number(e.target.value))}
                className="w-full accent-signal"
              />
              {replay.steps[replayStep] && (
                <div className="mt-3 rounded bg-panel-raised p-3 font-mono text-xs">
                  <div className="text-muted">{new Date(replay.steps[replayStep].time).toLocaleString()}</div>
                  <div className="mt-1 text-ink">
                    {replay.steps[replayStep].description} on <span className="text-signal">{replay.steps[replayStep].host}</span>
                  </div>
                  {replay.steps[replayStep].detection_rule && (
                    <div className="mt-1 text-threat-medium">detection: {replay.steps[replayStep].detection_rule}</div>
                  )}
                </div>
              )}
            </div>
          )}

          <div className="rounded-lg border border-hairline bg-panel p-5">
            <h2 className="mb-3 text-sm font-medium text-ink">Threat Score Explanation</h2>
            <div className="space-y-2">
              {lead.threat_score_explanation.map((r, i) => (
                <div key={i} className="flex items-center justify-between text-sm">
                  <span className="text-muted">{r.label}</span>
                  <span className={`font-mono ${r.points < 0 ? 'text-threat-low' : 'text-signal'}`}>
                    {r.points >= 0 ? '+' : ''}{r.points}
                  </span>
                </div>
              ))}
              {lead.threat_score_explanation.length === 0 && (
                <p className="text-sm text-muted">No scoring evidence recorded.</p>
              )}
            </div>
          </div>

          <div className="rounded-lg border border-hairline bg-panel p-5">
            <h2 className="mb-3 text-sm font-medium text-ink">Analyst Notes</h2>
            <div className="mb-3 space-y-2">
              {(lead.notes || []).map((n, i) => (
                <div key={i} className="rounded bg-panel-raised p-2.5 text-xs">
                  <div className="mb-1 flex justify-between text-muted">
                    <span className="font-mono">{n.author}</span>
                    <span>{new Date(n.at).toLocaleString()}</span>
                  </div>
                  <p className="text-ink">{n.text}</p>
                </div>
              ))}
              {(!lead.notes || lead.notes.length === 0) && <p className="text-sm text-muted">No notes yet.</p>}
            </div>
            <div className="flex gap-2">
              <input
                value={note}
                onChange={(e) => setNote(e.target.value)}
                placeholder="Add an investigation note…"
                className="flex-1 rounded border border-hairline bg-panel-raised px-3 py-2 text-sm text-ink outline-none focus:border-signal"
                onKeyDown={(e) => e.key === 'Enter' && submitNote()}
              />
              <button
                onClick={submitNote}
                className="rounded bg-signal/15 px-3 py-2 text-xs font-mono text-signal ring-1 ring-signal/30 hover:bg-signal/25"
              >
                ADD
              </button>
            </div>
          </div>
        </div>

        <div className="space-y-6">
          <div className="rounded-lg border border-hairline bg-panel p-5">
            <h2 className="mb-3 text-sm font-medium text-ink">Status</h2>
            <div className="space-y-1.5">
              {lead.disposition && <p className="text-sm">{lead.disposition.replace('_',' ')}</p>}
              <select className="w-full rounded bg-panel-raised p-2 text-xs" aria-label="Closure verdict" value={verdict} onChange={e => setVerdict(e.target.value)}>
                <option value="">Select verdict to close</option><option value="TRUE_POSITIVE">True positive</option><option value="FALSE_POSITIVE">False positive</option>
              </select>
              {STATUS_FLOW.map((s) => (
                <button
                  key={s}
                  disabled={s === 'CLOSED' && !verdict}
                  onClick={() => changeStatus(s)}
                  className={`w-full rounded px-3 py-2 text-left text-xs font-mono tracking-wide ${
                    lead.status === s
                      ? 'bg-signal/15 text-signal ring-1 ring-signal/30'
                      : 'text-muted hover:bg-panel-raised hover:text-ink'
                  }`}
                >
                  {s}
                </button>
              ))}
            </div>
          </div>

          <div className="rounded-lg border border-hairline bg-panel p-5">
            <h2 className="mb-3 text-sm font-medium text-ink">Assignment</h2>
            <p className="mb-3 text-xs text-muted">
              {lead.assigned_analyst ? (
                <>Assigned to <span className="font-mono text-ink">{lead.assigned_analyst}</span></>
              ) : (
                'Unassigned'
              )}
            </p>
            {lead.assigned_analyst ? (
              <button
                onClick={() => changeAssignment('')}
                className="w-full rounded bg-panel-raised px-3 py-2 text-left text-xs font-mono tracking-wide text-muted hover:text-ink"
              >
                Unassign
              </button>
            ) : (
              <button
                onClick={() => changeAssignment()}
                className="w-full rounded bg-panel-raised px-3 py-2 text-left text-xs font-mono tracking-wide text-muted hover:text-ink"
              >
                Assign to me
              </button>
            )}
          </div>

          <div className="rounded-lg border border-hairline bg-panel p-5">
            <h2 className="mb-3 text-sm font-medium text-ink">Recommended Investigation</h2>
            <ul className="space-y-2 text-xs text-muted">
              <li>→ Review authentication origin for affected users.</li>
              <li>→ Inspect the full process execution timeline on affected hosts.</li>
              <li>→ Review related network communication and destinations.</li>
              <li>→ Validate any threat-intelligence indicator matches.</li>
              <li>→ Search for the same behavior pattern across other endpoints.</li>
            </ul>
          </div>

          {lead.related_ips.length > 0 && (
            <div className="rounded-lg border border-hairline bg-panel p-5">
              <h2 className="mb-3 text-sm font-medium text-ink">Related Network Indicators</h2>
              <div className="space-y-1 font-mono text-xs text-ink">
                {lead.related_ips.map((ip) => <div key={ip}>{ip}</div>)}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
