export type Classification = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type LeadStatus = 'NEW' | 'ACKNOWLEDGED' | 'INVESTIGATING' | 'ESCALATED' | 'CLOSED';
export type Role = 'ADMIN' | 'THREAT_HUNTER' | 'SOC_ANALYST' | 'VIEWER';

export interface DashboardSummary {
  events_processed: number;
  events_per_second: number;
  active_investigation_leads: number;
  critical_leads: number;
  high_risk_hosts: number;
  high_risk_users: number;
  ioc_matches: number;
  active_attack_stories: number;
  average_threat_score: number;
  detection_rules_triggered: number;
  data_mode: 'LIVE' | 'REPLAY' | 'LAB';
  sanitization_mode: 'STRICT' | 'BALANCED' | 'LAB';
}

export interface EventRow {
  id: string;
  time: string;
  source: string;
  host: string | null;
  user: string | null;
  event_type: string;
  event_action: string | null;
  detection_rule: string | null;
  threat_score: number;
  attack_technique: string | null;
  status: string;
  severity: string;
  source_ip: string | null;
  source_port: number | null;
  destination_ip: string | null;
  destination_port: number | null;
  protocol: string | null;
  process_name: string | null;
  process_command_line: string | null;
  dns_query: string | null;
  file_name: string | null;
  score_reasons: ScoreReason[] | null;
  flow_model: string | null;
  anomaly_score: number | null;
  statistical_score: number;
  behavior_score: number;
  entity_risk: number;
  threat_indicator_match: string | null;
  threat_intelligence_confidence: number | null;
}

export interface LeadSummary {
  mappings: { id: string; tactic: string; name: string }[];
  id: string;
  title: string;
  priority: Classification;
  threat_score: number;
  status: LeadStatus;
  disposition?: string;
  affected_hosts: string[];
  affected_users: string[];
  attack_techniques: string[];
  evidence_count: number;
  first_seen: string;
  last_seen: string;
  assigned_analyst: string | null;
}

export interface ScoreReason {
  label: string;
  points: number;
}

export interface AttackStoryNarrativeStep {
  time: string | null;
  description: string;
}

export interface LeadDetail extends LeadSummary {
  related_processes: string[];
  related_ips: string[];
  threat_score_explanation: ScoreReason[];
  notes: { author: string; text: string; at: string }[];
  attack_story: {
    id: string;
    narrative: AttackStoryNarrativeStep[];
    event_sequence: string[];
    confidence: number;
    attack_techniques: string[];
  } | null;
}

export interface EntitySummary {
  id: string;
  type: string;
  key: string;
  label: string;
  risk_score: number;
}

export interface PipelineHealth {
  redis_connected: boolean;
  stream_length: number;
  pending_messages: number;
  dead_letter_events: number;
  collectors: { id: string; status: string; enabled: boolean; last_event_at: string | null; error: string | null }[];
  data_mode: string;
}

export interface AdminUser {
  id: string;
  username: string;
  email: string;
  role: string;
  is_active: boolean;
  is_approved: boolean;
  mfa_enabled: boolean;
  organization_id: string | null;
  organization_name: string | null;
}
