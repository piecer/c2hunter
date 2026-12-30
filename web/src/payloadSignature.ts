export const signatureWeightDefaults = {
  exact_match_weight: 1,
  payload_only_weight: 0.2,
  simhash_weight: 0.75,
  prefix_only_weight: 0.75,
} as const;

export type SignatureWeightKey = keyof typeof signatureWeightDefaults;

export type PayloadSignature = Partial<Record<SignatureWeightKey, number>> & { id: string; name: string; description?: string; version: number; enabled: boolean; source_job_id: string; source_flow_id: string; source_label_id: string; protocol?: string; direction?: string; service_port?: number; payload_hash?: string; payload_prefix_hash?: string; payload_length?: number; payload_entropy?: number; payload_printable_ratio?: number; payload_simhash?: string; payload_feature_version?: string; length_tolerance_ratio: number; entropy_tolerance: number; simhash_max_distance: number; created_by?: string; created_at: string; updated_at?: string };
