export type WorkflowCounts = { needs_review: number; in_review: number; action_required: number; action_in_progress: number; action_completed: number; false_positive: number; done: number };
export type Page<T> = { items: T[]; page?: number; page_size?: number; total?: number; workflow_counts?: WorkflowCounts };
export type List<T> = Page<T> | T[];
export const items = <T,>(value?: List<T>) => Array.isArray(value) ? value : value?.items ?? [];

export const strings = (value?: string[]) => Array.isArray(value) ? value : [];

export const numbers = (value?: number[]) => Array.isArray(value) ? value : [];
