let idempotencySequence = 0;

export const idempotencyKey = () => {
  idempotencySequence += 1;
  const randomPart = globalThis.crypto?.randomUUID?.() ?? `${idempotencySequence}-${Math.random().toString(36).slice(2)}`;
  return `${Date.now()}-${randomPart}`;
};
