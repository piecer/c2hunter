import type { ReactNode } from 'react';
import type { useQuery } from '@tanstack/react-query';

export default function AsyncState<T>({ query, children, empty }: { query: ReturnType<typeof useQuery<T, Error>>; children: (data: T) => ReactNode; empty?: (data: T) => boolean }) {
  if (query.isLoading) return <div className="state state-card loading" role="status" aria-live="polite"><span className="spinner"/><span><strong>데이터를 불러오는 중입니다</strong><small>최신 운영 정보를 확인하고 있습니다.</small></span></div>;
  if (query.isError) return <div className="state state-card error" role="alert"><span className="state-icon" aria-hidden="true">!</span><span><strong>데이터를 불러오지 못했습니다</strong><small>{query.error.message}</small></span><button type="button" onClick={() => query.refetch()}>다시 시도</button></div>;
  if (query.data && empty?.(query.data)) return <div className="state state-card empty"><span className="state-icon" aria-hidden="true">—</span><span><strong>표시할 데이터가 없습니다</strong><small>새 데이터가 수집되면 이 화면에 표시됩니다.</small></span></div>;
  return query.data ? <>{children(query.data)}</> : null;
}
