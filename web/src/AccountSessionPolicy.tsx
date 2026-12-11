import { useEffect, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { captureAuthentication, currentAuthentication } from './authentication';
import { ApiError } from './api';
import { accountRequest, safeAccountError, useAccountOperation, useSecurityText } from './accountSecurity';
import { AccountNotice } from './AccountWidgets';
import ReportLanguageScope from './ReportLanguage';
import './accountSecurity.css';

type Policy = { revision: number; idle_timeout_seconds: number; absolute_timeout_seconds: number; source: 'bootstrap' | 'saved'; applies_to: 'new_sessions' };
function validLimits(p: Pick<Policy, 'idle_timeout_seconds' | 'absolute_timeout_seconds'>) {
  return Number.isSafeInteger(p.idle_timeout_seconds) && p.idle_timeout_seconds >= 900 && p.idle_timeout_seconds <= 28800 && Number.isSafeInteger(p.absolute_timeout_seconds) && p.absolute_timeout_seconds >= 3600 && p.absolute_timeout_seconds <= 172800 && p.idle_timeout_seconds <= p.absolute_timeout_seconds;
}
function policyResponse(body: unknown): Policy {
  const p = body as Policy;
  const keys = ['revision', 'idle_timeout_seconds', 'absolute_timeout_seconds', 'source', 'applies_to'];
  if (!p || typeof p !== 'object' || Object.keys(p).length !== keys.length || !Object.keys(p).every(k => keys.includes(k)) || !Number.isSafeInteger(p.revision) || p.revision < 1 || !validLimits(p) || !['bootstrap', 'saved'].includes(p.source) || p.applies_to !== 'new_sessions') throw new Error('Invalid session policy');
  return p;
}
export default function AccountSessionPolicy() { return <ReportLanguageScope><PolicyContent /></ReportLanguageScope>; }
function PolicyContent() {
  const t = useSecurityText(), a = captureAuthentication(), operation = useAccountOperation(), client = useQueryClient();
  const [draft, setDraft] = useState<Policy>(), [conflict, setConflict] = useState(false), [denied, setDenied] = useState(false);
  const live = useRef(false);
  useEffect(() => { live.current = true; return () => { live.current = false; }; }, []);
  const key = ['account-session-policy', a.epoch];
  const q = useQuery({ queryKey: key, queryFn: async () => policyResponse(await accountRequest('/admin/session-policy')), retry: false });
  const value = draft ?? q.data;
  const dirty = !!draft && (draft.idle_timeout_seconds !== q.data?.idle_timeout_seconds || draft.absolute_timeout_seconds !== q.data?.absolute_timeout_seconds);
  const ready = a.authKind === 'session' && a.role === 'ADMIN' && a.user?.active && !a.user.must_change_password && !!a.csrfToken && !denied;
  const pending = operation.pending || q.isFetching;
  const needsReview = conflict || (!!draft && draft.revision !== q.data?.revision);
  const save = () => {
    if (!ready || !currentAuthentication(a) || !dirty || !draft || !validLimits(draft) || pending || needsReview || q.isError) return;
    void operation.run(async () => {
      try {
        const saved = policyResponse(await accountRequest('/admin/session-policy', 'PUT', { expected_revision: draft.revision, idle_timeout_seconds: draft.idle_timeout_seconds, absolute_timeout_seconds: draft.absolute_timeout_seconds }));
        if (!live.current || !currentAuthentication(a)) return;
        if (saved.revision !== draft.revision + 1 || saved.source !== 'saved' || saved.idle_timeout_seconds !== draft.idle_timeout_seconds || saved.absolute_timeout_seconds !== draft.absolute_timeout_seconds) throw new Error('Inconsistent session policy receipt');
        // A focus/refetch read may have started while PUT was in flight. Retire
        // that read before publishing the newer mutation receipt to the cache.
        await client.cancelQueries({ queryKey: key, exact: true });
        if (!live.current || !currentAuthentication(a)) return;
        client.setQueryData(key, saved); setDraft(undefined); setConflict(false);
      } catch (error) {
        if (live.current && currentAuthentication(a) && error instanceof ApiError && error.status === 409) setConflict(true);
        if (live.current && currentAuthentication(a) && error instanceof ApiError && error.status === 403) setDenied(true);
        throw error;
      }
    }, t('Policy saved for new logins.', '새 로그인에 적용할 정책을 저장했습니다.'));
  };
  return <section className="account-security"><header><p className="eyebrow">ACCESS MANAGEMENT</p><h1>{t('Session policy', '세션 유지 시간')}</h1></header>
    <p className="warning">{t('Applies from next login only. Existing sessions remain unchanged.', '다음 로그인부터 적용됩니다. 기존 세션은 변경되지 않습니다.')}</p>
    <p>{t('Server-enforced limits; no unlimited sessions or keepalive heartbeat. Idle time measures API inactivity, not mouse or keyboard inactivity. Automatic API polling counts as activity, but never extends the absolute deadline.', '서버가 제한 시간을 적용하며 무제한 세션이나 세션 유지용 하트비트는 없습니다. 비활동은 마우스·키보드가 아닌 API 요청 기준입니다. 자동 API 조회도 활동으로 계산되지만 최대 만료 시각은 연장하지 않습니다.')}</p>
    <p className="muted">{t('Longer limits increase exposure if a session is stolen. The extended preset is an explicit convenience tradeoff, not a recommended security default.', '제한 시간이 길면 세션 탈취 시 노출 시간이 늘어납니다. 확장 프리셋은 편의를 위한 선택이며 권장 보안 기본값이 아닙니다.')}</p>
    <button type="button" className="secondary" disabled={pending} onClick={() => void q.refetch()}>{t('Refresh policy', '정책 새로고침')}</button>
    <AccountNotice error={operation.error || (q.error ? safeAccountError(q.error) : undefined)} notice={draft || q.isError ? undefined : operation.notice} />
    {needsReview && <p className="warning">{t('The policy changed. Refresh policy, compare the applied values with your preserved draft, then explicitly accept the latest revision before saving. Refresh never overwrites your draft.', '정책이 변경되었습니다. 정책을 새로고침하고 적용된 값과 보존된 초안을 비교한 뒤 최신 리비전을 명시적으로 선택해야 저장할 수 있습니다. 새로고침은 초안을 덮어쓰지 않습니다.')}</p>}
    {q.data && <section className="panel"><h2>{q.isError ? t('Last confirmed policy', '마지막으로 확인된 정책') : t('Applied policy', '적용된 정책')}</h2><p>{q.data.source === 'bootstrap' ? t('Bootstrap policy', '초기 정책') : t('Saved policy', '저장된 정책')}</p><p>{t('Revision', '리비전')} {q.data.revision}</p><p>{t('Idle timeout', '비활동 제한 시간')}: {q.data.idle_timeout_seconds} {t('seconds', '초')} · {t('Absolute login lifetime', '최대 로그인 유지 시간')}: {q.data.absolute_timeout_seconds} {t('seconds', '초')}</p></section>}
    {value && <form className="panel account-form" method="post" onSubmit={e => { e.preventDefault(); save(); }}>
      <fieldset disabled={!ready || pending || q.isError}>
      <p role="status">{dirty ? t('Unsaved changes', '저장되지 않은 변경 사항') : t('No unsaved changes', '저장되지 않은 변경 사항 없음')}</p>
      <label>{t('Idle timeout', '비활동 제한 시간')}<select value={value.idle_timeout_seconds} disabled={pending} onChange={e => setDraft({ ...value, idle_timeout_seconds: Number(e.target.value) })}>{![1800, 3600, 7200, 14400].includes(value.idle_timeout_seconds) && <option value={value.idle_timeout_seconds}>{t(`Custom: ${value.idle_timeout_seconds} seconds`, `사용자 지정: ${value.idle_timeout_seconds}초`)}</option>}<option value={1800}>{t('30 minutes', '30분')}</option><option value={3600}>{t('1 hour', '1시간')}</option><option value={7200}>{t('2 hours', '2시간')}</option><option value={14400}>{t('4 hours', '4시간')}</option></select></label>
      <label>{t('Absolute login lifetime', '최대 로그인 유지 시간')}<select value={value.absolute_timeout_seconds} disabled={pending} onChange={e => setDraft({ ...value, absolute_timeout_seconds: Number(e.target.value) })}>{![43200, 86400, 172800].includes(value.absolute_timeout_seconds) && <option value={value.absolute_timeout_seconds}>{t(`Custom: ${value.absolute_timeout_seconds} seconds`, `사용자 지정: ${value.absolute_timeout_seconds}초`)}</option>}<option value={43200}>{t('12 hours', '12시간')}</option><option value={86400}>{t('24 hours', '24시간')}</option><option value={172800}>{t('48 hours', '48시간')}</option></select></label>
      <p className="muted">{t('Idle: 900–28800 seconds. Absolute: 3600–172800 seconds. Idle must not exceed absolute.', '비활동: 900~28800초. 최대 유지: 3600~172800초. 비활동 제한은 최대 유지 시간을 초과할 수 없습니다.')}</p>
      {!validLimits(value) && <p role="alert">{t('Idle timeout must not exceed the absolute lifetime.', '비활동 제한 시간은 최대 유지 시간을 초과할 수 없습니다.')}</p>}
      <button type="button" className="secondary" disabled={pending} onClick={() => setDraft({ ...value, idle_timeout_seconds: 7200, absolute_timeout_seconds: 86400 })}>{t('Use extended preset (2h / 24h)', '확장 프리셋 사용 (2시간 / 24시간)')}</button>
      {draft && <button type="button" className="secondary" disabled={pending || q.isError || (conflict && draft.revision === q.data?.revision)} onClick={() => { setDraft(undefined); setConflict(false); }}>{t('Discard draft', '초안 버리기')}</button>}
      {needsReview && draft && q.data && <button type="button" className="secondary" disabled={pending || q.isError || draft.revision === q.data.revision} onClick={() => { setDraft({ ...draft, revision: q.data.revision }); setConflict(false); }}>{t('Use latest revision for this draft', '이 초안에 최신 리비전 사용')}</button>}
      <button type="submit" disabled={!dirty || !validLimits(value) || pending || needsReview || q.isError}>{t('Save policy', '정책 저장')}</button>
      </fieldset>
    </form>}
  </section>;
}
