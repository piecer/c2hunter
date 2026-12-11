import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { captureAuthentication, endAccountSession } from './authentication';
import { accountPage, accountRequest, safeAccountError, useAccountOperation, useSecurityText } from './accountSecurity';
import { AccountDialog, AccountNotice, AccountPagination } from './AccountWidgets';
type Session={id:string;created_at:number;last_seen_at:number;expires_at:number;current:boolean;idle_timeout_seconds?:number;absolute_timeout_seconds?:number;idle_expires_at?:number};
function isSession(v:unknown):v is Session {
 const s=v as Session;
 if (!s || typeof s.id!=='string' || !s.id || typeof s.current!=='boolean' || ![s.created_at,s.last_seen_at,s.expires_at].every(n=>typeof n==='number'&&Number.isFinite(n))) return false;
 // Missing metadata is legacy-compatible; present malformed metadata is not.
 for (const key of ['idle_timeout_seconds','absolute_timeout_seconds'] as const) {
  if (key in s && (typeof s[key]!=='number' || !Number.isSafeInteger(s[key]) || s[key]! <= 0)) return false;
 }
 if ('idle_expires_at' in s && (typeof s.idle_expires_at!=='number' || !Number.isFinite(s.idle_expires_at) || s.idle_expires_at < 0 || !Number.isFinite(new Date(s.idle_expires_at*1000).getTime()))) return false;
 return s.idle_timeout_seconds===undefined || s.absolute_timeout_seconds===undefined || s.idle_timeout_seconds<=s.absolute_timeout_seconds;
}
export default function AccountSessions(){
 const t=useSecurityText(),a=captureAuthentication(),operation=useAccountOperation();
 const [offset,setOffset]=useState(0),[target,setTarget]=useState<Session|'all'>();
 const q=useQuery({queryKey:['account-sessions',a.epoch,offset],queryFn:async()=>accountPage(await accountRequest(`/auth/sessions?limit=50&offset=${offset}`),isSession),retry:false});
 const confirm=()=>{if(!target)return;const selected=target;void operation.run(async()=>{await accountRequest('/auth/sessions/revoke','POST',selected==='all'?{}:{session_id:selected.id});setTarget(undefined);if(selected==='all'||selected.current)endAccountSession(a);else await q.refetch();},t('Session revoked.','세션을 취소했습니다.'));};
 return <section className="panel"><div className="section-heading"><h2>{t('Your sessions','내 세션')}</h2><button type="button" className="secondary" disabled={q.isFetching||operation.pending} onClick={()=>void q.refetch()}>{t('Refresh sessions','세션 새로고침')}</button></div><p className="muted">{t('Only your sessions are listed. Revoking the current or all sessions signs you out.','내 세션만 표시됩니다. 현재 세션 또는 모든 세션을 취소하면 로그아웃됩니다.')}</p>
  {q.isPending && <p role="status">{t('Loading sessions…','세션 불러오는 중…')}</p>}<AccountNotice error={operation.error || (q.error?safeAccountError(q.error):undefined)} notice={operation.notice}/>
  <p className="muted">{t('Each session keeps the limits issued at login. Automatic API polling counts as activity. The server enforces both deadlines; the earlier one ends the session. Refresh to see the latest inactivity deadline, not a live countdown.', '각 세션에는 로그인 시 발급된 제한 시간이 유지됩니다. 자동 API 조회도 활동으로 계산됩니다. 서버는 두 만료 시각 중 먼저 도달하는 시각에 세션을 종료합니다. 비활동 만료 시각은 실시간 카운트다운이 아니므로 새로고침하여 확인하세요.')}</p>
  {q.data&&!q.isError&&<ul className="account-list">{q.data.items.map(s=><li key={s.id}>
    <strong>{s.current?t('This session','현재 세션'):t('Other session','다른 세션')}</strong><code> {s.id}</code>
    <dl>
      <dt>{t('Created','생성')}</dt><dd>{new Date(s.created_at*1000).toLocaleString()}</dd>
      <dt>{t('Last seen','마지막 활동')}</dt><dd>{new Date(s.last_seen_at*1000).toLocaleString()}</dd>
      <dt>{t('Idle timeout at login','로그인 시 비활동 제한 시간')}</dt><dd>{s.idle_timeout_seconds === undefined ? t('Not reported','보고되지 않음') : `${s.idle_timeout_seconds} ${t('seconds','초')}`}</dd>
      <dt>{t('Absolute lifetime at login','로그인 시 최대 유지 시간')}</dt><dd>{s.absolute_timeout_seconds === undefined ? t('Not reported','보고되지 않음') : `${s.absolute_timeout_seconds} ${t('seconds','초')}`}</dd>
      <dt>{t('Inactivity deadline (server snapshot)','비활동 만료 시각 (서버 조회 기준)')}</dt><dd>{s.idle_expires_at === undefined ? t('Not reported','보고되지 않음') : new Date(s.idle_expires_at*1000).toLocaleString()}</dd>
      <dt>{t('Absolute expiry','최대 만료 시각')}</dt><dd>{new Date(s.expires_at*1000).toLocaleString()}</dd>
    </dl>
    <button type="button" disabled={operation.pending||q.isFetching} aria-label={t(`Revoke session ${s.id}`,`세션 취소 ${s.id}`)} onClick={()=>setTarget(s)}>{t('Revoke session','세션 취소')}</button>
  </li>)}</ul>}
  {q.data?.total===0&&<p>{t('No sessions on this page.','이 페이지에 세션이 없습니다.')}</p>}
  <AccountPagination offset={offset} total={q.isError?undefined:q.data?.total} count={q.data?.items.length??0} pending={q.isFetching||operation.pending} onChange={setOffset}/>
  <button type="button" className="danger" disabled={operation.pending} onClick={()=>setTarget('all')}>{t('Revoke all my sessions','내 모든 세션 취소')}</button>
  {target&&<AccountDialog title={t('Confirm session revocation','세션 취소 확인')} onClose={()=>setTarget(undefined)} pending={operation.pending}><p>{target==='all'?t('End all your sessions, including this browser?','이 브라우저를 포함한 모든 세션을 종료할까요?'):target.id}</p><AccountNotice error={operation.error}/><button type="button" className="danger" disabled={operation.pending} onClick={confirm}>{t('Confirm revocation','취소 확인')}</button></AccountDialog>}
 </section>;
}
