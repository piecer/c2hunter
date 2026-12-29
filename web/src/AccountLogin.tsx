import { useEffect, useState, type FormEvent } from 'react';
import { Navigate } from 'react-router-dom';
import { api } from './api';
import { accountState, captureAuthentication, currentAuthentication, hasAuthentication, initializeAccountAuthentication, loginAccount, setAuthentication } from './authentication';
import { Icon, Wordmark } from './ConsoleIcons';
import ReportLanguageScope, { ReportLanguageSelector } from './ReportLanguage';
import { useReportLanguage } from './reportLanguageContext';
import './accountSecurity.css';

export default function AccountLogin() { return <ReportLanguageScope showControl={false}><LoginForm/></ReportLanguageScope>; }

function RadarArtwork() {
  return <svg className="login-radar" viewBox="-200 -200 400 400" fill="none" aria-hidden="true">
    <defs>
      <linearGradient id="sweep" x2="1" y2="0"><stop stopColor="#53eec0" stopOpacity="0"/><stop offset="1" stopColor="#53eec0" stopOpacity=".32"/></linearGradient>
    </defs>
    <g stroke="#7edfd4" strokeOpacity=".26">
      {[42, 82, 122, 162].map(radius => <circle key={radius} r={radius}/>)}
      <circle r="172" strokeDasharray="1 5" strokeWidth="5"/>
      <path d="M-188 0H188M0-188V188M-120-120l240 240M120-120l-240 240" strokeDasharray="3 5"/>
    </g>
    <path d="M0 0V-162A162 162 0 0 1 146-70Z" fill="url(#sweep)"/>
    <path d="M0 0 146-70" stroke="#78f5ce" strokeWidth="2"/>
    <path d="M-157-40A162 162 0 0 1-80-141M45 156A162 162 0 0 0 152 56" stroke="#79baff" strokeWidth="2"/>
    {[[0, 0], [54, -60], [119, -79], [-92, -30], [-74, 98], [37, 53]].map(([x, y]) => <g key={x} transform={`translate(${x} ${y})`} fill={x < 0 ? '#95bfff' : '#82ffd8'}>
      <circle r="12" opacity=".13"/><circle r="4"/>
    </g>)}
  </svg>;
}
function LoginForm() {
  const language = useReportLanguage(), t = (en: string, ko: string) => language === 'ko' ? ko : en;
  const [, update] = useState(0);
  const [username, setUsername] = useState(''), [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false), [error, setError] = useState('');
  const state = accountState(), authority = captureAuthentication();
  useEffect(() => {
    const changed = () => update(value => value + 1);
    window.addEventListener('c2hunter-auth-changed', changed);
    return () => window.removeEventListener('c2hunter-auth-changed', changed);
  }, []);
  useEffect(() => {
    if (state.status === 'legacy' || state.status === 'anonymous' && state.accountLoginEnabled && !state.csrfToken) void initializeAccountAuthentication();
  }, [state.status, state.csrfToken, state.accountLoginEnabled]);
  if (hasAuthentication(authority)) return <Navigate to={authority.user?.must_change_password ? '/account' : '/'} replace/>;
  const ready = state.status === 'anonymous' && (state.accountLoginEnabled && Boolean(state.csrfToken) || state.devLoginEnabled);
  const submit = async (event: FormEvent) => {
    event.preventDefault(); if (!ready || busy) return;
    setBusy(true); setError('');
    const captured = captureAuthentication();
    try {
      if (state.accountLoginEnabled) await loginAccount(username, password);
      else if (state.devLoginEnabled) {
        const result = await api.post<{access_token: string}>('/auth/dev-login', {username});
        if (currentAuthentication(captured)) { setAuthentication(result.access_token); await initializeAccountAuthentication(); }
      }
    } catch {
      if (currentAuthentication(captured)) setError(t('Sign-in failed. Check your credentials or try again later.', '로그인 실패. 자격 증명을 확인하거나 나중에 다시 시도하세요.'));
    } finally { setPassword(''); setBusy(false); }
  };
  return <main lang={language} className="login account-login"><div className="login-workspace">
    <div className="login-visual">
      <div className="brand"><Wordmark/></div>
      <RadarArtwork/>
      <p>{t('Network traffic analysis', '네트워크 트래픽 분석')}</p>
    </div>
    <div className="login-controls">
    <div className="network-report-language"><ReportLanguageSelector/></div>
    <form method="post" action="/api/v1/auth/login" className="account-form" onSubmit={submit}>
    <h1>{t('Sign in to C2Hunter', 'C2Hunter 로그인')}</h1>
    <p className="muted">{t('Use your administrator-provisioned account. Sessions are private to this browser.', '관리자가 발급한 계정을 사용하세요. 세션은 이 브라우저에서만 사용됩니다.')}</p>
    <label>{t('Username','사용자 이름')}<input name="username" autoComplete="username" value={username} onChange={event => setUsername(event.target.value)} maxLength={64} pattern={'[A-Za-z0-9_.@\\-]+'} required/></label>
    {!state.devLoginEnabled && <label>{t('Password','비밀번호')}<input name="password" type="password" autoComplete="current-password" value={password} onChange={event => setPassword(event.target.value)} maxLength={256} required/></label>}
    {state.status === 'loading' && <p role="status">{t('Checking secure sign-in…','보안 로그인 확인 중…')}</p>}
    {state.error && state.status === 'unavailable' && <p role="alert">{t('Authentication is unavailable. Ask an administrator to check account setup.', '인증을 사용할 수 없습니다. 관리자에게 계정 설정 확인을 요청하세요.')} <code>{state.error}</code></p>}
    {error && <p role="alert">{error}</p>}
    <button type="submit" disabled={!ready || busy}>{busy ? t('Signing in…','로그인 중…') : state.devLoginEnabled ? t('Development login','개발 로그인') : t('Sign in','로그인')}</button>
    <button type="button" className="quiet" disabled={busy || state.status === 'loading'} onClick={() => {setError('');void initializeAccountAuthentication();}}><Icon name="history"/>{t('Retry secure connection','보안 연결 다시 확인')}</button>
    {!state.accountLoginEnabled && !state.devLoginEnabled && state.status === 'anonymous' && <p role="status">{t('Account login is disabled. Use the explicitly configured service authentication client.', '계정 로그인이 비활성화되어 있습니다. 명시적으로 구성된 서비스 인증 클라이언트를 사용하세요.')}</p>}
    </form>
    </div>
  </div></main>;
}
