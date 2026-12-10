import { useId, useLayoutEffect, useRef, useState, useSyncExternalStore } from 'react';
import { parseFlowFilterText, serializeFlowFilterText, type FlowFilterSet } from './flowFilterText';
import { useReportLanguage } from './reportLanguageContext';
import { captureAuthentication } from './authentication';
import { readFlowPresets, writeFlowPresets, type FlowFilterPreset } from './flowFilterPresets';
import './FlowFilterReuse.css';

type Props = { draft: FlowFilterSet; onApply: (filters: FlowFilterSet) => void };
const subscribe = (changed: () => void) => {
  window.addEventListener('c2hunter-auth-changed', changed);
  return () => window.removeEventListener('c2hunter-auth-changed', changed);
};
export default function FlowFilterReuse(props: Props) {
  const scope = useSyncExternalStore(subscribe, () => captureAuthentication().identityScope ?? 'browser');
  return <FilterEditor key={scope} {...props} scope={scope}/>;
}

function FilterEditor({ draft, onApply, scope }: Props & { scope: string }) {
  const language = useReportLanguage();
  const t = (en: string, ko: string) => language === 'ko' ? ko : en;
  const id = useId();
  const [text, setText] = useState<string | null>(null);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [saved, setSaved] = useState<{ presets: FlowFilterPreset[]; error: string }>(() => {
    try { return { presets: readFlowPresets(scope), error: '' }; }
    catch { return { presets: [], error: t('Saved filters could not be read. Existing storage has not been changed; text copy/apply still works.', '저장 필터를 읽을 수 없습니다. 기존 저장 데이터는 변경하지 않았으며 텍스트 복사·적용은 계속 사용할 수 있습니다.') }; }
  });
  const [name, setName] = useState('');
  const [selected, setSelected] = useState('');
  const input = useRef<HTMLTextAreaElement>(null);
  const generation = useRef(0);
  let builderText = '';
  try { builderText = serializeFlowFilterText(draft); } catch { /* Invalid builder drafts remain editable. */ }
  const value = text ?? builderText;
  useLayoutEffect(() => () => { generation.current += 1; }, [value]);
  const save = (replace = false) => {
    generation.current += 1; setError(''); setNotice('');
    try {
      const canonical = serializeFlowFilterText(parseFlowFilterText(value));
      const trimmed = name.trim();
      if (!trimmed || trimmed.length > 80) throw new Error(t('Enter a preset name (1–80 characters).', '필터 이름을 1~80자로 입력하세요.'));
      const latest = readFlowPresets(scope);
      const exists = latest.some(preset => preset.name === trimmed);
      if (exists && !replace) throw new Error(t('Name already exists. Choose another name or use Replace named preset.', '같은 이름이 있습니다. 다른 이름을 사용하거나 같은 이름 덮어쓰기를 누르세요.'));
      if (!exists && replace) throw new Error(t('The named preset no longer exists. Save it as new.', '해당 이름의 저장 필터가 없습니다. 새로 저장하세요.'));
      if (!exists && latest.length >= 30) throw new Error(t('Limit: 30 saved presets. Delete an unused preset first.', '최대 30개까지 저장할 수 있습니다. 사용하지 않는 필터를 먼저 삭제하세요.'));
      const next = exists ? latest.map(preset => preset.name === trimmed ? { name: trimmed, text: canonical } : preset) : [...latest, { name: trimmed, text: canonical }];
      writeFlowPresets(scope, next);
      setSaved({ presets: next, error: '' }); setSelected(trimmed); setName(trimmed);
      setNotice(t('Preset saved in this browser.', '이 브라우저에 필터를 저장했습니다.'));
    } catch (failure) {
      setError(t('Preset not saved: ', '필터 저장 실패: ') + (failure instanceof Error ? failure.message : String(failure)));
    }
  };
  const operatePreset = (remove = false) => {
    setError(''); setNotice(''); generation.current += 1;
    try {
      const latest = readFlowPresets(scope);
      const preset = latest.find(item => item.name === selected);
      if (!preset) throw new Error(t('Preset is no longer available. Reopen this panel to refresh.', '저장 필터가 더 이상 없습니다. 화면을 다시 열어 목록을 갱신하세요.'));
      if (remove) {
        const next = latest.filter(item => item.name !== selected);
        writeFlowPresets(scope, next);
        setSaved({ presets: next, error: '' }); setSelected('');
        setNotice(t('Saved preset deleted. Applied filters are unchanged.', '저장 필터를 삭제했습니다. 적용 중인 조건은 바뀌지 않습니다.'));
      } else {
        setSaved({ presets: latest, error: '' }); setText(preset.text); setName(preset.name);
        setNotice(t('Preset loaded as text. Select Apply text to run it.', '필터를 텍스트로 불러왔습니다. 실행하려면 텍스트 적용을 누르세요.'));
      }
    } catch (failure) {
      setError(t('Preset operation failed: ', '저장 필터 작업 실패: ') + (failure instanceof Error ? failure.message : String(failure)));
    }
  };
  const copy = async () => {
    const owner = ++generation.current;
    setNotice('');
    setError('');
    try {
      parseFlowFilterText(value);
    } catch (failure) {
      setError(t('Invalid filter text: ', '필터 텍스트 오류: ') + (failure instanceof Error ? failure.message : String(failure)));
      return;
    }
    try {
      await navigator.clipboard.writeText(value);
      if (owner === generation.current) setNotice(t('Filter text copied.', '필터 텍스트를 복사했습니다.'));
    } catch {
      if (owner !== generation.current) return;
      input.current?.focus();
      input.current?.select();
      setNotice(t('Clipboard unavailable. The text is selected; press Ctrl+C or ⌘C to copy.', '클립보드를 사용할 수 없습니다. 선택된 텍스트를 Ctrl+C 또는 ⌘C로 복사하세요.'));
    }
  };
  const apply = () => {
    generation.current += 1; setNotice('');
    try {
      const filters = parseFlowFilterText(value);
      onApply(filters);
      setText(null);
      setError('');
      setNotice(t('Text filters applied.', '텍스트 필터를 적용했습니다.'));
    } catch (failure) {
      setError(t('Invalid filter text: ', '필터 텍스트 오류: ') + (failure instanceof Error ? failure.message : String(failure)));
    }
  };
  return <details className="flow-filter-reuse">
    <summary>{t('Filter text & saved presets', '필터 텍스트 · 저장된 필터')}</summary>
    <p>{t('Copy or paste the complete filter set. Apply text replaces all include/exclude groups and returns to page 1. Editing text does not run a query.', '필터 전체를 복사하거나 붙여넣으세요. 텍스트 적용은 포함·제외 조건 전체를 교체하고 1페이지로 이동합니다. 입력 중에는 조회하지 않습니다.')}</p>
    <label htmlFor={id}>{t('Filter text (JSON)', '필터 텍스트 (JSON)')}</label>
    <textarea ref={input} id={id} rows={9} spellCheck={false} value={value} onChange={event => { generation.current += 1; setText(event.target.value); setError(''); setNotice(''); }}/>
    <div className="row-actions">
      <button type="button" className="secondary" onClick={() => { generation.current += 1; setText(null); setError(''); setNotice(''); }}>{t('Use builder filters', '화면 조건 가져오기')}</button>
      <button type="button" className="secondary" onClick={copy}>{t('Copy filter text', '필터 텍스트 복사')}</button>
      <button type="button" onClick={apply}>{t('Apply text', '텍스트 적용')}</button>
    </div>
    <p className="muted">{t('Builder drafts are shown until you edit or load text. Copy/save use the text above, including unapplied changes. Use builder filters to discard text edits.', '직접 편집하거나 저장 필터를 불러오기 전에는 화면의 조건 초안을 표시합니다. 복사·저장은 미적용 변경을 포함한 위 텍스트를 사용합니다. 텍스트 편집을 버리려면 화면 조건 가져오기를 누르세요.')}</p>
    <div className="flow-preset-controls">
      <label>{t('Preset name', '저장 필터 이름')}<input value={name} maxLength={80} onChange={event => setName(event.target.value)}/></label>
      <div className="row-actions"><button type="button" onClick={() => save()}>{t('Save new preset', '새 필터 저장')}</button>{saved.presets.some(preset => preset.name === name.trim()) && <button type="button" className="secondary" onClick={() => save(true)}>{t('Replace named preset', '같은 이름 덮어쓰기')}</button>}</div>
      <label>{t('Saved presets', '저장된 필터')}<select value={selected} onChange={event => setSelected(event.target.value)}><option value="">{t('Choose a preset', '저장 필터 선택')}</option>{saved.presets.map(preset => <option key={preset.name} value={preset.name}>{preset.name}</option>)}</select></label>
      <div className="row-actions"><button type="button" className="secondary" disabled={!selected} onClick={() => operatePreset()}>{t('Load preset text', '저장 필터 불러오기')}</button><button type="button" className="secondary" disabled={!selected} onClick={() => operatePreset(true)}>{t('Delete selected preset', '선택한 저장 필터 삭제')}</button></div>
    </div>
    <p className="muted">{t('Up to 30 presets, stored only in this browser for the current account (legacy login: shared browser storage). Not synchronized to the server; browser-data removal deletes them. Export text for backup or sharing.', '최대 30개를 현재 계정의 이 브라우저에만 저장합니다(레거시 로그인: 브라우저 공용 저장소). 서버에 동기화하지 않으며 브라우저 데이터 삭제 시 사라집니다. 백업·공유에는 텍스트 복사를 사용하세요.')}</p>
    <details><summary>{t('Text format help', '텍스트 형식 안내')}</summary><p>{t('version must be 1. include/exclude are arrays of groups. Conditions in a group use AND; include groups use OR; any exclusion wins. Empty arrays explicitly select all flows.', 'version은 1이며 include/exclude는 조건 그룹 배열입니다. 그룹 내부는 AND, 포함 그룹 간에는 OR, 제외 조건은 우선 적용됩니다. 두 배열을 비우면 전체 flow를 선택합니다.')}</p><p>candidate_ip · direction · protocol · port · source_port · destination_port · has_payload</p><p>{t('Ports: 0–65535. has_payload: true (omit for any payload state). Endpoint: IPv4/IPv6 or CIDR. Direction: INBOUND / OUTBOUND / BIDIRECTIONAL / UNKNOWN. Maximum 20 groups per side, 32,768 characters.', '포트: 0~65535. has_payload: true(생략 시 페이로드 유무 무관). IP: IPv4/IPv6 또는 CIDR. 방향: INBOUND / OUTBOUND / BIDIRECTIONAL / UNKNOWN. 포함·제외 각각 최대 20그룹, 텍스트 최대 32,768자.')}</p></details>
    {saved.error && <p role="alert">{saved.error}</p>}
    {notice && <p role="status">{notice}</p>}
    {error && <p role="alert">{error}</p>}
  </details>;
}
