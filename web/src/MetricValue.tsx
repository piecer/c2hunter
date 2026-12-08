import { StructuredValue } from './AnalysisConfiguration';
import { localizedMetricValue } from './detectionLabels';

export default function MetricValue({ name, value }: { name: string; value: unknown }) {
  return   typeof value === 'object' && value !== null
    ? <StructuredValue value={value} field={name}/>
    : <>{name === 'detection_scope' && value === 'HOST' ? '호스트별 검사' : localizedMetricValue(value)}</>;
}
