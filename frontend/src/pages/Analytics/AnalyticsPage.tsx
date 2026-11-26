import { useEffect, useState, type ReactNode } from 'react';
import { api, type BinaryScores, type MetricsResponse } from '../../api/client';
import { useLive } from '../../live/LiveContext';

const percentage = new Intl.NumberFormat(undefined, {
  style: 'percent',
  minimumFractionDigits: 2,
  maximumFractionDigits: 2,
});
const counts = new Intl.NumberFormat();
const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' });

function pct(value?: number | null) {
  return value != null && Number.isFinite(value) ? percentage.format(value) : '—';
}

function count(value?: number) {
  return value != null && Number.isFinite(value) ? counts.format(value) : '—';
}

function date(value?: string) {
  const parsed = value ? new Date(value) : null;
  return parsed && Number.isFinite(parsed.getTime()) ? dateFormat.format(parsed) : '—';
}

const datasetNames: Record<string, string> = {
  'real:cicids2017': 'CICIDS2017',
  'real:unsw': 'UNSW-NB15',
};

function displayLabel(value: string) {
  return value.replace(/(?:ï¿½|�)/g, '–').replaceAll('_', ' ')
    .replace(/^api\b/i, 'API').replace(/^./, first => first.toUpperCase());
}

function Metric({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs font-medium text-slate-600">{label}</dt>
      <dd className="mt-1 break-words text-lg font-semibold tabular-nums text-slate-900">{children}</dd>
    </div>
  );
}

function ScoreRow({ title, scores, falsePositiveRate }: {
  title: string;
  scores: BinaryScores;
  falsePositiveRate?: number | null;
}) {
  return (
    <div className="analytics-score-row grid gap-3 border-t border-slate-200 py-4 first:border-0">
      <h3 className="text-sm font-semibold text-slate-900">{title}</h3>
      <dl className="analytics-score-values grid grid-cols-2 gap-3">
        <Metric label="Precision">{pct(scores.precision)}</Metric>
        <Metric label="Recall">{pct(scores.recall)}</Metric>
        <Metric label="F1 score">{pct(scores.f1)}</Metric>
        <Metric label="False positive rate">{pct(falsePositiveRate ?? scores.false_positive_rate_benign)}</Metric>
      </dl>
    </div>
  );
}

function NetworkBenchmark({ report }: { report: MetricsResponse['detection'] }) {
  const dataset = report.source ? datasetNames[report.source] : undefined;
  const classes = Object.entries(report.per_class ?? {});
  return (
    <section className="analytics-report min-w-0 rounded-2xl border border-slate-200 bg-white/90 p-4 sm:p-6" aria-labelledby="benchmark-title">
      <h2 id="benchmark-title" className="text-lg font-semibold text-slate-900">Real network-flow benchmark</h2>
      {dataset ? <>
        <p className="mt-1 text-sm text-slate-600">
          {dataset} · offline evaluation · {count(report.n_test)} test flows
        </p>
        <p className="mt-2 text-xs leading-relaxed text-slate-600">
          Train {count(report.n_train)} · Validation {count(report.n_validation)} · Evaluated {date(report.evaluated_at)}
        </p>
        <p className="mt-2 text-xs text-slate-600">The scores below compare attack and benign flows on the held-out test split.</p>
        <div className="mt-4">
          {report.attack_detection && <ScoreRow title="Random Forest classifier" scores={report.attack_detection} />}
          {report.anomaly_detection && <ScoreRow title="Isolation Forest anomaly model" scores={report.anomaly_detection} falsePositiveRate={report.false_positive_rate_benign} />}
          {!report.attack_detection && !report.anomaly_detection && <p className="py-3 text-sm text-slate-600">Attack detection scores are unavailable in this report.</p>}
        </div>
        {classes.length > 0 && (
          <details className="mt-4 border-t border-slate-200 pt-3">
            <summary className="cursor-pointer text-sm font-semibold text-slate-900">Random Forest results by class</summary>
            <p className="mt-1 text-xs leading-relaxed text-slate-600">
              Accuracy {pct(report.accuracy)} · Macro F1 {pct(report.macro_f1)}. Class scores require at least one test example.
            </p>
            <div className="mt-3 overflow-x-auto rounded-xl border border-slate-200" tabIndex={0} role="region" aria-label="Random Forest results by class table">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 text-slate-700">
                  <tr>
                    <th scope="col" className="px-3 py-2">Class</th>
                    <th scope="col" className="px-3 py-2 text-right">Precision</th>
                    <th scope="col" className="px-3 py-2 text-right">Recall</th>
                    <th scope="col" className="px-3 py-2 text-right">F1 score</th>
                    <th scope="col" className="px-3 py-2 text-right">Test flows</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 text-slate-700">
                  {classes.map(([label, scores]) => scores && (
                    <tr key={label} className="tabular-nums">
                      <th scope="row" className="px-3 py-2 font-medium">{displayLabel(label)}</th>
                      <td className="px-3 py-2 text-right">{scores.support > 0 ? pct(scores.precision) : '—'}</td>
                      <td className="px-3 py-2 text-right">{scores.support > 0 ? pct(scores.recall) : '—'}</td>
                      <td className="px-3 py-2 text-right">{scores.support > 0 ? pct(scores.f1) : '—'}</td>
                      <td className="px-3 py-2 text-right">{count(scores.support)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </details>
        )}
        <details className="mt-4 border-t border-slate-200 pt-3 text-sm text-slate-700">
          <summary className="cursor-pointer font-semibold">How to read the scores</summary>
          <p className="mt-2 text-xs leading-relaxed text-slate-600">
            Precision is the share of predicted attacks that are attacks. Recall is the share of actual attacks caught.
            F1 balances precision and recall. The false positive rate is the share of benign flows flagged as attacks.
            Macro F1 averages the F1 of each class equally.
          </p>
          {report.note && <p className="mt-2 text-xs leading-relaxed text-slate-600">{report.note}</p>}
        </details>
      </> : (
        <p className="mt-2 text-sm text-slate-600">
          {report.source === 'unavailable'
            ? 'The saved dataset benchmark could not be read.'
            : 'No offline network-flow benchmark has been generated for this installation.'}
        </p>
      )}
    </section>
  );
}

export default function AnalyticsPage() {
  const [metrics, setMetrics] = useState<MetricsResponse | null>(null);
  const [error, setError] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const { stats, connected } = useLive();

  useEffect(() => {
    let active = true;
    api.metrics()
      .then(data => { if (active) setMetrics(data); })
      .catch(() => { if (active) setError(true); });
    return () => { active = false; };
  }, [attempt]);

  const application = metrics?.live_evaluation;
  const simulatedScores = application?.source === 'simulated' ? application.anomaly_detection : undefined;

  return (
    <div className="mx-auto max-w-[1200px] space-y-5 px-8 py-8">
      <header className="border-b border-slate-200 pb-4">
        <h1 className="font-serif text-3xl font-normal italic text-slate-900">Analytics</h1>
        <p className="mt-1 text-sm text-slate-600">Dataset benchmarks, live simulator counters, and correlation checks.</p>
      </header>

      {error && (
        <div className="rounded-2xl border border-slate-200 bg-white p-4">
          <p role="alert" className="text-sm text-slate-700">Could not load the evaluation reports from Nexora.</p>
          <button type="button" className="mt-2 rounded-lg border border-slate-200 px-3 py-2 text-sm font-semibold text-slate-700 hover:bg-slate-50"
            onClick={() => { setError(false); setAttempt(current => current + 1); }}>Retry</button>
        </div>
      )}
      {!metrics && !error && <p role="status" className="text-sm text-slate-600">Loading evaluation reports…</p>}
      {metrics && <NetworkBenchmark report={metrics.detection} />}

      <section className="rounded-2xl border border-slate-200 bg-white/90 p-4 sm:p-6" aria-labelledby="simulator-metrics-title">
        <h2 id="simulator-metrics-title" className="text-lg font-semibold text-slate-900">Live simulator activity</h2>
        <p className="mt-1 text-sm text-slate-600">
          {connected ? 'Connected to the local event simulator.' : 'Connecting to the local event simulator.'}
          {metrics && (metrics.runtime.ml_models_loaded
            ? ' Isolation Forest scores events. Rules decide which events get flagged.'
            : ' Rules flag events. The Isolation Forest model is unavailable.')}
        </p>
        <dl className="mt-4 grid grid-cols-2 gap-4 border-t border-slate-200 pt-4 md:grid-cols-4">
          <Metric label="Events processed">{connected ? count(stats.events) : '—'}</Metric>
          <Metric label="Flagged events">{connected ? count(stats.anomalies) : '—'}</Metric>
          <Metric label="Recorded incidents">{connected ? count(stats.active_threats) : '—'}</Metric>
          <Metric label="Peak processing time">
            {metrics && metrics.runtime.max_detection_latency_seconds > 0
              ? `${count(Math.round(metrics.runtime.max_detection_latency_seconds * 1000))} ms`
              : '—'}
          </Metric>
        </dl>
        <p className="mt-3 text-xs text-slate-600">Peak time includes detection, correlation and storage. It is recorded when this page loads.</p>
      </section>

      {metrics && <div className="grid min-w-0 gap-5 lg:grid-cols-2">
        <section className="analytics-report min-w-0 rounded-2xl border border-slate-200 bg-white/90 p-4 sm:p-6" aria-labelledby="application-evaluation-title">
          <h2 id="application-evaluation-title" className="text-base font-semibold text-slate-900">Application model on simulated events</h2>
          {simulatedScores ? <>
            <p className="mt-1 text-xs leading-relaxed text-slate-600">
              Isolation Forest scores on {count(application?.n_test)} held-out simulated events.
              {application?.generated_at && ` Evaluated ${date(application.generated_at)}.`}
            </p>
            <ScoreRow title="Anomaly score" scores={simulatedScores} />
            {Object.keys(simulatedScores.per_attack_recall ?? {}).length > 0 && <>
              <h3 className="border-t border-slate-200 pt-3 text-xs font-semibold text-slate-900">Recall by simulated attack</h3>
              <dl className="mt-2 space-y-2 text-xs">
                {Object.entries(simulatedScores.per_attack_recall ?? {}).map(([label, recall]) => (
                  <div key={label} className="flex justify-between gap-3">
                    <dt className="text-slate-600">{displayLabel(label)}</dt>
                    <dd className="font-semibold tabular-nums text-slate-900">{pct(recall)}</dd>
                  </div>
                ))}
              </dl>
            </>}
          </> : <p className="mt-2 text-sm text-slate-600">No application model evaluation report is available.</p>}
        </section>

        <section className="min-w-0 rounded-2xl border border-slate-200 bg-white/90 p-4 sm:p-6" aria-labelledby="correlation-checks-title">
          <h2 id="correlation-checks-title" className="text-base font-semibold text-slate-900">Simulated correlation checks</h2>
          <p className="mt-1 text-xs leading-relaxed text-slate-600">
            {count(metrics.correlation.correctly_reconstructed)} of {count(metrics.correlation.attacks_tested)} simulated scenarios produced one correctly typed incident.
          </p>
          <dl className="mt-3 divide-y divide-slate-100 text-xs">
            {Object.entries(metrics.correlation.per_type).map(([label, passed]) => (
              <div key={label} className="flex items-baseline justify-between gap-3 py-2">
                <dt className="text-slate-700">{displayLabel(label)}</dt>
                <dd className={`font-semibold ${passed ? 'text-emerald-700' : 'text-rose-700'}`}>{passed ? 'Reconstructed' : 'Missed'}</dd>
              </div>
            ))}
          </dl>
        </section>
      </div>}
    </div>
  );
}
