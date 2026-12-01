"""Research-only, noncommercial DeepURLBench replay without visiting URLs."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import numpy as np
import pandas as pd
from app.policy import valid_http_url
from app.train import evaluate, url_series
from app.url_model import load_bundle
from scripts.realworld_eval import load_input_domains, load_training_domains, overlaps_training_domain


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def summary(labels, scores, threshold):
    if not len(labels):
        return {'rows': 0}
    result = evaluate(np.asarray(scores, dtype=float), np.asarray(labels, dtype=int), threshold)
    result['rows'] = len(labels)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--models', required=True, help='Comma-separated existing model versions')
    parser.add_argument('--test', type=Path, default=ROOT/'data/realworld/evaluations/deepurlbench_temporal/test.csv')
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--chunk-size', type=int, default=512)
    args = parser.parse_args()
    if args.chunk_size < 1:
        raise ValueError('chunk size must be positive')
    frame = pd.read_csv(args.test, low_memory=False)
    if not {'url', 'label', 'first_seen'}.issubset(frame.columns):
        raise ValueError('DeepURLBench test must have url, label and first_seen')
    labels = pd.to_numeric(frame['label'], errors='raise')
    if not labels.isin([0, 1]).all():
        raise ValueError('DeepURLBench test has non-binary labels')
    urls = url_series(frame).astype(str)
    valid = urls.map(valid_http_url)
    frame = frame.assign(_url=urls, label=labels.astype(int)).loc[valid].reset_index(drop=True)
    times = pd.to_datetime(frame['first_seen'], errors='coerce')
    if times.isna().any():
        raise ValueError('Test contains missing or invalid first_seen values')
    if times.dt.tz is not None:
        raise ValueError('Expected source timezone-naive first_seen timestamps')
    frame['_scheme'] = frame['_url'].map(lambda u: urlsplit(u).scheme.lower())
    models = {}
    for version in [v.strip() for v in args.models.split(',') if v.strip()]:
        inputs = load_input_domains(version) | load_training_domains(version)
        overlap = frame['_url'].map(lambda u: overlaps_training_domain(u, inputs))
        selected = frame.loc[~overlap].reset_index(drop=True)
        if selected.empty:
            raise ValueError(f'No disjoint URLs remain for {version}')
        path = ROOT/'models'/version/'model.joblib'
        metadata = json.loads((path.parent/'metadata.json').read_text(encoding='utf-8'))
        built_at = pd.to_datetime(metadata.get('created_at'), errors='coerce', utc=True)
        model = load_bundle(path)
        all_urls = selected['_url'].tolist()
        scores = np.concatenate([model.predict_proba(all_urls[i:i+args.chunk_size]) for i in range(0, len(all_urls), args.chunk_size)])
        y = selected['label'].to_numpy()
        schemes = selected['_scheme'].to_numpy()
        baseline = (schemes == 'http').astype(float)
        models[version] = {
            'model_sha256': digest(path), 'threshold': float(model.threshold),
            'model_created_at': built_at.isoformat() if not pd.isna(built_at) else None,
            'model_created_after_benchmark_end': bool(built_at.date() > times.max().date()) if not pd.isna(built_at) else None,
            'recorded_input_domain_count': len(inputs), 'valid_rows_excluded_for_input_domain_overlap': int(overlap.sum()),
            'rows_scored': len(selected), 'metrics': summary(y, scores, float(model.threshold)),
            'scheme_only_http_phishing_baseline': summary(y, baseline, .5),
            'by_scheme': {s: summary(y[schemes == s], scores[schemes == s], float(model.threshold)) for s in ('http', 'https')},
            'class_scheme_counts': {str(label): {s: int(((y == label) & (schemes == s)).sum()) for s in ('http', 'https')} for label in (0, 1)},
        }
    if not models:
        raise ValueError('At least one model is required')
    report = {'generated_at': datetime.now(timezone.utc).isoformat(),
              'source': 'DeepURLBench', 'source_url': 'https://huggingface.co/datasets/DeepInstinct/DeepURLBench',
              'license': 'CC BY-NC 4.0; research/noncommercial diagnostic only',
              'input_sha256': digest(args.test), 'source_rows': len(urls),
              'invalid_url_rows_excluded': int((~valid).sum()),
              'valid_first_seen_min': times.min().isoformat(), 'valid_first_seen_max': times.max().isoformat(),
              'timestamp_semantics': 'Source first_seen timestamps are timezone-naive; model dates are compared by calendar day.',
              'models': models, 'urls_visited': False,
              'limitations': ['Reused historical diagnostic, not an independent final acceptance test.', 'Models created after the benchmark period were not evaluated prospectively; this replay does not temporally qualify them.', 'Different models may have different denominators after conservative input-domain exclusion.', 'No claim of current traffic or production readiness.']}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2), encoding='utf-8')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
