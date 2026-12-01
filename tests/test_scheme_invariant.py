import numpy as np
import pandas as pd

from app.features import MODEL_FEATURE_NAMES
from app.train import build_arg_parser, component_predict, fit_components
from app.url_model import URLModelBundle, model_view_url


def test_scheme_invariant_view_preserves_host_path_query_and_port():
    left = 'http://example.com:8080/Path?next=%2Flogin'
    right = 'https://example.com:8080/Path?next=%2Flogin'
    assert model_view_url(left, True) == model_view_url(right, True)
    assert model_view_url(right, True) == left
    assert model_view_url(right, False) == right


def test_invariant_structured_features_do_not_encode_scheme():
    bundle = object.__new__(URLModelBundle)
    bundle.feature_names = MODEL_FEATURE_NAMES
    bundle.scheme_invariant = True
    features = bundle._structured(['http://example.org/path?q=1', 'https://example.org/path?q=1'])
    np.testing.assert_array_equal(features.iloc[0].to_numpy(), features.iloc[1].to_numpy())


def test_legacy_bundle_view_does_not_change():
    bundle = object.__new__(URLModelBundle)
    bundle.feature_names = MODEL_FEATURE_NAMES
    # Pickled legacy bundles have no scheme_invariant field.
    features = bundle._structured(['http://example.org/', 'https://example.org/'])
    assert not np.array_equal(features.iloc[0].to_numpy(), features.iloc[1].to_numpy())


def test_invariant_training_components_match_serving_components():
    args = build_arg_parser().parse_args([
        '--phishing', 'unused', '--legitimate', 'unused', '--scheme-invariant',
        '--trees', '3', '--lgb-trees', '3', '--extra-trees', '3', '--threads', '1',
        '--char-features', '300', '--word-features', '100', '--host-features', '200',
        '--svc-features', '200', '--charwb-features', '100',
    ])
    urls = [f'{"https" if i % 2 else "http"}://site{i}.example/path{i % 3}' for i in range(30)]
    frame = pd.DataFrame({'_normalized_url': urls, 'label': [i % 2 for i in range(30)]})
    models, vectors = fit_components(frame, args)
    bundle = URLModelBundle(models[0], models[1], models[2], models[3], models[4], models[5],
                            vectors[0], vectors[1], vectors[2], vectors[3], None, None, .5,
                            MODEL_FEATURE_NAMES, 'test', url_charwb_model=models[6],
                            url_charwb_vectorizer=vectors[4], scheme_invariant=True)
    np.testing.assert_allclose(component_predict(models, vectors, frame, scheme_invariant=True),
                               bundle.raw_components(urls), rtol=1e-6, atol=1e-7)
