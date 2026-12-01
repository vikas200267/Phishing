from app.trusted_homepages import is_trusted_official_homepage
from app.api import apply_official_homepage_policy


def test_official_homepage_policy_is_narrow_and_auditable():
    assert is_trusted_official_homepage('https://github.com/')
    assert not is_trusted_official_homepage('https://github.com/login')
    assert not is_trusted_official_homepage('https://github.com.evil.example/')
    assert not is_trusted_official_homepage('http://github.com/')
    assert not is_trusted_official_homepage('https://github.com/?next=/')

    result = {'verdict': 'phishing', 'risk_score': 0.966, 'risk_band': 'high'}
    assert apply_official_homepage_policy(result, 'https://github.com/', 'model')
    assert result['verdict'] == 'benign'
    assert result['binary_verdict'] == 'benign'
    assert result['model_verdict'] == 'phishing'
    assert result['model_risk_score'] == 0.966
    assert result['risk_score'] is None
    assert not result['blocking_eligible']


def test_exact_threat_evidence_takes_precedence_over_homepage_policy():
    result = {'verdict': 'phishing', 'risk_score': 1.0}
    assert not apply_official_homepage_policy(result, 'https://github.com/', 'local_intel')
    assert result == {'verdict': 'phishing', 'risk_score': 1.0}


def test_nonpositive_phishtank_does_not_override_advisory_prediction(monkeypatch):
    from dataclasses import replace
    from fastapi.testclient import TestClient
    import app.api as api

    async def enrich_url(*args, **kwargs):
        return {'phishtank': {'in_database': True, 'verified': True, 'valid': False}}

    monkeypatch.setattr(api, 'settings', replace(api.settings, enrichment_enabled=True, remote_enrichment_admin_only=False, ml_blocking_enabled=False))
    monkeypatch.setattr(api, 'predict_urls', lambda urls, model: ([.99] * len(urls), 0, 0, ['model'] * len(urls), ['model'] * len(urls)))
    monkeypatch.setattr(api._intel, 'enrich_url', enrich_url)
    response = TestClient(api.app).post('/v1/predict', headers={'X-API-Key': 'test-inference-key'}, json={'url': 'https://ordinary.example/', 'enrich': True})
    assert response.status_code == 200
    assert response.json()['binary_verdict'] == 'unknown'
    assert response.json()['decision'] == 'ml_advisory_only_realworld_gate_required'
