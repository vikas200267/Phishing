import csv
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import app.local_intel as intel


def test_only_fresh_valid_positive_rows_are_actionable(monkeypatch, tmp_path):
    now = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
    feed = tmp_path/'openphish.csv'
    rows = [
        ('https://fresh.example/a', '1', now - timedelta(seconds=5)),
        ('https://older.example/a', '1', now - timedelta(seconds=20)),
        ('https://stale.example/a', '1', now - timedelta(seconds=40)),
        ('https://fractional.example/a', '1.9', now),
        ('https://untimed.example/a', '1', None),
        ('ftp://invalid.example/a', '1', now),
        ('https://future.example/a', '1', now + timedelta(minutes=6)),
    ]
    with feed.open('w', newline='', encoding='utf-8') as stream:
        writer = csv.writer(stream)
        writer.writerow(['url', 'label', 'collected_at'])
        writer.writerows((url, label, timestamp.isoformat() if timestamp else '') for url, label, timestamp in rows)
    with monkeypatch.context() as patch:
        patch.setattr(intel, 'PHISHING_FEED_PATH', feed)
        patch.setattr(intel, 'URLHAUS_FEED_PATH', tmp_path/'missing.csv')
        patch.setattr(intel, 'settings', replace(intel.settings, local_intel_max_age_seconds=30))
        patch.setattr(intel, '_utcnow', lambda: now)
        meta = intel.reload_local_intel()
        assert meta['sources'][0]['fresh_rows'] == 2
        assert intel.local_phishing('https://fresh.example/a')
        assert intel.local_phishing('https://older.example/a')
        for url, _, _ in rows[2:]:
            assert not intel.local_phishing(url)
        # The older entry expires first, despite a newer row in the same file.
        patch.setattr(intel, '_utcnow', lambda: now + timedelta(seconds=11))
        assert not intel.local_phishing('https://older.example/a')
        assert intel.local_phishing('https://fresh.example/a')
        patch.setattr(intel, '_utcnow', lambda: now + timedelta(seconds=26))
        assert not intel.local_phishing('https://fresh.example/a')
        assert intel.local_intel_metadata()['stale'] is True
    intel.reload_local_intel()
