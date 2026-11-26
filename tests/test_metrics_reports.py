import json

from backend.app.routers import metrics as router


def test_network_report_and_simulator_report_keep_their_own_scores(tmp_path, monkeypatch):
    simulated_path = tmp_path / "metrics.json"
    simulated = {"source": "simulated", "anomaly_detection": {"recall": 0.25}}
    simulated_path.write_text(json.dumps(simulated), encoding="utf-8")
    benchmark_path = tmp_path / "metrics_real.json"
    benchmark_path.write_text(json.dumps({
        "source": "real:cicids2017",
        "classifier": {"attack_detection": {"recall": 0.8}},
    }), encoding="utf-8")
    monkeypatch.setattr(router.settings, "metrics_path", str(simulated_path))
    monkeypatch.setattr(router, "_correlation_selfcheck", dict)

    result = router.metrics()
    assert result["detection"]["source"] == "real:cicids2017"
    assert result["detection"]["attack_detection"]["recall"] == 0.8
    assert result["live_evaluation"] == simulated

    benchmark_path.write_text("[]", encoding="utf-8")
    result = router.metrics()
    assert result["detection"]["source"] == "unavailable"
    assert result["live_evaluation"] == simulated
