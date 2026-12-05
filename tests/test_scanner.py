from pqc_assess.models import ScanResult


def test_scan_result_defaults():
    r = ScanResult(host="example.com")
    assert r.port == 443
    assert r.reachable is False
    assert r.quantum_vulnerable_cert is True
