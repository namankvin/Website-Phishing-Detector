from backend.app.schemas import Verdict
from backend.app.services.scoring import score_signals, verdict_for_score
from backend.app.services.signals import DetectedSignal


def make_signal(code: str, points: int, category: str = "url_domain") -> DetectedSignal:
    return DetectedSignal(
        code=code,
        category=category,
        severity="medium",
        points=points,
        title=code,
        description=f"Evidence for {code}",
    )


def test_duplicate_signal_codes_are_counted_once() -> None:
    result = score_signals([make_signal("DUPLICATE", 7), make_signal("DUPLICATE", 7)])

    assert result.score == 7
    assert len(result.reasons) == 1


def test_strongest_duplicate_is_kept() -> None:
    result = score_signals([make_signal("REPEATED", 4), make_signal("REPEATED", 9)])

    assert result.score == 9
    assert result.reasons[0].score_contribution == 9


def test_url_category_is_capped_at_twenty() -> None:
    result = score_signals(
        [make_signal("ONE", 15), make_signal("TWO", 15), make_signal("THREE", 15)]
    )

    assert result.score == 20
    assert result.breakdown["url_domain"] == 20
    assert sum(reason.score_contribution for reason in result.reasons) == 20


def test_score_is_bounded_across_categories() -> None:
    signals = [
        make_signal("URL", 100, "url_domain"),
        make_signal("REP", 100, "reputation"),
        make_signal("FORM", 100, "forms_content"),
        make_signal("REDIRECT", 100, "redirects"),
        make_signal("SCRIPT", 100, "scripts_downloads"),
    ]

    assert score_signals(signals).score == 100


def test_incomplete_zero_score_is_unknown_not_safe() -> None:
    result = score_signals([], analysis_complete=False)

    assert result.verdict == Verdict.UNKNOWN
    assert result.malicious is False


def test_complete_zero_score_can_be_safe() -> None:
    assert score_signals([], analysis_complete=True).verdict == Verdict.SAFE


def test_verdict_thresholds() -> None:
    assert verdict_for_score(19, analysis_complete=True) == Verdict.SAFE
    assert verdict_for_score(20, analysis_complete=True) == Verdict.LOW_RISK
    assert verdict_for_score(40, analysis_complete=True) == Verdict.SUSPICIOUS
    assert verdict_for_score(60, analysis_complete=True) == Verdict.DANGEROUS
    assert verdict_for_score(80, analysis_complete=True) == Verdict.CRITICAL


def test_confirmed_evidence_can_apply_a_score_floor() -> None:
    signal = DetectedSignal(
        code="CONFIRMED",
        category="reputation",
        severity="critical",
        points=40,
        score_floor=80,
        title="Confirmed threat",
        description="A provider confirmed this threat.",
    )
    result = score_signals([signal])

    assert result.score == 80
    assert result.breakdown["reputation"] == 40
    assert result.breakdown["confirmed_evidence_floor"] == 40

