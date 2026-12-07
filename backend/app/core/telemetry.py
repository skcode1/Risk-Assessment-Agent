import logging

logger = logging.getLogger(__name__)


class _NoOpSpan:
    """No-op span stand-in so existing tracer call sites remain import-safe."""

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def set_attribute(self, *args, **kwargs):
        return self

    def record_exception(self, *args, **kwargs):
        return self


class _NoOpTracer:
    """No-op tracer stand-in (OpenTelemetry removed)."""

    def start_as_current_span(self, name, *args, **kwargs):
        return _NoOpSpan()


class _NoOpCounter:
    """No-op counter stand-in."""

    def add(self, *args, **kwargs):
        return None


class _NoOpHistogram:
    """No-op histogram stand-in."""

    def record(self, *args, **kwargs):
        return None


class TelemetryMetricsRegistry:
    """No-op metrics registry stand-in (OpenTelemetry removed)."""

    def __init__(self, meter=None):
        self.risk_assessment_counter = _NoOpCounter()
        self.scoring_duration_histogram = _NoOpHistogram()
        self.category_distribution_counter = _NoOpCounter()
        self.guardrail_violations_counter = _NoOpCounter()


def setup_telemetry(app=None, otlp_endpoint=None, enable_console_fallback=False):
    """No-op telemetry setup (OpenTelemetry removed)."""
    return


def get_tracer():
    """Returns a no-op tracer (OpenTelemetry removed)."""
    return _NoOpTracer()


def get_meter():
    """Returns a no-op meter (OpenTelemetry removed)."""
    return


# Global metrics registry instance (no-op)
telemetry_metrics = TelemetryMetricsRegistry()
