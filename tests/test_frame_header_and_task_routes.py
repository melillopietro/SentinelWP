"""X-Frame-Options agrees with the CSP; every Celery task reaches its queue
through task_routes (the deprecated `queue=` task attribute is not used)."""
import warnings


def test_frame_options_matches_csp_frame_ancestors():
    import app as flask_app_module

    resp = flask_app_module.app.test_client().get("/health")
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in resp.headers["Content-Security-Policy"]


def test_every_task_is_routed_to_its_queue_without_deprecated_attributes():
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        from core.tasks.celery_app import celery_app
        import core.tasks.intel_tasks  # noqa: F401
        import core.tasks.maintenance_tasks  # noqa: F401
        import core.tasks.remediation_tasks  # noqa: F401
        import core.tasks.scan_tasks  # noqa: F401

    def queue(name):
        q = celery_app.amqp.router.route({}, name).get("queue")
        return getattr(q, "name", q)

    tasks = sorted(t for t in celery_app.tasks if t.startswith("core."))
    assert len(tasks) == 13
    for name in tasks:
        expected = "scan" if ".scan_tasks." in name else "intel" if ".intel_tasks." in name else "maintenance"
        assert queue(name) == expected, name
