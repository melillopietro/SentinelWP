"""Blueprint that keeps the application's historical endpoint names.

A normal Blueprint prefixes endpoints with its name ("findings.findings_list"),
which would break every ``url_for("findings_list")`` in templates, code and
tests, plus the ``request.endpoint`` checks in base.html. Routes moved out of
app.py into blueprints therefore register their rules on the app with the
original endpoint name, through the blueprint's deferred registration. The
blueprint still groups the routes and is registered with
``app.register_blueprint`` like any other.
"""
from flask import Blueprint


class LegacyEndpointBlueprint(Blueprint):
    def add_url_rule(self, rule, endpoint=None, view_func=None, provide_automatic_options=None, **options):
        if endpoint is None and view_func is not None:
            endpoint = view_func.__name__
        if endpoint and "." in endpoint:
            raise ValueError("Legacy endpoints must not contain a dot.")

        def _register(state):
            url = rule
            if state.url_prefix:
                url = state.url_prefix.rstrip("/") + "/" + rule.lstrip("/") if rule else state.url_prefix
            state.app.add_url_rule(
                url, endpoint, view_func,
                provide_automatic_options=provide_automatic_options, **options,
            )

        self.record(_register)
