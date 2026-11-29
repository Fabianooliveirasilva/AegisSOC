"""App factory used only by the real-HTTP QA tests: the production factory plus one failing route."""

from aegissoc.main import create_app as _create


def create_app():  # type: ignore[no-untyped-def]
    app = _create()

    @app.get("/qa/boom")
    async def boom() -> None:
        raise RuntimeError("secret=hunter2 host=10.9.8.7 Traceback")

    return app
