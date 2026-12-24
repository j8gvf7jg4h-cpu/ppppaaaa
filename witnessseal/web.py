"""Local Flask demo for WitnessSeal (single-page dashboard, no CDN, no external calls).

Run with::

    python -m witnessseal.cli serve --port 8050

Everything is synthetic.  The UI drives the same engine the tests and the
benchmark use.
"""

from __future__ import annotations

import argparse
import threading

from flask import Flask, Response, jsonify, request, send_from_directory

from .engine import WitnessSeal

_LOCK = threading.Lock()


def create_app(engine: WitnessSeal | None = None) -> Flask:
    app = Flask(__name__)
    store: dict = {"engine": engine}

    def eng() -> WitnessSeal:
        if store["engine"] is None:
            store["engine"] = WitnessSeal()
        return store["engine"]

    def respond(**extra):
        e = eng()
        return jsonify({"ok": True, "state": e.state(), **extra})

    @app.get("/")
    def index():
        return send_from_directory(app.template_folder, "dashboard.html")

    @app.get("/api/state")
    def api_state():
        return respond()

    @app.post("/api/reset")
    def api_reset():
        with _LOCK:
            store["engine"] = WitnessSeal()
        return respond()

    @app.post("/api/journey")
    def api_journey():
        body = request.get_json(silent=True) or {}
        kind = body.get("kind", "normal")
        with _LOCK:
            j = eng().start_journey(kind)
        return respond(journey=j)

    @app.post("/api/checkin")
    def api_checkin():
        body = request.get_json(silent=True) or {}
        with _LOCK:
            res = eng().respond_checkin(bool(body.get("okay", True)))
        return respond(checkin=res)

    @app.post("/api/activate")
    def api_activate():
        body = request.get_json(silent=True) or {}
        method = body.get("method", "triple_tap")
        with _LOCK:
            res = eng().activate(method)
        return respond(activation={"decoy": res.get("decoy"), "armed": res.get("armed"), "already_armed": res.get("already_armed")})

    @app.post("/api/cancel")
    def api_cancel():
        body = request.get_json(silent=True) or {}
        with _LOCK:
            res = eng().cancel(str(body.get("pin", "")))
        return respond(cancel=res)

    @app.post("/api/advance")
    def api_advance():
        body = request.get_json(silent=True) or {}
        seconds = float(body.get("seconds", 16))
        with _LOCK:
            res = eng().advance(seconds)
        return respond(advance=res)

    @app.post("/api/network")
    def api_network():
        body = request.get_json(silent=True) or {}
        with _LOCK:
            res = eng().set_network(bool(body.get("online", True)))
        return respond(network=res)

    @app.post("/api/sync")
    def api_sync():
        with _LOCK:
            res = eng().sync()
        return respond(sync=res)

    @app.post("/api/ack")
    def api_ack():
        body = request.get_json(silent=True) or {}
        with _LOCK:
            res = eng().acknowledge(recipient_id=body.get("recipient_id"), message_id=body.get("message_id"))
        return respond(ack=res)

    @app.post("/api/stage")
    def api_stage():
        body = request.get_json(silent=True) or {}
        kind = body.get("kind", "witness_note")
        with _LOCK:
            e = eng()
            if kind == "audio_stub":
                content = _synthetic_audio_stub()
                meta = {"synthetic": True, "label": "audio stub (synthetic placeholder)"}
            else:
                text = str(body.get("text") or "Pre-staged note: if this record is opened, please contact my two trusted contacts and keep this chronology intact.")
                content = text.encode("utf-8")
                meta = {"synthetic": True, "label": "staged note"}
            res = e.stage_evidence(kind, content, meta=meta)
        return respond(staged=res)

    @app.post("/api/anchor")
    def api_anchor():
        with _LOCK:
            res = eng().anchor_now("dashboard checkpoint")
        return respond(anchor=res)

    @app.post("/api/verify")
    def api_verify():
        with _LOCK:
            res = eng().verify_integrity()
        return respond(verification=res)

    @app.post("/api/tamper")
    def api_tamper():
        body = request.get_json(silent=True) or {}
        mode = body.get("mode", "ciphertext_bitflip")
        with _LOCK:
            res = eng().tamper(mode)
        return respond(tamper=res)

    @app.post("/api/restore")
    def api_restore():
        with _LOCK:
            res = eng().restore_vault()
        return respond(verification=res)

    @app.post("/api/retention")
    def api_retention():
        body = request.get_json(silent=True) or {}
        with _LOCK:
            res = eng().set_retention(int(body.get("days", 30)))
        return respond(retention=res)

    @app.get("/report")
    def report_page():
        with _LOCK:
            e = eng()
            if e.active_incident_id is None:
                return Response("<p style='font-family:sans-serif;padding:24px'>No incident yet. Start a journey and arm an alert first.</p>", mimetype="text/html")
            try:
                html = e.report_html()
            except KeyError:
                return Response("No incident yet.", mimetype="text/html", status=404)
        return Response(html, mimetype="text/html")

    @app.get("/api/report")
    def api_report():
        with _LOCK:
            e = eng()
            try:
                rep = e.incident_report()
            except KeyError:
                return jsonify({"ok": False, "error": "no incident"}), 404
        return jsonify({"ok": True, "report": rep})

    return app


def _synthetic_audio_stub() -> bytes:
    """A deterministic placeholder blob standing in for a consented audio note."""
    header = b"WITNESSSEAL-SYNTHETIC-AUDIO-PLACEHOLDER v1|not a real recording|consented synthetic input|"
    body = bytes((i * 37 + 11) % 251 for i in range(512))
    return header + body


def main(argv=None):  # pragma: no cover - manual entry point
    parser = argparse.ArgumentParser(description="WitnessSeal local demo server")
    parser.add_argument("--port", type=int, default=8050)
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args(argv)
    app = create_app()
    app.run(host=args.host, port=args.port, debug=False)


if __name__ == "__main__":  # pragma: no cover
    main()
