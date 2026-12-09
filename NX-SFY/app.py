from flask import Flask, jsonify, render_template
from threading import Lock
from datetime import datetime, timezone
import os

app = Flask(__name__)
_lock = Lock()
_state = {"running": False, "started_at": None, "logs": []}

def add_log(message):
    stamp = datetime.now().strftime("%H:%M:%S")
    _state["logs"].insert(0, {"time": stamp, "message": message})
    del _state["logs"][50:]

@app.get("/")
def index():
    return render_template("index.html")

@app.get("/api/status")
def status():
    with _lock:
        return jsonify({
            "running": _state["running"],
            "started_at": _state["started_at"],
            "logs": list(_state["logs"])
        })

@app.post("/api/start")
def start_demo():
    # Safe demo action only. Connect your own authorized, non-abusive task here.
    with _lock:
        if not _state["running"]:
            _state["running"] = True
            _state["started_at"] = datetime.now(timezone.utc).isoformat()
            add_log("Demo service started.")
        return jsonify({"ok": True, "running": _state["running"]})

@app.post("/api/stop")
def stop_demo():
    with _lock:
        _state["running"] = False
        _state["started_at"] = None
        add_log("Demo service stopped.")
        return jsonify({"ok": True, "running": False})

@app.get("/health")
def health():
    return jsonify({"ok": True, "service": "NX-SFY"})

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    app.run(host="0.0.0.0", port=port)
