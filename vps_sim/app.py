from flask import Flask, jsonify, request
import os
import time
import random
from collections import deque

app = Flask(__name__)
VPS_NAME = os.environ.get("VPS_NAME", "vps")
# Simulation config via env
SIM_LATENCY_MS = int(os.environ.get("SIM_LATENCY_MS", "0"))
SIM_DROP_RATE = float(os.environ.get("SIM_DROP_RATE", "0"))

# Simple in-memory logs (capped)
LOG_CAP = 200
logs = deque(maxlen=LOG_CAP)
start_time = time.time()


def maybe_drop():
    return random.random() < SIM_DROP_RATE


def simulate_latency():
    if SIM_LATENCY_MS > 0:
        time.sleep(SIM_LATENCY_MS / 1000.0)


def add_log(entry):
    ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
    logs.appendleft({"ts": ts, "entry": entry})


@app.route("/status")
def status():
    return jsonify({
        "name": VPS_NAME,
        "online": True,
        "sim_latency_ms": SIM_LATENCY_MS,
        "sim_drop_rate": SIM_DROP_RATE,
    })


@app.route("/connect", methods=["POST"])
def connect():
    simulate_latency()
    if maybe_drop():
        add_log("connect: dropped")
        return jsonify({"error": "simulated network drop"}), 503
    data = request.get_json() or {}
    add_log(f"connect from {data.get('from')}")
    return jsonify({"connected_to": VPS_NAME, "from": data.get("from")})


@app.route("/exec", methods=["POST"])
def exec_cmd():
    simulate_latency()
    if maybe_drop():
        add_log("exec: dropped")
        return jsonify({"error": "simulated network drop"}), 503
    data = request.get_json() or {}
    cmd = data.get("cmd", "")
    # Simulate command execution
    output = f"[{VPS_NAME}] executed: {cmd}"
    add_log(f"exec: {cmd}")
    return jsonify({"cmd": cmd, "output": output, "exit_code": 0})


@app.route("/logs")
def get_logs():
    # optional ?lines=n
    try:
        lines = int(request.args.get("lines", "20"))
    except ValueError:
        lines = 20
    simulate_latency()
    if maybe_drop():
        return jsonify({"error": "simulated network drop"}), 503
    return jsonify(list(logs)[:lines])


@app.route("/metrics")
def metrics():
    simulate_latency()
    if maybe_drop():
        return jsonify({"error": "simulated network drop"}), 503
    uptime = time.time() - start_time
    cpu = round(random.uniform(0, 85), 2)
    mem = round(random.uniform(0, 90), 2)
    return jsonify({"name": VPS_NAME, "uptime": round(uptime, 2), "cpu": cpu, "mem": mem})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
