# ================================================================
# FILE: app.py — NetGuard Pro Web Tool
# RUN:  python app.py
# URL:  http://127.0.0.1:5000
# LOGIN: admin / admin123
# ================================================================

import os, json, subprocess, platform, time
from functools import wraps
from datetime import datetime
from flask import (Flask, render_template, request, redirect,
                   url_for, session, jsonify, Response, flash)
import dpi_engine as dpi

app = Flask(__name__)
app.secret_key = "netguard_pro_secret_2026_change_in_production"

ADMIN_USER = "admin"
ADMIN_PASS = "admin123"

HOSTS_PATH = (r"C:\Windows\System32\drivers\etc\hosts"
              if platform.system() == "Windows" else "/etc/hosts")

# In-memory rule stores
ip_rules   = []
site_rules = []

def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated

# ── AUTH ──────────────────────────────────────────────────────
@app.route("/")
def index():
    return redirect(url_for("dashboard") if session.get("logged_in") else url_for("login"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if (request.form.get("username","").strip() == ADMIN_USER and
                request.form.get("password","").strip() == ADMIN_PASS):
            session["logged_in"] = True
            session["username"]  = request.form["username"]
            return redirect(url_for("dashboard"))
        return render_template("login.html", error="Invalid username or password.")
    return render_template("login.html", error=None)

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# ── DASHBOARD ────────────────────────────────────────────────
@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html",
                           stats=dpi.get_stats(),
                           alerts=dpi.get_alerts(8),
                           flows=dpi.get_flows(8),
                           active="dashboard")

# ── RULES ────────────────────────────────────────────────────
@app.route("/rules")
@login_required
def rules():
    return render_template("rules.html",
                           ip_rules=ip_rules,
                           site_rules=site_rules,
                           active="rules")

# IP Block
@app.route("/rules/block-ip", methods=["POST"])
@login_required
def block_ip():
    ip = request.form.get("ip","").strip()
    if not ip:
        flash("Please enter an IP address.", "danger"); return redirect(url_for("rules"))
    if any(r["ip"] == ip for r in ip_rules):
        flash(f"Rule for {ip} already exists.", "warning"); return redirect(url_for("rules"))

    if platform.system() == "Windows":
        cmd = f'netsh advfirewall firewall add rule name="NetGuard_Block_{ip}" dir=in action=block remoteip={ip}'
    else:
        cmd = f"iptables -A INPUT -s {ip} -j DROP"

    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    ok = result.returncode == 0
    ip_rules.append({"ip": ip, "action": "BLOCK",
                     "status": "Active" if ok else "Pending (need admin)",
                     "added": _now()})
    flash(f"IP {ip} blocked." if ok else f"Rule saved — run as Administrator for firewall to apply.", "success" if ok else "warning")
    return redirect(url_for("rules"))

# IP Unblock
@app.route("/rules/unblock-ip", methods=["POST"])
@login_required
def unblock_ip():
    global ip_rules
    ip = request.form.get("ip","").strip()
    if not ip:
        flash("Please enter an IP address.", "danger"); return redirect(url_for("rules"))

    if platform.system() == "Windows":
        cmd = f'netsh advfirewall firewall delete rule name="NetGuard_Block_{ip}"'
    else:
        cmd = f"iptables -D INPUT -s {ip} -j DROP"
    subprocess.run(cmd, shell=True, capture_output=True)
    ip_rules = [r for r in ip_rules if r["ip"] != ip]
    flash(f"IP {ip} unblocked and rule removed.", "success")
    return redirect(url_for("rules"))

# Domain Block
@app.route("/rules/block-website", methods=["POST"])
@login_required
def block_website():
    domain = request.form.get("domain","").strip().lower()
    if not domain:
        flash("Please enter a domain.", "danger"); return redirect(url_for("rules"))
    if any(r["domain"] == domain for r in site_rules):
        flash(f"{domain} is already blocked.", "warning"); return redirect(url_for("rules"))

    try:
        with open(HOSTS_PATH, "a") as f:
            f.write(f"\n127.0.0.1   {domain}   # NetGuard block")
        status = "Active"
        flash(f"Domain {domain} blocked successfully.", "success")
    except PermissionError:
        status = "Pending (need admin)"
        flash(f"Rule saved — run as Administrator to edit hosts file.", "warning")
    except Exception as e:
        status = "Error"
        flash(f"Error: {e}", "danger")

    site_rules.append({"domain": domain, "status": status, "added": _now()})
    return redirect(url_for("rules"))

# Domain Unblock
@app.route("/rules/unblock-website", methods=["POST"])
@login_required
def unblock_website():
    global site_rules
    domain = request.form.get("domain","").strip().lower()
    if not domain:
        flash("Please enter a domain.", "danger"); return redirect(url_for("rules"))

    # Remove from hosts file
    try:
        with open(HOSTS_PATH, "r") as f:
            lines = f.readlines()
        new_lines = [l for l in lines if domain not in l]
        with open(HOSTS_PATH, "w") as f:
            f.writelines(new_lines)
        flash(f"Domain {domain} unblocked and removed from hosts file.", "success")
    except PermissionError:
        flash(f"Rule removed from list — run as Administrator to edit hosts file.", "warning")
    except Exception as e:
        flash(f"Note: could not edit hosts file ({e}), but rule removed from list.", "warning")

    site_rules = [r for r in site_rules if r["domain"] != domain]
    return redirect(url_for("rules"))

# ── CAPTURE ───────────────────────────────────────────────────
@app.route("/capture")
@login_required
def capture():
    return render_template("capture.html", stats=dpi.get_stats(), active="capture")

@app.route("/capture/start", methods=["POST"])
@login_required
def capture_start():
    result = dpi.start_capture()
    return jsonify({"status": "started" if result else "already_running"})

@app.route("/capture/stop", methods=["POST"])
@login_required
def capture_stop():
    dpi.stop_capture()
    return jsonify({"status": "stopped"})

@app.route("/capture/reset", methods=["POST"])
@login_required
def capture_reset():
    dpi.reset_all()
    return jsonify({"status": "reset"})

# ── SSE STREAM ────────────────────────────────────────────────
@app.route("/stream")
@login_required
def stream():
    def generate():
        last_seen = 0
        while True:
            pkts = dpi.get_packets(200)
            if len(pkts) > last_seen:
                new_batch = pkts[:len(pkts)-last_seen]
                last_seen = len(pkts)
                yield f"data: {json.dumps(new_batch)}\n\n"
            else:
                yield f"data: []\n\n"   # heartbeat keeps connection alive
            time.sleep(0.75)
    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control":"no-cache","X-Accel-Buffering":"no"})

# ── JSON API ──────────────────────────────────────────────────
@app.route("/api/stats")
@login_required
def api_stats():     return jsonify(dpi.get_stats())

@app.route("/api/timeseries")
@login_required
def api_timeseries():return jsonify(dpi.get_timeseries())

@app.route("/api/alerts")
@login_required
def api_alerts():    return jsonify(dpi.get_alerts(int(request.args.get("limit",20))))

@app.route("/api/flows")
@login_required
def api_flows():     return jsonify(dpi.get_flows(int(request.args.get("limit",30))))

@app.route("/api/packets")
@login_required
def api_packets():   return jsonify(dpi.get_packets(int(request.args.get("limit",50))))

# ── MAIN ──────────────────────────────────────────────────────
if __name__ == "__main__":
    print("=" * 55)
    print("  NetGuard Pro — Starting...")
    print("  URL   : http://127.0.0.1:5000")
    print("  Login : admin / admin123")
    print("=" * 55)
    app.run(debug=True, threaded=True, host="0.0.0.0", port=5000)
