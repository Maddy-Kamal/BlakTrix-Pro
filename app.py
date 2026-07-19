#!/usr/bin/env python3
"""BlakTrix Pro v3 - Complete Pentest Framework (66 attacks + Monitor + Phishing)"""
import os, json, random, hashlib, time, subprocess, datetime, platform
from flask import Flask, render_template, request, jsonify, session, redirect, url_for, flash
from functools import wraps

app = Flask(__name__)
app.secret_key = os.urandom(24).hex()
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024
TECHS_DIR = os.path.dirname(os.path.abspath(__file__))
techs_cache = None
PHISHING_CAMPAIGNS = []
PHISHING_CAPTURES = []

def load_techs():
    global techs_cache
    if techs_cache: return techs_cache
    techs = []
    for fn in sorted(os.listdir(TECHS_DIR)):
        if fn.startswith('techs_') and fn.endswith('.json'):
            try:
                with open(os.path.join(TECHS_DIR, fn)) as fh:
                    d = json.load(fh)
                    if isinstance(d, list): techs.extend(d)
                    elif isinstance(d, dict):
                        for v in d.values():
                            if isinstance(v, list): techs.extend(v)
            except: pass
    techs_cache = techs
    return techs

def load_sim_db():
    path = os.path.join(TECHS_DIR, 'sim_data.json')
    if os.path.exists(path):
        with open(path) as f:
            raw = json.load(f)
        return {tuple(k.split(':')): v for k, v in raw.items()}
    return {}

SIM_DB = load_sim_db()
USERS = {'admin': 'blaktrix2024'}

def login_required(f):
    @wraps(f)
    def d(*a, **kw):
        if 'user' not in session: return redirect(url_for('login'))
        return f(*a, **kw)
    return d

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        u = request.form.get('username', '')
        p = request.form.get('password', '')
        if u in USERS and USERS[u] == p:
            session['user'] = u
            return redirect(url_for('index'))
        flash('Invalid credentials')
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect(url_for('login'))

@app.route('/')
@login_required
def index():
    cats = {}
    for t in load_techs():
        c = t.get('cat', 'other')
        if c not in cats: cats[c] = []
        cats[c].append(t)
    return render_template('index.html', techs=load_techs(), cats=cats)


@app.route('/category/<cat>')
@login_required
def category_view(cat):
    techs = [t for t in load_techs() if t.get('cat', '').lower() == cat.lower()]
    return render_template('category.html', techs=techs, category=cat)

@app.route('/attack/<slug>')
@login_required
def attack_view(slug):
    for t in load_techs():
        if t.get('slug', '') == slug or t.get('id', '') == slug:
            return render_template('attack.html', tech=t)
    flash('Attack not found')
    return redirect(url_for('index'))

@app.route('/lab')
@login_required
def lab():
    return render_template('lab.html', techs=load_techs())

@app.route('/defense')
@login_required
def defense():
    return render_template('defense.html')

@app.route('/monitor')
@login_required
def monitor():
    return render_template('monitor.html')

@app.route('/phishing')
@login_required
def phishing():
    return render_template('phishing.html', campaigns=PHISHING_CAMPAIGNS, captures=PHISHING_CAPTURES)

@app.route('/api/run', methods=['POST'])
@login_required
def api_run():
    p = request.get_json(silent=True) or {}
    cat = p.get('cat', '')
    tid = p.get('id', '')
    result = sim_dispatch(cat, tid, p)
    if result:
        return jsonify({'success': True, 'data': result})
    return jsonify({'success': False, 'error': 'No simulation for ' + str(cat) + '/' + str(tid)})

@app.route('/api/attack/<attack_id>')
@login_required
def api_attack_detail(attack_id):
    for t in load_techs():
        if t.get('id', '') == attack_id or t.get('slug', '') == attack_id:
            return jsonify({'success': True, 'data': t})
    return jsonify({'success': False, 'error': 'Attack not found'})

@app.route('/api/defense/check', methods=['POST'])
@login_required
def api_defense_check():
    p = request.get_json(silent=True) or {}
    target = p.get('target', '')
    r = {'headers': {'present': [], 'missing': []}, 'recommendations': []}
    if target:
        import requests as req
        try:
            resp = req.get('http://' + target, timeout=5, verify=False)
            sec_h = {
                'X-Frame-Options': 'Prevents clickjacking',
                'X-XSS-Protection': 'Enables XSS filter',
                'Strict-Transport-Security': 'Enforces HTTPS',
                'Content-Security-Policy': 'Controls resources',
                'X-Content-Type-Options': 'Prevents MIME sniffing',
                'Referrer-Policy': 'Controls referrer',
                'Permissions-Policy': 'Controls browser features',
            }
            for hdr, desc in sec_h.items():
                found = any(rh.lower() == hdr.lower() for rh in resp.headers)
                r['headers']['present' if found else 'missing'].append({'name': hdr, 'desc': desc})
        except: pass
    return jsonify({'success': True, 'data': r})


# ─── Process Monitor API ──────────────────────────────────────────────────

@app.route('/api/monitor/system')
@login_required
def api_monitor_system():
    """Live system metrics: CPU, memory, disk, processes, uptime."""
    data = {'cpu': {}, 'memory': {}, 'disk': {}, 'processes': [], 'uptime': '', 'platform': platform.platform()}
    try:
        import psutil
        data['cpu'] = {
            'percent': psutil.cpu_percent(interval=0.3),
            'count': psutil.cpu_count(),
            'freq': psutil.cpu_freq()._asdict() if psutil.cpu_freq() else {},
        }
        mem = psutil.virtual_memory()
        data['memory'] = {
            'total': mem.total, 'available': mem.available, 'percent': mem.percent,
            'used': mem.used, 'free': mem.free,
        }
        disk = psutil.disk_usage('/')
        data['disk'] = {
            'total': disk.total, 'used': disk.used, 'free': disk.free, 'percent': disk.percent,
        }
        proc_list = []
        for p in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_percent', 'status']):
            try: proc_list.append(p.info)
            except: pass
        proc_list.sort(key=lambda x: x.get('cpu_percent', 0) or 0, reverse=True)
        data['processes'] = proc_list[:20]
        boot = psutil.boot_time()
        data['uptime'] = str(datetime.timedelta(seconds=time.time() - boot))
    except ImportError:
        data['cpu'] = {'percent': 0, 'count': os.cpu_count() or 1, 'freq': {}}
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            mem = ctypes.c_ulonglong()
            kernel32.GetPhysicallyInstalledSystemMemory(ctypes.byref(mem))
            data['memory'] = {'total': mem.value * 1024, 'percent': 0, 'used': 0, 'free': 0}
        except:
            data['memory'] = {'total': 0, 'percent': 0, 'used': 0, 'free': 0}
        data['disk'] = {'total': 0, 'used': 0, 'free': 0, 'percent': 0}
        data['processes'] = []
        data['uptime'] = 'N/A'
    return jsonify({'success': True, 'data': data})


# ─── Phishing Module API ─────────────────────────────────────────────────

@app.route('/api/phishing/create', methods=['POST'])
@login_required
def api_phishing_create():
    p = request.get_json(silent=True) or {}
    name = p.get('name', 'Campaign ' + str(len(PHISHING_CAMPAIGNS) + 1))
    target_url = p.get('target_url', 'http://example.com/login')
    redirect_url = p.get('redirect_url', 'http://example.com/dashboard')
    template = p.get('template', 'login')
    landing_page = p.get('landing_page', '/phish-landing')
    campaign = {
        'id': hashlib.md5(str(time.time()).encode()).hexdigest()[:8],
        'name': name, 'target_url': target_url, 'redirect_url': redirect_url,
        'template': template, 'landing_page': landing_page,
        'created': datetime.datetime.now().isoformat(),
        'status': 'active', 'sent': 0, 'opened': 0, 'clicked': 0, 'submitted': 0,
    }
    PHISHING_CAMPAIGNS.append(campaign)
    return jsonify({'success': True, 'data': campaign})

@app.route('/api/phishing/campaigns')
@login_required
def api_phishing_campaigns():
    return jsonify({'success': True, 'data': PHISHING_CAMPAIGNS})

@app.route('/api/phishing/captures')
@login_required
def api_phishing_captures():
    return jsonify({'success': True, 'data': PHISHING_CAPTURES})

@app.route('/api/phishing/capture', methods=['POST'])
@login_required
def api_phishing_capture():
    p = request.get_json(silent=True) or {}
    entry = {
        'id': hashlib.md5(str(time.time()).encode()).hexdigest()[:8],
        'campaign_id': p.get('campaign_id', ''),
        'username': p.get('username', ''),
        'password': p.get('password', ''),
        'ip': request.remote_addr or '',
        'user_agent': request.headers.get('User-Agent', ''),
        'timestamp': datetime.datetime.now().isoformat(),
    }
    PHISHING_CAPTURES.append(entry)
    return jsonify({'success': True, 'data': entry})

@app.route('/api/phishing/track/<campaign_id>', methods=['POST'])
@login_required
def api_phishing_track(campaign_id):
    for c in PHISHING_CAMPAIGNS:
        if c['id'] == campaign_id:
            event = request.get_json(silent=True) or {}
            et = event.get('event', 'opened')
            if et == 'opened': c['opened'] = c.get('opened', 0) + 1
            elif et == 'clicked': c['clicked'] = c.get('clicked', 0) + 1
            elif et == 'submitted': c['submitted'] = c.get('submitted', 0) + 1
            return jsonify({'success': True, 'data': c})
    return jsonify({'success': False, 'error': 'Campaign not found'})

@app.route('/api/phishing/clear', methods=['POST'])
@login_required
def api_phishing_clear():
    p = request.get_json(silent=True) or {}
    target = p.get('target', 'all')
    if target == 'captures':
        PHISHING_CAPTURES.clear()
    elif target == 'campaigns':
        PHISHING_CAMPAIGNS.clear()
    else:
        PHISHING_CAPTURES.clear()
        PHISHING_CAMPAIGNS.clear()
    return jsonify({'success': True})

def sim_dispatch(cat, tid, params):
    key = (cat, tid)
    if key not in SIM_DB:
        for k, v in SIM_DB.items():
            if k[1] == tid:
                key = k
                break
        else:
            return None
    sim = SIM_DB.get(key, {})
    result = {'simulated': True, 'cat': cat, 'id': tid, 'output': []}
    if isinstance(sim, dict):
        result.update(sim)
        steps = sim.get('steps', sim.get('output', [sim.get('result', 'No output')]))
        if isinstance(steps, list):
            result['output'] = steps
        else:
            result['output'] = [str(steps)]
    return result

@app.errorhandler(404)
def not_found(e):
    return jsonify({'error': 'Not found'}), 404

@app.errorhandler(500)
def server_error(e):
    return jsonify({'error': 'Internal error'}), 500

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    debug = os.environ.get('DEBUG', '1') == '1'
    print(f'[BlakTrix Pro v3] Starting on 0.0.0.0:{port} debug={debug}')
    app.run(host='0.0.0.0', port=port, debug=debug)
