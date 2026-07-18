#!/usr/bin/env python3
"""BlakTrix Pro v3 - Complete Pentest Framework (66 attacks)"""
import os, json, random, hashlib
from flask import Flask, render_template, request, jsonify, session, redirect, url_for, flash
from functools import wraps

app = Flask(__name__)
app.secret_key = os.urandom(24).hex()
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024
TECHS_DIR = os.path.dirname(os.path.abspath(__file__))
techs_cache = None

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
    """Load simulation data from JSON."""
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
    return render_template('lab.html')

@app.route('/defense')
@login_required
def defense():
    return render_template('defense.html')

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
            sec_h = {'X-Frame-Options': 'Prevents clickjacking', 'X-XSS-Protection': 'Enables XSS filter',
                     'Strict-Transport-Security': 'Enforces HTTPS', 'Content-Security-Policy': 'Controls resources',
                     'X-Content-Type-Options': 'Prevents MIME sniffing', 'Referrer-Policy': 'Controls referrer',
                     'Permissions-Policy': 'Controls browser features'}
            for hdr, desc in sec_h.items():
                found = any(rh.lower() == hdr.lower() for rh in resp.headers)
                r['headers']['present' if found else 'missing'].append({'name': hdr, 'desc': desc})
        except: pass
    return jsonify({'success': True, 'data': r})

def sim_dispatch(cat, tid, p):
    key = (cat, tid)
    target = p.get('target', '')
    payload = p.get('payload', '')
    if key in SIM_DB:
        base = dict(SIM_DB[key])
        for k, v in list(base.items()):
            if isinstance(v, str) and 'template' in k:
                pass
        return base
    return {'id': tid, 'cat': cat, 'simulated': True, 'target': target, 'payload': payload}

@app.errorhandler(404)
def nf(e):
    return jsonify({'error': 'Not found'}), 404

@app.errorhandler(500)
def se(e):
    return jsonify({'error': 'Internal error'}), 500

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    debug = os.environ.get('DEBUG', 'true').lower() == 'true'
    print(f'[BlakTrix Pro v3] Port: {port} | SIM_DB: {len(SIM_DB)} attacks')
    app.run(host='0.0.0.0', port=port, debug=debug)
