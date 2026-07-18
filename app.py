#!/usr/bin/env python3
"""BlakTrix Pro v3 - Pentest Framework (66 attacks)"""
import os, json, random, hashlib, logging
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
    for tf in sorted([f for f in os.listdir(TECHS_DIR) if f.startswith('techs_') and f.endswith('.json')]):
        try:
            with open(os.path.join(TECHS_DIR, tf)) as fh:
                data = json.load(fh)
                if isinstance(data, list): techs.extend(data)
                elif isinstance(data, dict):
                    for v in data.values():
                        if isinstance(v, list): techs.extend(v)
        except: pass
    techs_cache = techs
    return techs

def login_required(f):
    @wraps(f)
    def decorated(*a,**kw):
        if 'user' not in session: return redirect(url_for('login'))
        return f(*a,**kw)
    return decorated

USERS = {'admin': 'blaktrix2024'}

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        u = request.form.get('username','')
        p = request.form.get('password','')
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
        c = t.get('cat','other')
        if c not in cats: cats[c] = []
        cats[c].append(t)
    return render_template('index.html', techs=load_techs(), cats=cats)

@app.route('/category/<cat>')
@login_required
def category_view(cat):
    techs = [t for t in load_techs() if t.get('cat','').lower() == cat.lower()]
    return render_template('category.html', techs=techs, category=cat)

@app.route('/attack/<slug>')
@login_required
def attack_view(slug):
    for t in load_techs():
        if t.get('slug','') == slug or t.get('id','') == slug:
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
    params = request.get_json(silent=True) or {}
    cat = params.get('cat','')
    tid = params.get('id','')
    func_name = 'sim_' + str(cat) + '_' + str(tid)
    if func_name in globals():
        try:
            result = globals()[func_name](params)
            return jsonify({'success': True, 'data': result})
        except Exception as e:
            return jsonify({'success': False, 'error': str(e)})
    return jsonify({'success': False, 'error': 'No simulation for ' + str(cat) + '/' + str(tid)})

@app.route('/api/defense/check', methods=['POST'])
@login_required
def api_defense_check():
    params = request.get_json(silent=True) or {}
    target = params.get('target','')
    r = {'headers': {'missing': [], 'present': []}}
    if target:
        try:
            import requests
            resp = requests.get('http://' + target, timeout=5, verify=False)
            sec_h = ['X-Frame-Options','X-XSS-Protection','Strict-Transport-Security','Content-Security-Policy','X-Content-Type-Options','Referrer-Policy']
            for h in sec_h:
                found = False
                for rh in resp.headers:
                    if rh.lower() == h.lower(): found = True; break
                if found: r['headers']['present'].append(h)
                else: r['headers']['missing'].append(h)
        except: pass
    return jsonify({'success': True, 'data': r})

def sim_adv_zeroday(p):
    tech_id = 'zeroday'
    tech_cat = 'adv'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_adv_driveby(p):
    tech_id = 'driveby'
    tech_cat = 'adv'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_adv_wateringhole(p):
    tech_id = 'wateringhole'
    tech_cat = 'adv'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_adv_supplychain(p):
    tech_id = 'supplychain'
    tech_cat = 'adv'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_codeex_rce(p):
    tech_id = 'rce'
    tech_cat = 'codeex'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_codeex_bufferoverflow(p):
    tech_id = 'bufferoverflow'
    tech_cat = 'codeex'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_codeex_privesc(p):
    tech_id = 'privesc'
    tech_cat = 'codeex'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_cred_sessionhijack(p):
    tech_id = 'sessionhijack'
    tech_cat = 'cred'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_cred_mitm(p):
    tech_id = 'mitm'
    tech_cat = 'cred'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_cred_eviltwin(p):
    tech_id = 'eviltwin'
    tech_cat = 'cred'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_cred_wificrack(p):
    tech_id = 'wificrack'
    tech_cat = 'cred'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_cred_packetsniff(p):
    tech_id = 'packetsniff'
    tech_cat = 'cred'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_cred_arpspoof(p):
    tech_id = 'arpspoof'
    tech_cat = 'cred'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_cred_dnsspoof(p):
    tech_id = 'dnsspoof'
    tech_cat = 'cred'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_cred_ipspoof(p):
    tech_id = 'ipspoof'
    tech_cat = 'cred'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_cred_macspoof(p):
    tech_id = 'macspoof'
    tech_cat = 'cred'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_dos_dos(p):
    tech_id = 'dos'
    tech_cat = 'dos'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_dos_ddos(p):
    tech_id = 'ddos'
    tech_cat = 'dos'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_exfil_dataexfil(p):
    tech_id = 'dataexfil'
    tech_cat = 'exfil'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_exfil_insider(p):
    tech_id = 'insider'
    tech_cat = 'exfil'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_file_dirtrav(p):
    tech_id = 'dirtrav'
    tech_cat = 'file'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_file_lfi(p):
    tech_id = 'lfi'
    tech_cat = 'file'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_malware_virus(p):
    tech_id = 'virus'
    tech_cat = 'malware'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_malware_worm(p):
    tech_id = 'worm'
    tech_cat = 'malware'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_malware_trojan(p):
    tech_id = 'trojan'
    tech_cat = 'malware'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_malware_rat(p):
    tech_id = 'rat'
    tech_cat = 'malware'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_malware_ransomware(p):
    tech_id = 'ransomware'
    tech_cat = 'malware'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_malware_spyware(p):
    tech_id = 'spyware'
    tech_cat = 'malware'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_malware_adware(p):
    tech_id = 'adware'
    tech_cat = 'malware'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_malware_rootkit(p):
    tech_id = 'rootkit'
    tech_cat = 'malware'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_malware_botnet(p):
    tech_id = 'botnet'
    tech_cat = 'malware'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_malware_cryptojack(p):
    tech_id = 'cryptojack'
    tech_cat = 'malware'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_mobile_webcamhijack(p):
    tech_id = 'webcamhijack'
    tech_cat = 'mobile'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_mobile_michijack(p):
    tech_id = 'michijack'
    tech_cat = 'mobile'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_mobile_mobilecomp(p):
    tech_id = 'mobilecomp'
    tech_cat = 'mobile'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_network_sessionhijack(p):
    tech_id = 'sessionhijack'
    tech_cat = 'network'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_network_mitm(p):
    tech_id = 'mitm'
    tech_cat = 'network'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_network_eviltwin(p):
    tech_id = 'eviltwin'
    tech_cat = 'network'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_network_wificrack(p):
    tech_id = 'wificrack'
    tech_cat = 'network'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_network_packetsniff(p):
    tech_id = 'packetsniff'
    tech_cat = 'network'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_network_arpspoof(p):
    tech_id = 'arpspoof'
    tech_cat = 'network'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_network_dnsspoof(p):
    tech_id = 'dnsspoof'
    tech_cat = 'network'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_network_ipspoof(p):
    tech_id = 'ipspoof'
    tech_cat = 'network'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_network_macspoof(p):
    tech_id = 'macspoof'
    tech_cat = 'network'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_social_phishing(p):
    tech_id = 'phishing'
    tech_cat = 'social'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_social_spearphishing(p):
    tech_id = 'spearphishing'
    tech_cat = 'social'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_social_whaling(p):
    tech_id = 'whaling'
    tech_cat = 'social'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_social_smishing(p):
    tech_id = 'smishing'
    tech_cat = 'social'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_social_vishing(p):
    tech_id = 'vishing'
    tech_cat = 'social'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_social_badusb(p):
    tech_id = 'badusb'
    tech_cat = 'social'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_social_bluetooth(p):
    tech_id = 'bluetooth'
    tech_cat = 'social'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_social_nfc(p):
    tech_id = 'nfc'
    tech_cat = 'social'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_social_simswap(p):
    tech_id = 'simswap'
    tech_cat = 'social'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_web_sqli(p):
    tech_id = 'sqli'
    tech_cat = 'web'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_web_xss(p):
    tech_id = 'xss'
    tech_cat = 'web'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_web_csrf(p):
    tech_id = 'csrf'
    tech_cat = 'web'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_web_cmdinj(p):
    tech_id = 'cmdinj'
    tech_cat = 'web'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_web_codeinj(p):
    tech_id = 'codeinj'
    tech_cat = 'web'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_web_ldapi(p):
    tech_id = 'ldapi'
    tech_cat = 'web'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_web_xmli(p):
    tech_id = 'xmli'
    tech_cat = 'web'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_web_ssrf(p):
    tech_id = 'ssrf'
    tech_cat = 'web'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_websec_clickjack(p):
    tech_id = 'clickjack'
    tech_cat = 'websec'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_websec_browserhijack(p):
    tech_id = 'browserhijack'
    tech_cat = 'websec'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_websec_emailspoof(p):
    tech_id = 'emailspoof'
    tech_cat = 'websec'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_websec_bec(p):
    tech_id = 'bec'
    tech_cat = 'websec'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

def sim_websec_autofill(p):
    tech_id = 'autofill'
    tech_cat = 'websec'
    return {
        'id': tech_id,
        'cat': tech_cat,
        'simulated': True,
        'params': {
            'target': p.get('target', ''),
            'payload': p.get('payload', ''),
        }
    }

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    debug = os.environ.get('DEBUG', 'true').lower() == 'true'
    app.run(host='0.0.0.0', port=port, debug=debug)
