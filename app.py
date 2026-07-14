import hmac, os, secrets, smtplib, sqlite3
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from functools import wraps
from pathlib import Path

from flask import Flask, abort, flash, g, redirect, render_template_string, request, session, url_for
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash

ROOT = Path(__file__).parent
app = Flask(__name__)
app.config.update(SECRET_KEY=os.getenv('SECRET_KEY', ''), DATABASE=str(ROOT/'instance'/'app.sqlite3'), APP_BASE_URL=os.getenv('APP_BASE_URL','http://localhost:5000').rstrip('/'), SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax', SESSION_COOKIE_SECURE=os.getenv('COOKIE_SECURE','false').lower() == 'true', PERMANENT_SESSION_LIFETIME=timedelta(hours=8))
if not app.config['SECRET_KEY'] or app.config['SECRET_KEY'] == 'replace-with-a-long-random-value':
    raise RuntimeError('Configurez une SECRET_KEY longue et aléatoire avant de démarrer.')
Path(app.config['DATABASE']).parent.mkdir(exist_ok=True)
tokens = URLSafeTimedSerializer(app.config['SECRET_KEY'], salt='email-verification-v1')

PAGE = '''<!doctype html><html lang="fr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{ title }}</title><style>body{font:16px system-ui;max-width:560px;margin:3rem auto;padding:0 1rem;color:#172033}nav{display:flex;justify-content:space-between}form{display:grid;gap:1rem}label{display:grid;gap:.3rem;font-weight:600}input,button{font:inherit;padding:.7rem}button{width:max-content;background:#2459c6;color:#fff;border:0;border-radius:4px}.error{background:#ffe5e5;padding:.7rem}.success{background:#e4f8e9;padding:.7rem}a{color:#2459c6}</style><nav><a href="/">Accueil</a>{% if session.get('user_id') %}<a href="/account">Mon compte</a>{% else %}<a href="/login">Connexion</a>{% endif %}</nav>{% with ms=get_flashed_messages(with_categories=true) %}{% for c,m in ms %}<p class="{{c}}">{{m}}</p>{% endfor %}{% endwith %}{{ body|safe }}</html>'''

def db():
    if 'db' not in g:
        g.db=sqlite3.connect(app.config['DATABASE']); g.db.row_factory=sqlite3.Row
    return g.db
@app.teardown_appcontext
def close(_=None):
    if 'db' in g: g.db.close()
def render(title, body): return render_template_string(PAGE, title=title, body=body)
def csrf():
    session.setdefault('csrf', secrets.token_urlsafe(32)); return session['csrf']
def post_only(view):
    @wraps(view)
    def w(*a,**k):
        if request.method != 'POST': return view(*a,**k)
        if not hmac.compare_digest(request.form.get('csrf',''), session.get('csrf','')): abort(400)
        return view(*a,**k)
    return w
def login_required(view):
    @wraps(view)
    def w(*a,**k): return view(*a,**k) if session.get('user_id') else redirect('/login')
    return w
def form(kind):
    if kind=='register': return f'''<h1>Créer un compte</h1><form method="post"><input type="hidden" name="csrf" value="{csrf()}"><label>Nom d’utilisateur<input name="username" required minlength="3" maxlength="32" autocomplete="username"></label><label>E-mail<input name="email" type="email" required autocomplete="email"></label><label>Mot de passe (12 caractères minimum)<input name="password" type="password" required minlength="12" autocomplete="new-password"></label><button>Créer mon compte</button></form><p><a href="/login">Déjà inscrit ?</a></p>'''
    return f'''<h1>Connexion</h1><form method="post"><input type="hidden" name="csrf" value="{csrf()}"><label>E-mail<input name="email" type="email" required autocomplete="email"></label><label>Mot de passe<input name="password" type="password" required autocomplete="current-password"></label><button>Se connecter</button></form><p><a href="/register">Créer un compte</a></p>'''
def send_email(email, token):
    link=app.config['APP_BASE_URL']+url_for('verify',token=token); host=os.getenv('SMTP_HOST')
    if not host: app.logger.warning('Lien de vérification pour %s: %s',email,link); return
    msg=EmailMessage(); msg['Subject']='Vérifiez votre adresse e-mail'; msg['From']=os.getenv('SMTP_FROM'); msg['To']=email; msg.set_content('Confirmez votre adresse (valable 24 h) :\n'+link)
    with smtplib.SMTP(host,int(os.getenv('SMTP_PORT','587')),timeout=15) as smtp:
        if os.getenv('SMTP_USE_TLS','true').lower()=='true': smtp.starttls()
        if os.getenv('SMTP_USERNAME'): smtp.login(os.getenv('SMTP_USERNAME'),os.getenv('SMTP_PASSWORD',''))
        smtp.send_message(msg)
@app.route('/')
def home(): return render('Accueil','<h1>Bienvenue</h1><p><a href="/register">Créer un compte</a></p>')
@app.route('/register',methods=['GET','POST'])
@post_only
def register():
    if request.method=='GET': return render('Inscription',form('register'))
    u=request.form.get('username','').strip(); e=request.form.get('email','').strip().lower(); p=request.form.get('password','')
    if not(3<=len(u)<=32 and u.replace('_','').replace('-','').isalnum()) or '@' not in e or len(p)<12: flash('Informations invalides.','error'); return render('Inscription',form('register')),400
    try: db().execute('INSERT INTO users(username,email,password_hash,created_at) VALUES(?,?,?,?)',(u,e,generate_password_hash(p,method='scrypt'),datetime.now(timezone.utc).isoformat())); db().commit()
    except sqlite3.IntegrityError: flash('Impossible de créer ce compte.','error'); return render('Inscription',form('register')),400
    send_email(e,tokens.dumps({'email':e})); flash('Compte créé. Consultez votre e-mail pour le confirmer.','success'); return redirect('/login')
@app.route('/verify/<token>')
def verify(token):
    try: e=tokens.loads(token,max_age=86400)['email']
    except (BadSignature,SignatureExpired): flash('Lien invalide ou expiré.','error'); return redirect('/login')
    db().execute('UPDATE users SET email_verified_at=? WHERE email=?',(datetime.now(timezone.utc).isoformat(),e)); db().commit(); flash('Adresse e-mail confirmée.','success'); return redirect('/login')
@app.route('/login',methods=['GET','POST'])
@post_only
def login():
    if request.method=='GET': return render('Connexion',form('login'))
    e=request.form.get('email','').strip().lower(); p=request.form.get('password',''); now=datetime.now(timezone.utc); r=db().execute('SELECT * FROM attempts WHERE key=?',(e,)).fetchone()
    if r and r['locked_until'] and datetime.fromisoformat(r['locked_until'])>now: flash('Trop de tentatives. Réessayez dans 15 minutes.','error'); return render('Connexion',form('login')),429
    user=db().execute('SELECT * FROM users WHERE email=?',(e,)).fetchone()
    if not user or not check_password_hash(user['password_hash'],p):
        n=(r['attempts'] if r else 0)+1; lock=(now+timedelta(minutes=15)).isoformat() if n>=5 else None; db().execute('INSERT INTO attempts(key,attempts,locked_until) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET attempts=excluded.attempts,locked_until=excluded.locked_until',(e,n,lock)); db().commit(); flash('Adresse e-mail ou mot de passe incorrect.','error'); return render('Connexion',form('login')),401
    if not user['email_verified_at']: flash('Confirmez d’abord votre adresse e-mail.','error'); return render('Connexion',form('login')),403
    db().execute('DELETE FROM attempts WHERE key=?',(e,)); db().commit(); session.clear(); session['user_id']=user['id']; session.permanent=True; return redirect('/account')
@app.route('/account')
@login_required
def account():
    u=db().execute('SELECT username,email FROM users WHERE id=?',(session['user_id'],)).fetchone(); return render('Mon compte',f'<h1>Bonjour {u["username"]}</h1><p>{u["email"]} est vérifiée.</p><form method="post" action="/logout"><input type="hidden" name="csrf" value="{csrf()}"><button>Se déconnecter</button></form>')
@app.route('/logout',methods=['POST'])
@post_only
def logout(): session.clear(); return redirect('/')
with app.app_context():
    db().executescript('CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT COLLATE NOCASE UNIQUE NOT NULL,email TEXT COLLATE NOCASE UNIQUE NOT NULL,password_hash TEXT NOT NULL,email_verified_at TEXT,created_at TEXT NOT NULL);CREATE TABLE IF NOT EXISTS attempts(key TEXT PRIMARY KEY,attempts INTEGER NOT NULL,locked_until TEXT);'); db().commit()
if __name__=='__main__': app.run()
