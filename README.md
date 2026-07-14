# Comptes utilisateurs sécurisés

Application Flask avec base SQLite, mots de passe hachés avec `scrypt`, connexion, limitation des essais, sessions protégées contre le CSRF et vérification d’adresse e-mail par lien signé.

## Lancer l’application

1. Installez Python 3.11+.
2. Créez un environnement virtuel puis installez les dépendances : `py -m venv .venv`, `./.venv/Scripts/Activate.ps1`, `pip install -r requirements.txt`.
3. Définissez une longue clé secrète : `$env:SECRET_KEY='...'`.
4. Configurez les variables SMTP de `.env.example` dans votre environnement pour envoyer les vrais e-mails.
5. Lancez `python app.py`.

Ne stockez jamais `.env`, les identifiants SMTP ou la base de données dans Git. Avant production, utilisez HTTPS, définissez `COOKIE_SECURE=true` et un `APP_BASE_URL` HTTPS public.
