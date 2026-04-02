---
name: owasp-a07-auth
description: "Audit de sécurité web focalisé sur les Authentication Failures (OWASP A07:2025). Utiliser ce skill quand l'utilisateur veut auditer le système d'authentification de son application. Couvre : login/logout, gestion de sessions, mots de passe (politique, stockage, reset), brute force protection, credential stuffing, session fixation, MFA, OAuth/OIDC, NextAuth/Auth.js, JWT, enumération de comptes, SSO. Déclencher ce skill dès que l'utilisateur mentionne 'audit authentification', 'login sécurité', 'session management', 'brute force', 'credential stuffing', 'mot de passe oublié', 'reset password', 'NextAuth', 'OAuth', 'session fixation', 'account lockout', 'MFA', '2FA', ou toute question liée à l'authentification. Produit un rapport structuré avec niveau de risque et corrections."
---

# OWASP A07:2025 — Authentication Failures Audit

Ce skill audite le système d'authentification d'une application web. Stable au #7 en 2025, cette catégorie mappe 36 CWEs et reste un vecteur d'attaque majeur malgré la disponibilité de frameworks comme NextAuth/Auth.js.

CWEs les plus critiques :
- **CWE-287** : Authentification incorrecte
- **CWE-307** : Restriction insuffisante des tentatives d'authentification excessives
- **CWE-384** : Session fixation
- **CWE-521** : Exigences de mot de passe faibles
- **CWE-613** : Expiration de session insuffisante
- **CWE-640** : Mécanisme de récupération de mot de passe faible
- **CWE-798** : Credentials hardcodées

## Méthodologie d'audit

### Étape 1 — Collecter le contexte

Demander à l'utilisateur :
1. **Système d'auth** : NextAuth/Auth.js, Clerk, Lucia, auth custom, Firebase Auth ?
2. **Providers** : Credentials (email/password), OAuth (Google, GitHub), Magic links ?
3. **Gestion de session** : JWT, session DB, cookies ?
4. **MFA** : en place ou prévu ?
5. **Fichiers clés** : config auth, middleware, routes login/register/reset, schéma DB

### Étape 2 — Checklist d'audit

#### 2.1 — Politique de mots de passe
- [ ] Longueur minimale >= 8 caractères (NIST recommande >= 15 sans MFA)
- [ ] Longueur maximale >= 64 caractères (permettre les passphrases)
- [ ] Pas de règle de complexité inutile (NIST 800-63b déconseille d'imposer majuscules/chiffres/symboles)
- [ ] Pas de rotation forcée des mots de passe (sauf en cas de suspicion de compromission)
- [ ] Vérification contre les mots de passe les plus courants (top 10k ou Have I Been Pwned)
- [ ] Vérification contre les mots de passe déjà compromis (HaveIBeenPwned API)
- [ ] Tous les caractères Unicode sont acceptés (espaces inclus)

#### 2.2 — Protection contre le brute force
- [ ] Un rate limiting est en place sur l'endpoint de login
- [ ] Le nombre de tentatives est limité (ex: 5 tentatives / 15 min)
- [ ] Le délai augmente progressivement après chaque échec
- [ ] Un mécanisme de CAPTCHA est activé après N échecs
- [ ] Le lockout ne crée pas un déni de service (l'utilisateur peut toujours récupérer via email)
- [ ] Les tentatives échouées sont loggées

#### 2.3 — Enumération de comptes
- [ ] Le message d'erreur de login est identique que le compte existe ou non ("Identifiants invalides")
- [ ] Le formulaire d'inscription ne révèle pas si un email est déjà utilisé (ou le fait de manière contrôlée)
- [ ] Le formulaire "mot de passe oublié" retourne le même message que l'email existe ou non
- [ ] Le temps de réponse est constant que le compte existe ou non (pas de timing attack)

#### 2.4 — Réinitialisation de mot de passe
- [ ] Le token de reset est généré cryptographiquement (`crypto.randomBytes`)
- [ ] Le token expire rapidement (< 1 heure)
- [ ] Le token est à usage unique (invalidé après utilisation)
- [ ] Le token est hashé avant stockage en DB
- [ ] L'ancien mot de passe n'est pas nécessaire pour le reset (mais le current password est requis pour un changement)
- [ ] Après reset, toutes les sessions existantes sont invalidées
- [ ] Le lien de reset est envoyé par email, pas affiché dans la réponse HTTP

#### 2.5 — Gestion des sessions
- [ ] Un nouveau session ID est généré après chaque login réussi (anti session fixation)
- [ ] Les sessions expirent après une période d'inactivité (idle timeout, ex: 30 min)
- [ ] Les sessions ont un timeout absolu (ex: 24h)
- [ ] Le logout invalide effectivement la session côté serveur
- [ ] Les session IDs ont une entropie suffisante (>= 128 bits)
- [ ] Les cookies de session utilisent `HttpOnly`, `Secure`, `SameSite`
- [ ] Les session IDs ne sont pas exposés dans l'URL

#### 2.6 — OAuth / OpenID Connect
- [ ] Le `state` parameter est utilisé pour prévenir les CSRF
- [ ] Le `nonce` est validé dans les tokens ID
- [ ] Les redirect URIs sont strictement validées (pas de wildcards)
- [ ] Les tokens d'accès ont une durée de vie courte
- [ ] Le flux Authorization Code (avec PKCE) est utilisé, pas le flux Implicit
- [ ] Les scopes demandés sont minimaux

#### 2.7 — JWT / Tokens
- [ ] Les JWT ont une durée de vie courte (< 15-30 min)
- [ ] Les refresh tokens sont stockés de manière sécurisée
- [ ] La rotation des refresh tokens est en place
- [ ] Les claims `iss`, `aud`, `exp` sont validés
- [ ] L'algorithme de signature est spécifié explicitement à la vérification
- [ ] Les JWT révoqués sont gérés (blocklist ou sessions courtes)

#### 2.8 — Multi-Factor Authentication (MFA)
- [ ] Le MFA est disponible pour les utilisateurs
- [ ] Le MFA est obligatoire pour les comptes admin
- [ ] Les codes de récupération MFA sont générés et stockés de manière sécurisée
- [ ] Le MFA ne peut pas être contourné par un fallback faible (questions secrètes)
- [ ] Les codes TOTP ont une fenêtre de validité limitée

#### 2.9 — Création de compte
- [ ] La vérification d'email est requise avant l'activation du compte
- [ ] Les comptes par défaut (admin/admin) sont supprimés ou désactivés
- [ ] Le processus d'inscription est protégé contre les bots (rate limit, CAPTCHA)
- [ ] Les credentials par défaut des services tiers sont changées

#### 2.10 — Changement de credentials
- [ ] Le changement de mot de passe requiert le mot de passe actuel
- [ ] Le changement d'email requiert une re-authentification
- [ ] Les actions sensibles requièrent une re-authentification récente (step-up auth)
- [ ] Après changement de password, les autres sessions sont invalidées

### Étape 3 — Scan automatique

```bash
# Credentials hardcodées
grep -rn "password.*=.*['\"].*['\"]" --include="*.ts" --include="*.js" --include="*.env" .
grep -rn "admin.*admin\|root.*root\|test.*test" --include="*.ts" --include="*.js" src/

# Session dans l'URL
grep -rn "sessionId\|session_id\|token" --include="*.ts" --include="*.tsx" src/ | grep -i "url\|param\|query\|searchParam"

# Messages d'erreur distincts (enumération)
grep -rn "email.*already\|user.*not found\|account.*exists\|email.*taken" --include="*.ts" --include="*.tsx" src/

# Vérifier la config NextAuth
find . -name "auth.ts" -o -name "auth.js" -o -name "[...nextauth]*" 2>/dev/null | head -5

# Vérifier les timeouts de session
grep -rn "maxAge\|expires\|timeout\|idle" --include="*.ts" --include="*.js" src/ | grep -i "session\|cookie\|jwt"
```

### Étape 4 — Produire le rapport

```
## Rapport d'audit OWASP A07:2025 — Authentication Failures
### Application : [nom]
### Date : [date]
### Système d'auth : [NextAuth/custom/etc.]
### Providers : [Credentials/OAuth/Magic Link]

---

### Synthèse
- Points audités : X/Y
- ✅ Conformes : N
- ⚠️ À améliorer : N
- ❌ Vulnérables : N
- 🔍 Non vérifiables : N

### Détail par catégorie
(même format que les autres skills)

### Prochaines étapes recommandées
1. ...
2. ...
```

### Étape 5 — Remédiation

Consulter `references/remediation.md` pour les correctifs détaillés.

## Références OWASP

- Page officielle : https://owasp.org/Top10/2025/A07_2025-Authentication_Failures/
- Authentication Cheat Sheet : https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
- Session Management : https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
- Forgot Password : https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html
- Credential Stuffing Prevention : https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html
- MFA Cheat Sheet : https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
- Password Storage : https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- NIST 800-63b : https://pages.nist.gov/800-63-3/sp800-63b.html
