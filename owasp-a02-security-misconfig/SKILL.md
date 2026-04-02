---
name: owasp-a02-security-misconfig
description: "Audit de sécurité web focalisé sur le Security Misconfiguration (OWASP A02:2025). Utiliser ce skill quand l'utilisateur veut auditer la configuration sécurité de son application, serveur ou déploiement. Couvre : headers HTTP de sécurité, gestion d'erreurs, fichiers exposés, debug en production, variables d'environnement, configuration cloud/Vercel/Docker, cookies, XXE, hardening serveur. Déclencher ce skill dès que l'utilisateur mentionne 'audit configuration', 'security headers', 'hardening', 'debug en prod', 'fichiers exposés', '.env', 'stack trace', 'error handling', 'CSP', 'HSTS', 'X-Frame-Options', 'misconfiguration', 'cookies sécurisés', ou toute question liée à la configuration sécurité d'une application web. Produit un rapport structuré avec niveau de risque et corrections."
---

# OWASP A02:2025 — Security Misconfiguration Audit

Ce skill permet d'auditer la configuration sécurité d'une application web. Classée #2 dans le Top 10 OWASP 2025 (montée depuis #5 en 2021), cette catégorie touche 100% des applications testées. Elle couvre 16 CWEs dont :

- **CWE-16** : Configuration
- **CWE-611** : XXE (XML External Entity)
- **CWE-526** : Exposition d'informations via variables d'environnement
- **CWE-489** : Code de debug actif en production
- **CWE-614** : Cookie sensible sans attribut Secure
- **CWE-1004** : Cookie sensible sans flag HttpOnly
- **CWE-942** : Politique cross-domain permissive

## Méthodologie d'audit

### Étape 1 — Collecter le contexte

Demander à l'utilisateur :
1. **Stack technique** : framework, serveur, hébergement (Vercel, AWS, VPS, Docker...)
2. **Environnement** : production déjà en ligne ou pré-déploiement ?
3. **Fichiers clés à analyser** : next.config.js/ts, vercel.json, .env*, Dockerfile, docker-compose.yml, nginx.conf, middleware, configuration d'erreurs
4. **Services cloud** : buckets S3, bases de données managées, CDN ?

### Étape 2 — Checklist d'audit

Pour chaque point, noter : ✅ OK / ⚠️ À améliorer / ❌ Vulnérable / 🔍 Non vérifiable

#### 2.1 — Headers HTTP de sécurité
- [ ] `Strict-Transport-Security` (HSTS) est présent avec max-age >= 31536000
- [ ] `X-Content-Type-Options: nosniff` est présent
- [ ] `X-Frame-Options: DENY` ou `SAMEORIGIN` est présent
- [ ] `Content-Security-Policy` (CSP) est configuré et restrictif
- [ ] `Referrer-Policy` est défini (strict-origin-when-cross-origin ou plus strict)
- [ ] `Permissions-Policy` restreint les API sensibles (camera, microphone, geolocation)
- [ ] Le header `X-Powered-By` est supprimé (ne pas révéler le framework)
- [ ] Le header `Server` ne révèle pas la version du serveur

#### 2.2 — Gestion des erreurs
- [ ] Les stack traces ne sont PAS affichées en production
- [ ] Les erreurs 500 retournent un message générique, pas les détails internes
- [ ] Les pages d'erreur custom sont configurées (404, 500)
- [ ] Les erreurs API retournent un format cohérent sans données sensibles
- [ ] Un système centralisé de gestion d'erreurs est en place (ex: Sentry, mais sans exposer les détails aux utilisateurs)

#### 2.3 — Mode debug et features de dev
- [ ] Le mode debug est désactivé en production
- [ ] Les source maps ne sont PAS exposées en production
- [ ] Les outils de dev (Storybook, Swagger UI, phpMyAdmin, adminer) ne sont pas accessibles en production
- [ ] Les endpoints de test/démo sont supprimés ou protégés
- [ ] Le hot reload / HMR n'est pas actif en production

#### 2.4 — Variables d'environnement et secrets
- [ ] Le fichier `.env` n'est PAS dans le repo git (vérifié dans `.gitignore`)
- [ ] Aucun secret n'est hardcodé dans le code source
- [ ] Les variables `NEXT_PUBLIC_*` ne contiennent PAS de secrets (elles sont exposées côté client)
- [ ] Les clés API et tokens utilisent des variables d'environnement côté serveur
- [ ] Les secrets de production sont gérés via un système dédié (Vercel env vars, vault, etc.)
- [ ] Les credentials par défaut ont été changés

#### 2.5 — Fichiers et répertoires exposés
- [ ] `.git/` n'est pas accessible publiquement
- [ ] `.env`, `.env.local`, `.env.production` ne sont pas accessibles
- [ ] `node_modules/` n'est pas servi
- [ ] Les fichiers de backup (*.bak, *.sql, *.dump) ne sont pas dans la racine web
- [ ] Le directory listing est désactivé
- [ ] `robots.txt` ne révèle pas de chemins sensibles
- [ ] Les fichiers de configuration (docker-compose.yml, Dockerfile) ne sont pas servis

#### 2.6 — Configuration des cookies
- [ ] Les cookies de session ont le flag `HttpOnly`
- [ ] Les cookies de session ont le flag `Secure`
- [ ] Les cookies ont un attribut `SameSite` (Lax ou Strict)
- [ ] Les cookies ne contiennent pas d'informations sensibles en clair
- [ ] La durée de vie des cookies est raisonnable

#### 2.7 — Configuration HTTPS/TLS
- [ ] HTTPS est forcé (redirection HTTP → HTTPS)
- [ ] HSTS est activé
- [ ] Le certificat TLS est valide et non expiré
- [ ] Les protocoles TLS obsolètes (TLS 1.0, 1.1) sont désactivés
- [ ] Mixed content (HTTP dans une page HTTPS) est absent

#### 2.8 — Configuration du framework/plateforme
- [ ] Les features inutiles du framework sont désactivées
- [ ] Les comptes par défaut sont supprimés ou désactivés
- [ ] La configuration est identique entre les environnements (dev/staging/prod) sauf les credentials
- [ ] Les permissions cloud (S3, Vercel, etc.) suivent le principe du moindre privilège
- [ ] Le runtime Node.js est à jour

#### 2.9 — XXE (XML External Entity)
- [ ] Si XML est utilisé, le parsing d'entités externes est désactivé
- [ ] Si possible, JSON est préféré à XML
- [ ] Les parseurs XML sont configurés pour ignorer les DTD externes

#### 2.10 — Hardening du déploiement
- [ ] Le processus de déploiement est automatisé et reproductible
- [ ] Les dépendances de dev ne sont PAS installées en production
- [ ] L'image Docker (si utilisée) est basée sur une image minimale (alpine, distroless)
- [ ] Les ports inutiles ne sont pas exposés

### Étape 3 — Produire le rapport

Même format que les autres skills OWASP :

```
## Rapport d'audit OWASP A02:2025 — Security Misconfiguration
### Application : [nom]
### Date : [date]
### Stack : [stack]
### Environnement audité : [prod/staging/dev]

---

### Synthèse
- Points audités : X/Y
- ✅ Conformes : N
- ⚠️ À améliorer : N
- ❌ Vulnérables : N
- 🔍 Non vérifiables : N

### Détail par catégorie

#### [Catégorie]
**Statut** : ✅ / ⚠️ / ❌
**Constat** : Description factuelle
**Risque** : Critique / Élevé / Moyen / Faible
**Recommandation** : Action concrète
**Référence** : Lien OWASP

---

### Prochaines étapes recommandées
1. ...
2. ...
```

### Étape 4 — Remédiation

Pour chaque point ❌ ou ⚠️, consulter `references/remediation.md` pour des exemples de code correctif adaptés au stack.

## Références OWASP

- Page officielle : https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/
- HTTP Headers Cheat Sheet : https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html
- Error Handling Cheat Sheet : https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html
- Docker Security Cheat Sheet : https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html
- XXE Prevention : https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html
- NodeJS Security Cheat Sheet : https://cheatsheetseries.owasp.org/cheatsheets/Nodejs_Security_Cheat_Sheet.html
- ASVS V13 Configuration : https://github.com/OWASP/ASVS/blob/master/5.0/en/0x22-V13-Configuration.md
- OWASP Testing Guide - Configuration Management : https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/README
