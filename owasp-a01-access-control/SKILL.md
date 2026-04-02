---
name: owasp-a01-access-control
description: "Audit de sécurité web focalisé sur le Broken Access Control (OWASP A01:2025). Utiliser ce skill quand l'utilisateur veut auditer, diagnostiquer ou vérifier la sécurité de son application web concernant le contrôle d'accès. Couvre : IDOR, élévation de privilèges, CSRF, SSRF, CORS, force browsing, JWT/session, path traversal. Déclencher ce skill dès que l'utilisateur mentionne 'audit access control', 'contrôle d'accès', 'IDOR', 'élévation de privilèges', 'CORS', 'CSRF', 'SSRF', 'forcer une URL', 'accès non autorisé', 'permissions', ou toute question liée à l'autorisation dans une application web. Fonctionne par analyse de code source, configuration et architecture. Produit un rapport structuré avec niveau de risque et corrections."
---

# OWASP A01:2025 — Broken Access Control Audit

Ce skill permet d'auditer une application web pour détecter les failles de contrôle d'accès, classées #1 dans le Top 10 OWASP 2025.

## Contexte

Le Broken Access Control couvre les situations où les utilisateurs peuvent agir en dehors de leurs permissions prévues. 100% des applications testées par l'OWASP présentent une forme de faille de contrôle d'accès. Cette catégorie mappe 40 CWEs, dont les plus critiques sont :

- **CWE-200** : Exposition d'informations sensibles à un acteur non autorisé
- **CWE-352** : Cross-Site Request Forgery (CSRF)
- **CWE-918** : Server-Side Request Forgery (SSRF)
- **CWE-639** : Contournement d'autorisation via clé contrôlée par l'utilisateur (IDOR)
- **CWE-862** : Autorisation manquante
- **CWE-863** : Autorisation incorrecte

## Méthodologie d'audit

Quand l'utilisateur demande un audit A01, suivre cette procédure **dans l'ordre** :

### Étape 1 — Collecter le contexte

Demander à l'utilisateur :
1. **Stack technique** : framework (Next.js, Express, etc.), ORM (Prisma, TypeORM...), auth (NextAuth, JWT custom, OAuth...)
2. **Architecture des routes** : API REST, GraphQL, Server Actions, tRPC ?
3. **Modèle de rôles** : quels rôles existent (admin, user, guest...) ?
4. **Fichiers clés à analyser** : middleware d'auth, routes API, configuration CORS, gestion des sessions

### Étape 2 — Checklist d'audit

Pour chaque point, examiner le code fourni et noter : ✅ OK / ⚠️ À améliorer / ❌ Vulnérable / 🔍 Non vérifiable (code non fourni)

#### 2.1 — Deny by Default
- [ ] Les ressources sont-elles protégées par défaut (deny by default) ?
- [ ] Le middleware d'authentification couvre-t-il toutes les routes sauf celles explicitement publiques ?
- [ ] Les nouvelles routes/endpoints sont-ils protégés automatiquement ?

#### 2.2 — Contrôle d'accès côté serveur
- [ ] Les vérifications d'accès sont-elles effectuées côté serveur (pas uniquement côté client) ?
- [ ] Les Server Actions / API Routes vérifient-elles l'identité ET les permissions de l'utilisateur ?
- [ ] Existe-t-il un mécanisme centralisé de vérification d'accès réutilisé partout ?

#### 2.3 — IDOR (Insecure Direct Object References)
- [ ] Les identifiants d'objets (userId, orderId...) dans les URLs/params sont-ils vérifiés contre l'utilisateur authentifié ?
- [ ] Le modèle d'accès vérifie-t-il la propriété (ownership) des ressources ?
- [ ] Les requêtes DB filtrent-elles par `userId` de la session et non par un paramètre contrôlé par l'utilisateur ?

#### 2.4 — Élévation de privilèges
- [ ] Les endpoints admin sont-ils protégés par une vérification de rôle côté serveur ?
- [ ] Un utilisateur standard peut-il accéder aux fonctions admin en modifiant l'URL ou le body de la requête ?
- [ ] Les changements de rôle sont-ils protégés et tracés ?

#### 2.5 — CORS (Cross-Origin Resource Sharing)
- [ ] La configuration CORS est-elle restrictive (pas de `*` en production) ?
- [ ] Les origines autorisées sont-elles explicitement listées ?
- [ ] `Access-Control-Allow-Credentials` n'est-il activé qu'avec des origines spécifiques ?

#### 2.6 — CSRF (Cross-Site Request Forgery)
- [ ] Les mutations (POST/PUT/DELETE) sont-elles protégées par un token CSRF ?
- [ ] Les cookies de session utilisent-ils `SameSite=Lax` ou `Strict` ?
- [ ] Le framework gère-t-il automatiquement la protection CSRF ?

#### 2.7 — SSRF (Server-Side Request Forgery)
- [ ] Les URLs fournies par l'utilisateur sont-elles validées côté serveur avant fetch ?
- [ ] Existe-t-il une allowlist de domaines/IPs autorisés pour les requêtes sortantes ?
- [ ] Les métadonnées cloud (169.254.169.254) sont-elles bloquées ?

#### 2.8 — JWT / Sessions
- [ ] Les JWT ont-ils une durée de vie courte ?
- [ ] Les sessions stateful sont-elles invalidées côté serveur après logout ?
- [ ] Les refresh tokens sont-ils utilisés pour les JWT de longue durée ?
- [ ] Les tokens sont-ils stockés dans des cookies HttpOnly/Secure ?
- [ ] La signature JWT est-elle vérifiée avec un algorithme fort (RS256, ES256) ?

#### 2.9 — Force Browsing / Path Traversal
- [ ] Les fichiers sensibles (.git, .env, backup) sont-ils absents de la racine web ?
- [ ] Le directory listing est-il désactivé ?
- [ ] Les routes protégées renvoient-elles 401/403 et non pas un contenu vide ou un redirect silencieux ?

#### 2.10 — Rate Limiting
- [ ] Les API et controllers critiques sont-ils protégés par du rate limiting ?
- [ ] Les échecs d'accès sont-ils loggés et alertés en cas de tentatives répétées ?

### Étape 3 — Produire le rapport

Générer un rapport structuré avec :

```
## Rapport d'audit OWASP A01:2025 — Broken Access Control
### Application : [nom]
### Date : [date]
### Stack : [stack]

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
**Constat** : Description factuelle de ce qui a été trouvé
**Risque** : Critique / Élevé / Moyen / Faible
**Recommandation** : Action concrète à entreprendre
**Référence** : Lien vers la cheat sheet OWASP pertinente

---

### Prochaines étapes recommandées
1. ...
2. ...
```

### Étape 4 — Remédiation

Pour chaque point ❌ ou ⚠️, consulter le fichier `references/remediation.md` pour fournir des exemples de code correctif adaptés au stack de l'utilisateur.

## Références OWASP

- Page officielle : https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/
- Authorization Cheat Sheet : https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
- Access Control Cheat Sheet : https://cheatsheetseries.owasp.org/cheatsheets/Access_Control_Cheat_Sheet.html
- CSRF Prevention : https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
- SSRF Prevention : https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
- IDOR Prevention : https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html
- ASVS V8 Authorization : https://github.com/OWASP/ASVS/blob/master/5.0/en/0x17-V8-Authorization.md
