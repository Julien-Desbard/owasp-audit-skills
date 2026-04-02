---
name: owasp-a05-injection
description: "Audit de sécurité web focalisé sur les failles d'Injection (OWASP A05:2025). Utiliser ce skill quand l'utilisateur veut auditer son application contre les injections SQL, XSS, command injection, ORM injection, NoSQL injection, et autres. Couvre : SQL injection (Prisma, raw queries), XSS (reflected, stored, DOM-based), OS command injection, ORM injection, template injection, header injection, validation des entrées, encodage des sorties, CSP contre XSS. Déclencher ce skill dès que l'utilisateur mentionne 'injection', 'SQL injection', 'XSS', 'cross-site scripting', 'sanitize', 'validation input', 'escape output', 'raw query', 'dangerouslySetInnerHTML', 'eval', 'exec', 'parameterized query', ou toute question liée aux injections dans une application web. Produit un rapport structuré avec niveau de risque et corrections."
---

# OWASP A05:2025 — Injection Audit

Ce skill audite une application web contre les failles d'injection. Descendue au #5 en 2025, cette catégorie reste l'une des plus testées (100% des applications) et possède le plus grand nombre de CVEs (62 445) avec 37 CWEs mappées.

Les injections les plus fréquentes dans un stack Next.js/Node.js/PostgreSQL :
- **CWE-79** : XSS (Cross-Site Scripting) — 30k+ CVEs, haute fréquence
- **CWE-89** : SQL Injection — 14k+ CVEs, haute impact
- **CWE-78** : OS Command Injection
- **CWE-94** : Code Injection (eval)
- **CWE-116** : Encodage/échappement incorrect des sorties
- **CWE-20** : Validation incorrecte des entrées

## Méthodologie d'audit

### Étape 1 — Collecter le contexte

Demander à l'utilisateur :
1. **ORM** : Prisma, Drizzle, TypeORM, Knex, ou SQL brut ?
2. **Frontend** : React (JSX), templates côté serveur ?
3. **API** : REST, GraphQL, tRPC, Server Actions ?
4. **Fichiers clés** : API routes, Server Actions, composants avec entrées utilisateur, requêtes DB custom
5. **Entrées utilisateur** : formulaires, paramètres URL, uploads, headers custom ?

### Étape 2 — Checklist d'audit

Pour chaque point, noter : ✅ OK / ⚠️ À améliorer / ❌ Vulnérable / 🔍 Non vérifiable

#### 2.1 — SQL Injection
- [ ] Aucune requête SQL n'est construite par concaténation de chaînes avec des données utilisateur
- [ ] Les requêtes raw (si utilisées) sont paramétrées (`$queryRaw` avec template literals tagués en Prisma)
- [ ] L'ORM est utilisé systématiquement plutôt que des requêtes SQL brutes
- [ ] Les paramètres de recherche/filtre passent par les méthodes de l'ORM, pas par du SQL dynamique
- [ ] Les noms de colonnes et tables ne sont JAMAIS construits depuis une entrée utilisateur

#### 2.2 — XSS (Cross-Site Scripting)
- [ ] `dangerouslySetInnerHTML` n'est PAS utilisé (ou si oui, l'input est sanitizé avec DOMPurify)
- [ ] Les données utilisateur affichées dans le JSX sont automatiquement échappées par React
- [ ] Les URLs générées dynamiquement sont validées (pas de `javascript:` protocol)
- [ ] Les attributs `href` avec données utilisateur sont vérifiés
- [ ] Les données insérées dans des `<script>` tags sont correctement sérialisées (pas de `JSON.stringify` brut dans le HTML)
- [ ] Une Content Security Policy (CSP) est en place pour mitiger les XSS
- [ ] Les cookies de session ont le flag `HttpOnly` (inaccessibles au JS en cas de XSS)

#### 2.3 — XSS côté serveur (Server-Side)
- [ ] Les emails générés avec du HTML ne contiennent pas de données utilisateur non échappées
- [ ] Les PDF générés ne contiennent pas de données utilisateur non échappées
- [ ] Les réponses HTML construites côté serveur échappent correctement les données

#### 2.4 — OS Command Injection
- [ ] `child_process.exec()` n'est PAS utilisé avec des données utilisateur
- [ ] Si des commandes système sont nécessaires, `child_process.execFile()` est utilisé avec des arguments séparés
- [ ] Les données utilisateur ne sont JAMAIS concaténées dans des commandes shell
- [ ] `eval()`, `new Function()`, `setTimeout(string)` ne sont PAS utilisés avec des données utilisateur

#### 2.5 — ORM Injection (Prisma / Drizzle)
- [ ] Les clauses `where` dynamiques sont construites de manière sûre (pas de spread d'objet utilisateur directement)
- [ ] Les opérateurs Prisma (contains, startsWith, etc.) ne sont pas contrôlables par l'utilisateur
- [ ] Les champs de tri (orderBy) sont validés contre une allowlist
- [ ] La pagination (skip/take) est validée comme des nombres positifs bornés

#### 2.6 — Validation des entrées (Input Validation)
- [ ] Toute entrée utilisateur est validée côté serveur (pas uniquement côté client)
- [ ] Un schéma de validation est utilisé (Zod, Yup, joi)
- [ ] Les types sont vérifiés (string, number, email, URL)
- [ ] Les longueurs max sont imposées
- [ ] Les formats sont validés (regex pour email, téléphone, etc.)
- [ ] Les fichiers uploadés sont validés (type MIME, taille, extension)

#### 2.7 — Header Injection / CRLF
- [ ] Les headers HTTP ne contiennent pas de données utilisateur non sanitizées
- [ ] Les redirections (`Location` header) valident l'URL de destination
- [ ] Les `Set-Cookie` ne sont pas construits avec des données utilisateur brutes

#### 2.8 — Template Injection
- [ ] Si un moteur de template côté serveur est utilisé, les données sont échappées automatiquement
- [ ] Les templates ne permettent pas l'exécution de code arbitraire
- [ ] Les moteurs de template sont en mode sandboxé si disponible

### Étape 3 — Scan automatique du code

```bash
# SQL Injection — requêtes brutes avec concaténation
grep -rn '\$queryRaw\|queryRaw\|executeRaw\|\$executeRaw' --include="*.ts" --include="*.js" src/
grep -rn "query.*+.*req\|query.*+.*param\|query.*+.*body" --include="*.ts" --include="*.js" src/
grep -rn '`SELECT\|`INSERT\|`UPDATE\|`DELETE' --include="*.ts" --include="*.js" src/

# XSS — dangerouslySetInnerHTML et innerHTML
grep -rn "dangerouslySetInnerHTML\|innerHTML" --include="*.tsx" --include="*.jsx" --include="*.ts" src/

# URL injection dans href
grep -rn 'href={.*\(param\|query\|input\|user\|data\)' --include="*.tsx" --include="*.jsx" src/

# Command Injection — exec, eval
grep -rn "child_process\|\.exec(\|\.execSync(" --include="*.ts" --include="*.js" src/
grep -rn "eval(\|new Function(\|setTimeout.*['\"]" --include="*.ts" --include="*.js" src/

# ORM — spread d'objet utilisateur dans where
grep -rn "where:.*\.\.\.req\|where:.*\.\.\.body\|where:.*\.\.\.query" --include="*.ts" --include="*.js" src/

# Validation manquante — routes sans Zod/Yup
grep -rn "req\.body\.\|req\.query\.\|req\.params\." --include="*.ts" --include="*.js" src/ | grep -v "zod\|parse\|validate\|schema"
```

### Étape 4 — Produire le rapport

```
## Rapport d'audit OWASP A05:2025 — Injection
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

### Patterns dangereux détectés
| Fichier | Ligne | Type d'injection | Pattern | Risque |
|---------|-------|------------------|---------|--------|
| ...     | ...   | SQL/XSS/Cmd      | ...     | ...    |

### Détail par catégorie
(même format que les autres skills)

### Prochaines étapes recommandées
1. ...
2. ...
```

### Étape 5 — Remédiation

Consulter `references/remediation.md` pour les correctifs détaillés.

## Références OWASP

- Page officielle : https://owasp.org/Top10/2025/A05_2025-Injection/
- Injection Prevention : https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html
- SQL Injection Prevention : https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
- XSS Prevention : https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
- DOM XSS Prevention : https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html
- OS Command Injection Defense : https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html
- Input Validation : https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html
- Query Parameterization : https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html
- Content Security Policy : https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
