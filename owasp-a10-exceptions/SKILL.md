---
name: owasp-a10-exceptions
description: "Audit de sécurité web focalisé sur le Mishandling of Exceptional Conditions (OWASP A10:2025). Nouvelle catégorie 2025. Utiliser ce skill quand l'utilisateur veut auditer la gestion des erreurs, exceptions et conditions exceptionnelles de son application. Couvre : try/catch manquants, failing open vs failing closed, erreurs non gérées en Node.js/Next.js, messages d'erreur avec informations sensibles, transactions non rollback, gestion des timeouts, limites de ressources, race conditions liées aux erreurs, error boundaries React. Déclencher ce skill dès que l'utilisateur mentionne 'error handling', 'gestion erreurs', 'exceptions', 'try catch', 'failing open', 'fail safe', 'error boundary', 'unhandled rejection', 'crash', 'timeout', 'resilience', ou toute question liée à la gestion des erreurs de sécurité. Produit un rapport structuré avec niveau de risque et corrections."
---

# OWASP A10:2025 — Mishandling of Exceptional Conditions Audit

Ce skill audite la gestion des conditions exceptionnelles d'une application. **Nouvelle catégorie** dans le Top 10 2025, elle se concentre sur les erreurs mal gérées qui créent des vulnérabilités : crashes, états imprévisibles, failles de sécurité quand l'application ne sait pas quoi faire.

CWEs clés :
- **CWE-209** : Message d'erreur contenant des informations sensibles
- **CWE-636** : Failing open (échec en mode ouvert au lieu de fermé)
- **CWE-476** : Déréférencement de pointeur null
- **CWE-234** : Paramètre manquant non géré
- **CWE-274** : Gestion incorrecte des privilèges insuffisants
- **CWE-754** : Vérification incorrecte de conditions exceptionnelles
- **CWE-755** : Gestion incorrecte des conditions exceptionnelles

## Méthodologie d'audit

### Étape 1 — Collecter le contexte

Demander à l'utilisateur :
1. **Error handling global** : Error Boundaries React, middleware d'erreur Express, pages error.tsx Next.js ?
2. **Monitoring** : Sentry, Datadog, logs structurés ?
3. **Transactions** : opérations financières, workflows multi-étapes ?
4. **Fichiers clés** : error.tsx, global-error.tsx, middleware, API routes, Server Actions

### Étape 2 — Checklist d'audit

#### 2.1 — Gestion globale des erreurs
- [ ] Un Error Boundary React est en place (`error.tsx` dans l'App Router)
- [ ] Un `global-error.tsx` est en place pour les erreurs de layout
- [ ] Les erreurs non attrapées (unhandled rejections) sont gérées au niveau process
- [ ] Un middleware de gestion d'erreurs est en place pour les API
- [ ] Les erreurs sont loggées vers un service de monitoring (Sentry)

#### 2.2 — Failing Closed (fail-safe)
- [ ] En cas d'erreur, le comportement par défaut est de **refuser** l'action (deny by default)
- [ ] Un timeout de paiement n'entraîne PAS une commande gratuite
- [ ] Une erreur d'autorisation n'accorde PAS l'accès
- [ ] Une erreur de validation n'accepte PAS les données
- [ ] Les transactions DB sont rollback en cas d'erreur partielle
- [ ] Un service externe indisponible ne casse pas les contrôles de sécurité

#### 2.3 — Messages d'erreur
- [ ] Les stack traces ne sont PAS exposées en production
- [ ] Les messages d'erreur ne révèlent PAS l'architecture interne (noms de tables, chemins de fichiers, versions)
- [ ] Les erreurs DB (Prisma, PostgreSQL) sont interceptées et remplacées par un message générique
- [ ] Les erreurs d'authentification ne différencient pas "user inexistant" de "password incorrect"

#### 2.4 — Try/catch appropriés
- [ ] Toutes les opérations async ont un try/catch ou un `.catch()`
- [ ] Les `JSON.parse()` sont dans un try/catch
- [ ] Les appels à des APIs externes sont dans un try/catch avec timeout
- [ ] Les opérations de fichiers sont dans un try/catch
- [ ] Les catch blocks ne sont PAS vides (pas de `catch {}` silencieux)

#### 2.5 — Limites et quotas de ressources
- [ ] Les requêtes ont un timeout configuré (pas d'attente infinie)
- [ ] La taille des body de requêtes est limitée
- [ ] Le nombre de résultats retournés par les requêtes DB est borné (pagination)
- [ ] Les boucles et récursions ont des limites
- [ ] La mémoire est surveillée (pas de fuites mémoire silencieuses)

#### 2.6 — Transactions et atomicité
- [ ] Les opérations multi-étapes utilisent des transactions DB
- [ ] Les transactions sont rollback entièrement en cas d'échec (pas de commit partiel)
- [ ] Les opérations idempotentes sont protégées contre les doublons (idempotency key)
- [ ] Les retries sur erreur transiente ont un backoff exponentiel et un max retries

#### 2.7 — Conditions de course liées aux erreurs
- [ ] Les erreurs pendant des opérations concurrentes ne laissent pas de données inconsistantes
- [ ] Les verrous (locks) sont relâchés même en cas d'erreur (finally block)
- [ ] Les connexions DB/réseau sont fermées en cas d'erreur (connection pool)

### Étape 3 — Scan automatique

```bash
# Catch vides
grep -rn 'catch.*{.*}' --include="*.ts" --include="*.tsx" --include="*.js" src/ | grep -v "\/\/"
grep -Prn 'catch\s*\(\w*\)\s*\{\s*\}' --include="*.ts" --include="*.tsx" src/

# Promesses sans catch
grep -rn '\.then(' --include="*.ts" --include="*.js" src/ | grep -v '\.catch\|await\|try'

# JSON.parse sans try/catch (approximatif)
grep -rn 'JSON\.parse' --include="*.ts" --include="*.js" src/

# Stack traces potentiellement exposées
grep -rn 'error\.stack\|err\.stack\|error\.message' --include="*.ts" --include="*.tsx" src/ | grep -v 'console\|logger\|sentry\|log'

# Vérifier error.tsx et global-error.tsx
find src app -name "error.tsx" -o -name "global-error.tsx" 2>/dev/null

# Transactions sans rollback
grep -rn '\$transaction' --include="*.ts" --include="*.js" src/
```

### Étape 4 — Rapport et remédiation

Format standard. Consulter `references/remediation.md`.

## Références OWASP

- Page officielle : https://owasp.org/Top10/2025/A10_2025-Mishandling_of_Exceptional_Conditions/
- Error Handling Cheat Sheet : https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html
- ASVS V16 Logging and Error Handling : https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
