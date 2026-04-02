---
name: owasp-a04-crypto
description: "Audit de sécurité web focalisé sur les Cryptographic Failures (OWASP A04:2025). Utiliser ce skill quand l'utilisateur veut auditer les pratiques cryptographiques de son application. Couvre : hashing de mots de passe, chiffrement des données au repos et en transit, gestion des clés, TLS/HTTPS, génération de nombres aléatoires, tokens, JWT, données sensibles exposées. Déclencher ce skill dès que l'utilisateur mentionne 'chiffrement', 'cryptographie', 'hashing', 'mot de passe stocké', 'bcrypt', 'argon2', 'TLS', 'HTTPS', 'clé secrète', 'données sensibles', 'RGPD chiffrement', 'token aléatoire', 'Math.random sécurité', 'crypto', ou toute question liée à la cryptographie dans une application web. Produit un rapport structuré avec niveau de risque et corrections."
---

# OWASP A04:2025 — Cryptographic Failures Audit

Ce skill audite les pratiques cryptographiques d'une application web. Descendue au #4 dans le Top 10 2025, cette catégorie couvre 32 CWEs avec un taux d'incidence moyen de 3.80%.

CWEs les plus courantes :
- **CWE-327** : Algorithme cryptographique cassé ou risqué
- **CWE-331** : Entropie insuffisante
- **CWE-338** : PRNG cryptographiquement faible
- **CWE-321** : Clé cryptographique hardcodée
- **CWE-916** : Hash de mot de passe avec effort de calcul insuffisant
- **CWE-319** : Transmission en clair d'informations sensibles
- **CWE-759** : Hash sans sel (salt)

## Méthodologie d'audit

### Étape 1 — Collecter le contexte

Demander à l'utilisateur :
1. **Données sensibles** : quelles données sensibles l'app manipule-t-elle ? (mots de passe, données perso, paiements, données de santé)
2. **Stack auth** : NextAuth, auth custom, JWT, sessions ?
3. **Base de données** : comment les mots de passe sont-ils stockés ?
4. **Fichiers clés** : config auth, schéma DB (Prisma schema), gestion des tokens, .env
5. **Contraintes réglementaires** : RGPD, PCI DSS ?

### Étape 2 — Checklist d'audit

Pour chaque point, noter : ✅ OK / ⚠️ À améliorer / ❌ Vulnérable / 🔍 Non vérifiable

#### 2.1 — Hashing des mots de passe
- [ ] Les mots de passe sont hashés avec un algorithme adaptatif (Argon2, bcrypt, scrypt)
- [ ] MD5 et SHA1/SHA256 ne sont PAS utilisés pour hasher les mots de passe
- [ ] Un sel (salt) unique par mot de passe est utilisé (automatique avec bcrypt/Argon2)
- [ ] Le work factor / cost est suffisant (bcrypt >= 12 rounds, Argon2 >= settings recommandés)
- [ ] Les mots de passe ne sont JAMAIS stockés en clair ou encodés en base64
- [ ] Les mots de passe ne sont JAMAIS loggés

#### 2.2 — Chiffrement des données en transit
- [ ] HTTPS est forcé sur toute l'application (pas de HTTP)
- [ ] HSTS est activé avec un max-age suffisant (>= 1 an)
- [ ] TLS 1.2 minimum est requis (TLS 1.0 et 1.1 désactivés)
- [ ] Les certificats TLS sont valides et renouvelés automatiquement (Let's Encrypt)
- [ ] Pas de mixed content (ressources HTTP dans des pages HTTPS)
- [ ] Les formulaires de login sont servis et soumis en HTTPS

#### 2.3 — Chiffrement des données au repos
- [ ] Les données sensibles stockées en DB sont chiffrées si nécessaire (données de santé, données financières)
- [ ] Les backups de DB sont chiffrés
- [ ] Le chiffrement au repos du fournisseur cloud est activé (Neon, AWS RDS, etc.)
- [ ] Les données sensibles inutiles sont supprimées plutôt que conservées

#### 2.4 — Gestion des clés et secrets
- [ ] Aucune clé cryptographique n'est hardcodée dans le code source
- [ ] Aucune clé n'est commitée dans l'historique git
- [ ] Les clés de chiffrement sont rotées régulièrement
- [ ] Les clés par défaut du framework ont été changées (ex: `NEXTAUTH_SECRET`)
- [ ] Les secrets sont stockés dans des variables d'environnement ou un vault
- [ ] Le `NEXTAUTH_SECRET` (ou équivalent) a une entropie suffisante (>= 32 caractères aléatoires)

#### 2.5 — Génération de nombres aléatoires
- [ ] `Math.random()` n'est PAS utilisé pour des valeurs liées à la sécurité
- [ ] `crypto.randomBytes()` ou `crypto.randomUUID()` est utilisé pour les tokens, IDs de session, etc.
- [ ] Les IDs exposés publiquement ne sont pas séquentiels (pas d'auto-increment exposé)

#### 2.6 — JWT et tokens
- [ ] Les JWT utilisent un algorithme de signature fort (HS256 minimum, RS256/ES256 préféré)
- [ ] L'algorithme `none` est explicitement rejeté
- [ ] La vérification de signature spécifie l'algorithme attendu (pas de confusion d'algorithme)
- [ ] Les JWT ont une durée de vie courte (< 15-30 min pour les access tokens)
- [ ] Les tokens de réinitialisation de mot de passe sont à usage unique et expirent rapidement

#### 2.7 — Données sensibles dans les réponses
- [ ] Les mots de passe ne sont JAMAIS retournés dans les réponses API
- [ ] Les données sensibles ne sont pas mises en cache (CDN, navigateur)
- [ ] Le header `Cache-Control: no-store` est utilisé pour les réponses contenant des données sensibles
- [ ] Les données personnelles (RGPD) sont servies uniquement aux utilisateurs autorisés

#### 2.8 — Cookies et stockage client
- [ ] Les tokens/sessions ne sont pas stockés dans `localStorage` (vulnérable au XSS)
- [ ] Les cookies de session utilisent les flags `Secure` et `HttpOnly`
- [ ] Les données sensibles ne sont pas stockées dans le stockage du navigateur en clair

### Étape 3 — Recherche dans le code

Si l'utilisateur fournit l'accès au code, chercher les patterns problématiques :

```bash
# Patterns dangereux à chercher
grep -rn "Math.random" --include="*.ts" --include="*.tsx" --include="*.js" src/
grep -rn "md5\|sha1\|SHA1\|MD5" --include="*.ts" --include="*.js" src/
grep -rn "createHash.*md5\|createHash.*sha1" --include="*.ts" --include="*.js" src/
grep -rn "password.*=.*['\"]" --include="*.ts" --include="*.js" --include="*.env" .
grep -rn "secret.*=.*['\"]" --include="*.ts" --include="*.js" src/
grep -rn "localStorage.*token\|localStorage.*session\|localStorage.*password" --include="*.ts" --include="*.tsx" src/
grep -rn "algorithm.*none" --include="*.ts" --include="*.js" src/
grep -rn "ECB\|DES\|RC4\|Blowfish" --include="*.ts" --include="*.js" src/
```

### Étape 4 — Produire le rapport

```
## Rapport d'audit OWASP A04:2025 — Cryptographic Failures
### Application : [nom]
### Date : [date]
### Stack : [stack]
### Données sensibles identifiées : [liste]

---

### Synthèse
- Points audités : X/Y
- ✅ Conformes : N
- ⚠️ À améliorer : N
- ❌ Vulnérables : N
- 🔍 Non vérifiables : N

### Patterns dangereux détectés dans le code
| Fichier | Ligne | Pattern | Risque |
|---------|-------|---------|--------|
| ...     | ...   | ...     | ...    |

### Détail par catégorie
(même format que les autres skills)

### Prochaines étapes recommandées
1. ...
2. ...
```

### Étape 5 — Remédiation

Consulter `references/remediation.md` pour les correctifs détaillés.

## Références OWASP

- Page officielle : https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/
- Password Storage : https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- Cryptographic Storage : https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html
- Transport Layer Protection : https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html
- Key Management : https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html
- HSTS : https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html
- ASVS V11 Cryptography : https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
- ASVS V12 Secure Communication : https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md
