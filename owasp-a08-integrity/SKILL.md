---
name: owasp-a08-integrity
description: "Audit de sécurité web focalisé sur les Software or Data Integrity Failures (OWASP A08:2025). Utiliser ce skill quand l'utilisateur veut auditer l'intégrité des données et du code de son application. Couvre : scripts CDN tiers (SRI), désérialisation non sécurisée, mass assignment/prototype pollution, intégrité du pipeline CI/CD, signatures de code, cookies non vérifiés, auto-update non signé, inclusion de code depuis des sources non fiables. Déclencher ce skill dès que l'utilisateur mentionne 'intégrité données', 'CDN sécurité', 'SRI', 'subresource integrity', 'désérialisation', 'mass assignment', 'prototype pollution', 'pipeline intégrité', 'code signé', 'cookies tampering', ou toute question liée à l'intégrité logicielle et des données. Produit un rapport structuré avec niveau de risque et corrections."
---

# OWASP A08:2025 — Software or Data Integrity Failures Audit

Ce skill audite l'intégrité du code et des données d'une application web. Au #8 en 2025, cette catégorie se concentre sur les situations où l'application fait confiance à du code ou des données sans vérifier leur intégrité.

Différence avec A03 (Supply Chain) : A03 couvre la gestion des dépendances et du pipeline au niveau organisationnel. A08 couvre les failles d'intégrité au niveau du code et des données : scripts tiers non vérifiés, désérialisation non sécurisée, mass assignment, cookies non signés.

CWEs clés :
- **CWE-829** : Inclusion de fonctionnalité depuis une source non fiable
- **CWE-502** : Désérialisation de données non fiables
- **CWE-915** : Modification incontrôlée d'attributs dynamiques (mass assignment)
- **CWE-565** : Dépendance à des cookies sans vérification d'intégrité
- **CWE-494** : Téléchargement de code sans vérification d'intégrité
- **CWE-345** : Vérification insuffisante de l'authenticité des données

## Méthodologie d'audit

### Étape 1 — Collecter le contexte

Demander à l'utilisateur :
1. **Scripts tiers** : CDN utilisés (analytics, fonts, widgets, paiement) ?
2. **Sérialisation** : JSON.parse sur des données client, cookies sérialisés ?
3. **CI/CD** : comment les artefacts sont-ils construits et déployés ?
4. **Fichiers clés** : layout/page avec `<script>` externes, API routes avec body parsing, middleware

### Étape 2 — Checklist d'audit

#### 2.1 — Scripts et ressources tiers (CDN)
- [ ] Tous les scripts chargés depuis un CDN utilisent l'attribut `integrity` (SRI — Subresource Integrity)
- [ ] Les scripts tiers sont chargés avec `crossorigin="anonymous"`
- [ ] Le nombre de scripts tiers est minimisé
- [ ] Les scripts tiers critiques (paiement, auth) sont chargés depuis des sources vérifiées
- [ ] Une CSP est en place pour restreindre les sources de scripts autorisées

#### 2.2 — Mass Assignment / Prototype Pollution
- [ ] Les API routes ne font PAS de spread direct de `req.body` dans les modèles de données
- [ ] Les champs acceptés sont explicitement listés (allowlist, pas de blocklist)
- [ ] Les champs sensibles (role, isAdmin, price) ne sont JAMAIS modifiables depuis le body client
- [ ] La protection contre le prototype pollution est en place (`Object.create(null)` ou validation Zod)
- [ ] L'ORM utilise des `select` ou `data` explicites (pas de spread d'objet utilisateur)

#### 2.3 — Désérialisation
- [ ] `JSON.parse()` est utilisé avec un try/catch (pas de crash sur un JSON malformé)
- [ ] Les données désérialisées sont validées avec un schéma (Zod) avant utilisation
- [ ] Aucune désérialisation de formats complexes (XML, YAML) depuis des données client sans validation
- [ ] Les cookies ne contiennent pas d'objets sérialisés non signés

#### 2.4 — Intégrité des cookies et tokens
- [ ] Les cookies contenant des données sont signés (ex: via NextAuth ou signature HMAC)
- [ ] Les données de session ne sont pas stockées en clair dans les cookies côté client
- [ ] Les JWT sont vérifiés avec une signature avant toute utilisation des claims
- [ ] Les cookies ne sont pas utilisés comme seule source de vérité pour les décisions de sécurité

#### 2.5 — Intégrité du build et déploiement
- [ ] Les artefacts de build ne sont pas modifiés entre la construction et le déploiement
- [ ] Le même artefact est promu entre les environnements (pas de rebuild par env)
- [ ] Les déploiements sont immutables (pas de modification en place)
- [ ] Les mises à jour auto (si utilisées) vérifient une signature

#### 2.6 — Inclusion de code externe
- [ ] Pas de `<iframe>` vers des sources non fiables sans sandbox
- [ ] Les webhooks entrants vérifient une signature (Stripe, GitHub, etc.)
- [ ] Les API tierces sont appelées en HTTPS exclusivement
- [ ] Les redirections vers des domaines externes sont contrôlées

### Étape 3 — Scan automatique

```bash
# Scripts CDN sans SRI
grep -rn '<script.*src=.*http' --include="*.tsx" --include="*.jsx" --include="*.html" src/ | grep -v "integrity"

# Mass assignment — spread de body dans Prisma
grep -rn '\.\.\.req\.body\|\.\.\.body\|data:.*\.\.\.req\|data:.*\.\.\.body' --include="*.ts" --include="*.js" src/

# Prototype pollution vectors
grep -rn 'Object\.assign.*req\|Object\.assign.*body\|__proto__\|constructor\[' --include="*.ts" --include="*.js" src/

# JSON.parse sans try/catch
grep -rn 'JSON\.parse' --include="*.ts" --include="*.js" src/

# Iframes non sandboxées
grep -rn '<iframe' --include="*.tsx" --include="*.jsx" --include="*.html" src/ | grep -v "sandbox"

# Webhooks sans vérification de signature
grep -rn 'webhook' --include="*.ts" --include="*.js" src/
```

### Étape 4 — Produire le rapport

Format standard (identique aux autres skills OWASP).

### Étape 5 — Remédiation

Consulter `references/remediation.md`.

## Références OWASP

- Page officielle : https://owasp.org/Top10/2025/A08_2025-Software_or_Data_Integrity_Failures/
- Deserialization Cheat Sheet : https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html
- Mass Assignment Cheat Sheet : https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html
- Prototype Pollution Prevention : https://cheatsheetseries.owasp.org/cheatsheets/Prototype_Pollution_Prevention_Cheat_Sheet.html
- Software Supply Chain Security : https://cheatsheetseries.owasp.org/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.html
- Third Party JavaScript Management : https://cheatsheetseries.owasp.org/cheatsheets/Third_Party_Javascript_Management_Cheat_Sheet.html
