---
name: owasp-a03-supply-chain
description: "Audit de sécurité web focalisé sur les Software Supply Chain Failures (OWASP A03:2025). Utiliser ce skill quand l'utilisateur veut auditer les dépendances, le pipeline CI/CD, ou la chaîne d'approvisionnement logicielle de son application. Couvre : dépendances vulnérables, packages obsolètes, lockfile integrity, npm/pnpm audit, SBOM, sécurité du CI/CD (GitHub Actions), scripts postinstall malveillants, dépendances transitives, intégrité des artefacts. Déclencher ce skill dès que l'utilisateur mentionne 'audit dépendances', 'npm audit', 'pnpm audit', 'packages vulnérables', 'supply chain', 'mise à jour dépendances', 'lockfile', 'SBOM', 'CI/CD security', 'GitHub Actions security', 'dependabot', 'renovate', ou toute question liée à la sécurité de la chaîne logicielle. Produit un rapport structuré avec niveau de risque et corrections."
---

# OWASP A03:2025 — Software Supply Chain Failures Audit

Ce skill audite la chaîne d'approvisionnement logicielle d'une application. Nouvelle catégorie dans le Top 10 2025 (remplace "Vulnerable and Outdated Components" avec un scope élargi), elle couvre non seulement les dépendances vulnérables mais aussi les compromissions de pipelines, packages malveillants, et failles dans le processus de build/distribution.

Classée #1 dans le sondage communautaire OWASP 2025, avec un taux d'incidence moyen de 5.72%.

CWEs clés :
- **CWE-1395** : Dépendance à un composant tiers vulnérable
- **CWE-1104** : Utilisation de composants tiers non maintenus
- **CWE-1329** : Dépendance à un composant non mis à jour
- **CWE-1357** : Dépendance à un composant insuffisamment fiable

## Méthodologie d'audit

### Étape 1 — Collecter le contexte

Demander à l'utilisateur :
1. **Package manager** : pnpm, npm ou yarn ?
2. **Fichiers clés** : package.json, pnpm-lock.yaml (ou package-lock.json), .npmrc
3. **CI/CD** : GitHub Actions, GitLab CI, Vercel ? Fournir les fichiers de workflow
4. **Outils existants** : Dependabot, Renovate, Snyk déjà en place ?

### Étape 2 — Checklist d'audit

Pour chaque point, noter : ✅ OK / ⚠️ À améliorer / ❌ Vulnérable / 🔍 Non vérifiable

#### 2.1 — Dépendances connues vulnérables
- [ ] `pnpm audit` (ou `npm audit`) ne retourne aucune vulnérabilité critique ou haute
- [ ] Les vulnérabilités moyennes ont été évaluées et un plan de correction existe
- [ ] Les dépendances avec des CVE connues sont documentées avec justification si non corrigées

#### 2.2 — Dépendances obsolètes ou non maintenues
- [ ] Aucune dépendance directe n'est abandonnée (dernier commit > 2 ans, archivée)
- [ ] Les versions majeures ne sont pas en retard de plus de 2 versions (ex: React 16 quand React 19 existe)
- [ ] Le framework principal (Next.js, Express) est sur une version supportée
- [ ] Le runtime Node.js est sur une version LTS active

#### 2.3 — Lockfile et intégrité
- [ ] Un lockfile existe (`pnpm-lock.yaml`, `package-lock.json`) et est commité dans git
- [ ] Le CI utilise `--frozen-lockfile` (pnpm) ou `ci` (npm) pour ne pas modifier le lockfile
- [ ] Le lockfile n'a pas été modifié manuellement
- [ ] Les checksums/integrity hashes sont présents dans le lockfile

#### 2.4 — Surface d'attaque des dépendances
- [ ] Les dépendances de dev ne sont PAS installées en production (`--prod` ou `--omit=dev`)
- [ ] Le nombre de dépendances directes est raisonnable (pas de bloat)
- [ ] Les dépendances inutilisées sont identifiées et supprimées (via `depcheck` ou équivalent)
- [ ] Les dépendances avec des scripts `postinstall` ont été vérifiées

#### 2.5 — Sources des packages
- [ ] Les packages proviennent uniquement de sources de confiance (registry npm officiel)
- [ ] Le fichier `.npmrc` ne contient pas de registry non fiable
- [ ] Les packages internes (scoped) utilisent un registry privé configuré correctement
- [ ] Pas de dépendances installées depuis une URL git directe non vérifiée

#### 2.6 — Sécurité du CI/CD
- [ ] Les workflows GitHub Actions utilisent des actions avec hash SHA épinglé (pas de tags mutables)
- [ ] Les secrets CI/CD sont dans des variables d'environnement chiffrées (pas en dur dans les workflows)
- [ ] Les permissions des workflows sont restreintes (`permissions:` explicite)
- [ ] Le `GITHUB_TOKEN` a les permissions minimales nécessaires
- [ ] Les pull requests de forks n'ont pas accès aux secrets
- [ ] Le pipeline sépare les environnements (dev/staging/prod) avec des credentials différents

#### 2.7 — Séparation des responsabilités
- [ ] Un développeur seul ne peut pas push directement en production
- [ ] Les branches protégées requièrent des reviews
- [ ] Les déploiements passent par un pipeline automatisé (pas de déploiement manuel)
- [ ] Les rollbacks sont possibles en cas de compromission d'un vendor

#### 2.8 — Monitoring et veille
- [ ] Un outil de monitoring des vulnérabilités est en place (Dependabot, Renovate, Snyk)
- [ ] Les alertes de sécurité GitHub sont activées sur le repo
- [ ] Un processus de triage des alertes existe (qui regarde, quand, quelle priorité)
- [ ] Les mises à jour de sécurité sont appliquées en < 7 jours pour les critiques

#### 2.9 — SBOM (Software Bill of Materials)
- [ ] Un SBOM peut être généré pour l'application
- [ ] Les dépendances transitives sont connues et tracées
- [ ] Le SBOM est à jour et reflète le dernier build

#### 2.10 — Intégrité du build
- [ ] Le build est reproductible (même code → même artefact)
- [ ] Les artefacts de build ne sont pas modifiés après construction
- [ ] Les images Docker (si utilisées) sont basées sur des tags immutables (digest SHA, pas `latest`)

### Étape 3 — Audit automatisé

Avant de produire le rapport, exécuter les commandes suivantes si l'utilisateur fournit l'accès au repo :

```bash
# 1. Audit des vulnérabilités
pnpm audit --json 2>/dev/null || npm audit --json 2>/dev/null

# 2. Packages obsolètes
pnpm outdated 2>/dev/null || npm outdated 2>/dev/null

# 3. Dépendances inutilisées (si depcheck est disponible)
npx depcheck --json 2>/dev/null

# 4. Vérifier les scripts postinstall suspects
cat package.json | grep -A 2 '"postinstall"'
cat pnpm-lock.yaml | grep -c "postinstall" 2>/dev/null

# 5. Vérifier le .npmrc
cat .npmrc 2>/dev/null

# 6. Vérifier les GitHub Actions pour les tags non épinglés
grep -r "uses:" .github/workflows/ | grep -v "@[a-f0-9]\{40\}" 2>/dev/null
```

### Étape 4 — Produire le rapport

```
## Rapport d'audit OWASP A03:2025 — Software Supply Chain Failures
### Application : [nom]
### Date : [date]
### Package manager : [pnpm/npm/yarn]
### Nombre de dépendances directes : [N]
### Nombre de dépendances totales (transitives incluses) : [N]

---

### Synthèse
- Points audités : X/Y
- ✅ Conformes : N
- ⚠️ À améliorer : N
- ❌ Vulnérables : N
- 🔍 Non vérifiables : N

### Vulnérabilités détectées
| Package | Version | Sévérité | CVE | Fix disponible |
|---------|---------|----------|-----|----------------|
| ...     | ...     | ...      | ... | ...            |

### Détail par catégorie
(même format que les autres skills)

### Prochaines étapes recommandées
1. ...
2. ...
```

### Étape 5 — Remédiation

Consulter `references/remediation.md` pour les correctifs détaillés.

## Références OWASP

- Page officielle : https://owasp.org/Top10/2025/A03_2025-Software_Supply_Chain_Failures/
- Dependency Graph SBOM : https://cheatsheetseries.owasp.org/cheatsheets/Dependency_Graph_SBOM_Cheat_Sheet.html
- Vulnerable Dependency Management : https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html
- NPM Security Cheat Sheet : https://cheatsheetseries.owasp.org/cheatsheets/NPM_Security_Cheat_Sheet.html
- CI/CD Security Cheat Sheet : https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html
- OWASP Dependency-Track : https://owasp.org/www-project-dependency-track/
- OWASP CycloneDX : https://owasp.org/www-project-cyclonedx/
- GitHub Advisory Database : https://github.com/advisories
- OSV (Open Source Vulnerabilities) : https://osv.dev/
