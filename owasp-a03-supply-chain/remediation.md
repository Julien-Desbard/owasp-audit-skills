# Remédiation A03:2025 — Software Supply Chain Failures

Guide de remédiation pour pnpm, Node.js, Next.js, GitHub Actions, Vercel.

---

## 1. Audit et correction des vulnérabilités

### Audit avec pnpm

```bash
# Audit simple
pnpm audit

# Audit avec seulement les critiques et hautes
pnpm audit --audit-level high

# Audit en JSON (pour intégration CI)
pnpm audit --json

# Corriger automatiquement quand possible
pnpm audit --fix
```

### Mise à jour sécurisée des dépendances

```bash
# Voir les packages obsolètes
pnpm outdated

# Mettre à jour un package spécifique (patch/minor)
pnpm update lodash

# Mettre à jour vers une nouvelle version majeure
pnpm add lodash@latest

# Mettre à jour toutes les dépendances (prudent — tester après)
pnpm update

# Vérifier que rien n'est cassé après mise à jour
pnpm build && pnpm test
```

---

## 2. Lockfile et intégrité

### .npmrc — Configuration sécurisée pour pnpm

```ini
# .npmrc
# Forcer le lockfile en CI
frozen-lockfile=true

# Vérifier l'intégrité des packages
strict-peer-dependencies=true

# Ne pas exécuter les scripts des dépendances par défaut
# (protection contre les scripts postinstall malveillants)
ignore-scripts=true

# Si ignore-scripts est trop restrictif, au minimum :
# Lister explicitement les packages autorisés à run des scripts
# (fonctionnalité pnpm 9+)
onlyBuiltDependencies=["bcrypt", "sharp"]
```

### CI — Toujours utiliser frozen-lockfile

```yaml
# Dans GitHub Actions
- name: Install dependencies
  run: pnpm install --frozen-lockfile

# JAMAIS ceci en CI :
# run: pnpm install  ← pourrait modifier le lockfile
```

---

## 3. Nettoyage des dépendances inutilisées

### Identifier les dépendances inutilisées

```bash
# Installer depcheck
pnpm add -D depcheck

# Lancer l'analyse
npx depcheck

# Résultat type :
# Unused dependencies
# * lodash
# * moment
# Unused devDependencies
# * @types/express
```

### Supprimer proprement

```bash
# Supprimer une dépendance
pnpm remove lodash moment

# Vérifier que le build passe encore
pnpm build
```

---

## 4. Protection contre les scripts postinstall malveillants

### Vérifier les scripts existants

```bash
# Lister tous les packages avec un postinstall
cat pnpm-lock.yaml | grep -B5 "postinstall" | head -50

# Ou plus précisément, chercher dans node_modules
find node_modules -name "package.json" -exec grep -l "postinstall\|preinstall\|install" {} \; 2>/dev/null | head -20
```

### pnpm — Approuver explicitement les scripts (pnpm 9+)

```json
// package.json
{
  "pnpm": {
    "onlyBuiltDependencies": ["bcrypt", "sharp", "esbuild"],
    "neverBuiltDependencies": ["fsevents"]
  }
}
```

---

## 5. GitHub Actions — Sécurisation

### ❌ VULNÉRABLE — Tags mutables

```yaml
# Un attaquant peut modifier ce que pointe v4
- uses: actions/checkout@v4
- uses: actions/setup-node@v4
```

### ✅ SÉCURISÉ — SHA épinglé

```yaml
# Le hash est immuable — impossible à modifier sans que ça se voie
- uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1
- uses: actions/setup-node@60edb5dd545a775178f52524783378180af0d1f8 # v4.0.2
```

### Trouver les SHA des actions

```bash
# Pour une action donnée, récupérer le SHA du tag
git ls-remote --tags https://github.com/actions/checkout.git | grep "v4.1.1"
```

### Workflow sécurisé complet

```yaml
name: CI
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

# Permissions minimales par défaut
permissions:
  contents: read

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1

      - uses: pnpm/action-setup@a3252b78c470c02df07e9d59298aecedc3ccdd6d # v3.0.0
        with:
          version: 9

      - uses: actions/setup-node@60edb5dd545a775178f52524783378180af0d1f8 # v4.0.2
        with:
          node-version: 20
          cache: 'pnpm'

      - name: Install dependencies
        run: pnpm install --frozen-lockfile

      - name: Audit
        run: pnpm audit --audit-level high

      - name: Build
        run: pnpm build

      - name: Test
        run: pnpm test
```

---

## 6. Dependabot — Configuration

### .github/dependabot.yml

```yaml
version: 2
updates:
  # Dépendances npm
  - package-ecosystem: "npm"
    directory: "/"
    schedule:
      interval: "weekly"
      day: "monday"
    open-pull-requests-limit: 10
    # Grouper les updates mineures/patch
    groups:
      minor-and-patch:
        update-types:
          - "minor"
          - "patch"
    # Ignorer les packages qu'on ne veut pas mettre à jour
    # ignore:
    #   - dependency-name: "some-package"

  # GitHub Actions
  - package-ecosystem: "github-actions"
    directory: "/"
    schedule:
      interval: "weekly"
    open-pull-requests-limit: 5
```

### Alternative : Renovate (renovate.json)

```json
{
  "$schema": "https://docs.renovatebot.com/renovate-schema.json",
  "extends": [
    "config:recommended",
    "helpers:pinGitHubActionDigests",
    ":pinDevDependencies"
  ],
  "packageRules": [
    {
      "matchUpdateTypes": ["minor", "patch"],
      "automerge": true,
      "automergeType": "pr"
    },
    {
      "matchUpdateTypes": ["major"],
      "automerge": false
    }
  ],
  "vulnerabilityAlerts": {
    "enabled": true,
    "labels": ["security"]
  }
}
```

---

## 7. SBOM — Génération

### Avec CycloneDX (recommandé par l'OWASP)

```bash
# Installer le générateur
pnpm add -D @cyclonedx/cyclonedx-npm

# Générer le SBOM au format JSON
npx @cyclonedx/cyclonedx-npm --output-file sbom.json

# Ou en XML
npx @cyclonedx/cyclonedx-npm --output-file sbom.xml --output-format xml
```

### Intégrer dans le CI

```yaml
- name: Generate SBOM
  run: npx @cyclonedx/cyclonedx-npm --output-file sbom.json

- name: Upload SBOM
  uses: actions/upload-artifact@v4
  with:
    name: sbom
    path: sbom.json
```

---

## 8. Protection des branches

### GitHub — Branch protection rules

Configurer dans Settings > Branches > Branch protection rules pour `main` :

- ✅ Require a pull request before merging
- ✅ Require approvals (1 minimum)
- ✅ Require status checks to pass before merging
- ✅ Require branches to be up to date before merging
- ✅ Do not allow bypassing the above settings

---

## 9. Docker — Images immutables

### ❌ VULNÉRABLE — Tag mutable

```dockerfile
FROM node:20-alpine
# "alpine" peut pointer vers une image différente demain
```

### ✅ SÉCURISÉ — Digest SHA

```dockerfile
# Épingler au digest exact
FROM node:20-alpine@sha256:abc123def456...

# Trouver le digest actuel
docker pull node:20-alpine
docker inspect --format='{{index .RepoDigests 0}}' node:20-alpine
```

---

## 10. Script d'audit complet

```bash
#!/bin/bash
# audit-supply-chain.sh — Audit rapide de la supply chain

echo "=== OWASP A03 — Supply Chain Audit ==="
echo ""

# 1. Vulnérabilités
echo "--- 1. Vulnérabilités connues ---"
pnpm audit 2>/dev/null || npm audit 2>/dev/null
echo ""

# 2. Packages obsolètes
echo "--- 2. Packages obsolètes ---"
pnpm outdated 2>/dev/null || npm outdated 2>/dev/null
echo ""

# 3. Lockfile
echo "--- 3. Lockfile ---"
if [ -f "pnpm-lock.yaml" ]; then
  echo "✅ pnpm-lock.yaml présent"
  git ls-files --error-unmatch pnpm-lock.yaml >/dev/null 2>&1 && echo "✅ Commité dans git" || echo "❌ PAS commité dans git"
elif [ -f "package-lock.json" ]; then
  echo "✅ package-lock.json présent"
  git ls-files --error-unmatch package-lock.json >/dev/null 2>&1 && echo "✅ Commité dans git" || echo "❌ PAS commité dans git"
else
  echo "❌ Aucun lockfile trouvé"
fi
echo ""

# 4. .npmrc
echo "--- 4. Configuration .npmrc ---"
if [ -f ".npmrc" ]; then
  echo "Contenu :"
  cat .npmrc
else
  echo "⚠️  Pas de .npmrc (recommandé d'en créer un)"
fi
echo ""

# 5. Scripts postinstall
echo "--- 5. Scripts postinstall dans package.json ---"
grep -A1 '"postinstall"\|"preinstall"\|"install"' package.json 2>/dev/null || echo "✅ Aucun script d'installation custom"
echo ""

# 6. GitHub Actions — tags non épinglés
echo "--- 6. GitHub Actions sans SHA épinglé ---"
if [ -d ".github/workflows" ]; then
  UNPINNED=$(grep -rn "uses:" .github/workflows/ | grep -v "@[a-f0-9]\{40\}" | grep -v "#")
  if [ -z "$UNPINNED" ]; then
    echo "✅ Toutes les actions utilisent des SHA épinglés"
  else
    echo "❌ Actions avec tags mutables :"
    echo "$UNPINNED"
  fi
else
  echo "🔍 Pas de dossier .github/workflows"
fi
echo ""

# 7. Node.js version
echo "--- 7. Version Node.js ---"
NODE_VERSION=$(node -v 2>/dev/null)
echo "Version actuelle : $NODE_VERSION"
echo ""

# 8. Nombre de dépendances
echo "--- 8. Surface d'attaque ---"
DIRECT=$(cat package.json | grep -c '".' 2>/dev/null || echo "?")
TOTAL=$(find node_modules -maxdepth 1 -type d 2>/dev/null | wc -l)
echo "Dépendances dans node_modules : ~$TOTAL packages"

echo ""
echo "=== Fin de l'audit ==="
```

---

## Liens de référence OWASP

| Sujet | Cheat Sheet |
|-------|-------------|
| NPM Security | https://cheatsheetseries.owasp.org/cheatsheets/NPM_Security_Cheat_Sheet.html |
| CI/CD Security | https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html |
| Dependency Graph SBOM | https://cheatsheetseries.owasp.org/cheatsheets/Dependency_Graph_SBOM_Cheat_Sheet.html |
| Vulnerable Dependency Mgmt | https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html |
