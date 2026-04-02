---
name: owasp-a06-insecure-design
description: "Audit de sécurité web focalisé sur l'Insecure Design (OWASP A06:2025). Utiliser ce skill quand l'utilisateur veut auditer l'architecture et la conception sécurité de son application. Contrairement aux autres catégories OWASP qui ciblent des bugs d'implémentation, celle-ci cible les failles de conception : logique métier non protégée, absence de threat modeling, trust boundary violations, upload non restreint, race conditions, rate limiting absent, sécurité côté client uniquement. Déclencher ce skill dès que l'utilisateur mentionne 'audit architecture', 'design review', 'threat model', 'logique métier', 'business logic', 'race condition', 'file upload sécurité', 'trust boundary', 'anti-bot', 'abuse case', 'secure by design', ou toute question liée à la conception sécurisée d'une application. Produit un rapport structuré avec niveau de risque et corrections."
---

# OWASP A06:2025 — Insecure Design Audit

Ce skill audite la **conception** d'une application web — pas l'implémentation (bugs de code) mais l'architecture et la logique métier. Un design insécurisé ne peut pas être corrigé par une implémentation parfaite : si le contrôle de sécurité n'a jamais été prévu, il n'existe pas.

Classée #6 en 2025 (descendue depuis #4), cette catégorie mappe 39 CWEs dont :
- **CWE-434** : Upload de fichier sans restriction de type
- **CWE-269** : Gestion incorrecte des privilèges
- **CWE-501** : Violation de frontière de confiance (trust boundary)
- **CWE-602** : Sécurité côté client uniquement
- **CWE-362** : Race condition
- **CWE-799** : Contrôle insuffisant de la fréquence d'interaction
- **CWE-841** : Application incorrecte du workflow métier

## Ce qui distingue ce skill des autres

Les skills A01 à A05 détectent des **bugs d'implémentation** (une requête SQL non paramétrée, un header manquant). Ce skill détecte des **défauts de conception** : des contrôles de sécurité qui auraient dû être prévus mais qui n'existent pas dans l'architecture.

Exemple : "l'API de réservation ne limite pas le nombre de sièges réservables" est un problème de design. "L'API de réservation a une injection SQL" est un problème d'implémentation.

## Méthodologie d'audit

### Étape 1 — Collecter le contexte

Demander à l'utilisateur :
1. **Type d'application** : SaaS, e-commerce, CRM, marketplace ?
2. **Rôles utilisateurs** : quels rôles, quelles actions par rôle ?
3. **Flux critiques** : paiement, inscription, réinitialisation mot de passe, changement de données sensibles ?
4. **Multi-tenant** : l'app gère-t-elle plusieurs organisations/clients ?
5. **Diagramme d'architecture** : si disponible (ou décrire les composants)

### Étape 2 — Checklist d'audit

#### 2.1 — Trust Boundaries (Frontières de confiance)
- [ ] Les validations de sécurité sont faites côté serveur (pas uniquement côté client)
- [ ] Les données provenant du client sont toujours considérées comme non fiables
- [ ] Les paramètres de prix, quantités et rôles ne sont pas contrôlables côté client
- [ ] Les API internes ne sont pas exposées publiquement sans authentification
- [ ] Les services internes (DB, Redis, queues) ne sont pas accessibles depuis l'extérieur

#### 2.2 — Logique métier et workflows
- [ ] Les flux critiques ont des étapes qui ne peuvent pas être contournées (ex: pas de paiement sans panier valide)
- [ ] Les transitions d'état sont validées côté serveur (ex: une commande "livrée" ne peut pas revenir à "en attente")
- [ ] Les limites métier sont appliquées (quantités max, montants max, fréquence d'actions)
- [ ] Les cas d'abus (abuse cases) ont été identifiés pour chaque flux critique
- [ ] Les promotions/réductions sont vérifiées côté serveur (pas de -100% envoyé par le client)

#### 2.3 — Rate Limiting et Anti-abus
- [ ] Les endpoints d'authentification sont protégés contre le brute force
- [ ] Les endpoints de création de ressources sont limités (anti-spam)
- [ ] Les API publiques ont un rate limit global
- [ ] Les actions sensibles (changement email/password, paiement) ont un rate limit strict
- [ ] Un mécanisme anti-bot est en place sur les formulaires publics (CAPTCHA, honeypot)

#### 2.4 — Upload de fichiers
- [ ] Les types de fichiers uploadés sont restreints (allowlist, pas de blocklist)
- [ ] La vérification du type se fait sur le contenu (magic bytes), pas uniquement sur l'extension
- [ ] La taille maximale des fichiers est imposée
- [ ] Les fichiers sont stockés hors de la racine web (ou dans un bucket cloud)
- [ ] Les noms de fichiers sont régénérés (pas de nom fourni par l'utilisateur)
- [ ] Les fichiers uploadés ne sont pas exécutables
- [ ] Un scan antivirus est appliqué si l'application manipule des fichiers sensibles

#### 2.5 — Séparation des tenants (multi-tenant)
- [ ] Les données d'un tenant ne sont jamais accessibles par un autre
- [ ] Le filtrage par tenant est appliqué au niveau de la couche d'accès aux données (pas uniquement dans les contrôleurs)
- [ ] Les URLs ne permettent pas de deviner les IDs d'autres tenants
- [ ] Les ressources partagées (stockage, queues) sont partitionnées par tenant

#### 2.6 — Race Conditions et concurrence
- [ ] Les opérations financières utilisent des transactions DB avec verrouillage
- [ ] Les codes promo/coupons à usage unique ne peuvent pas être utilisés en parallèle
- [ ] Les mises à jour de stock/inventaire sont atomiques
- [ ] Les opérations "check-then-act" utilisent des mécanismes de verrouillage optimiste ou pessimiste

#### 2.7 — Gestion des erreurs et fail-safe
- [ ] En cas d'erreur, le système échoue de manière sécurisée (deny by default)
- [ ] Un timeout de paiement n'entraîne pas une commande gratuite
- [ ] Les erreurs ne révèlent pas d'informations sur l'architecture interne
- [ ] Les services dégradés maintiennent les contrôles de sécurité

#### 2.8 — Données sensibles
- [ ] Les données sensibles ne sont collectées que si nécessaire (minimisation RGPD)
- [ ] Les données sensibles ont une durée de rétention définie
- [ ] Les données supprimées le sont réellement (pas de soft-delete infini pour les données personnelles)
- [ ] Les données sensibles ne transitent pas dans les URLs (paramètres GET)

#### 2.9 — Liens et redirections
- [ ] Les liens externes utilisent `rel="noopener noreferrer"`
- [ ] Les redirections sont validées contre une allowlist
- [ ] Les iframes sont contrôlées (X-Frame-Options / CSP frame-ancestors)

### Étape 3 — Mini threat model

Pour chaque flux critique identifié, poser ces 4 questions :
1. **Qui pourrait abuser de ce flux ?** (utilisateur malveillant, bot, concurrent, insider)
2. **Comment ?** (automation, manipulation de paramètres, race condition, contournement d'étapes)
3. **Quel impact ?** (perte financière, fuite de données, déni de service, réputation)
4. **Quel contrôle manque ?** (rate limit, validation, transaction, vérification d'identité)

Documenter sous forme de tableau :

```
| Flux | Menace | Vecteur | Impact | Contrôle recommandé |
|------|--------|---------|--------|---------------------|
| ...  | ...    | ...     | ...    | ...                 |
```

### Étape 4 — Produire le rapport

```
## Rapport d'audit OWASP A06:2025 — Insecure Design
### Application : [nom]
### Date : [date]
### Type d'application : [SaaS/e-commerce/etc.]

---

### Synthèse
- Points audités : X/Y
- ✅ Conformes : N
- ⚠️ À améliorer : N
- ❌ Vulnérables : N
- 🔍 Non vérifiables : N

### Threat Model simplifié
(tableau des flux critiques)

### Détail par catégorie
(même format que les autres skills)

### Prochaines étapes recommandées
1. ...
2. ...
```

### Étape 5 — Remédiation

Consulter `references/remediation.md` pour les patterns de design sécurisé.

## Références OWASP

- Page officielle : https://owasp.org/Top10/2025/A06_2025-Insecure_Design/
- Secure Product Design : https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html
- Abuse Case Cheat Sheet : https://cheatsheetseries.owasp.org/cheatsheets/Abuse_Case_Cheat_Sheet.html
- File Upload : https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html
- Threat Modeling Manifesto : https://threatmodelingmanifesto.org/
- OWASP SAMM : https://owaspsamm.org/
