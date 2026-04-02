---
name: owasp-a09-logging
description: "Audit de sécurité web focalisé sur les Security Logging and Alerting Failures (OWASP A09:2025). Utiliser ce skill quand l'utilisateur veut auditer le logging, le monitoring et les alertes de sécurité de son application. Couvre : logging des événements de sécurité (login, échecs, actions sensibles), protection des logs, monitoring applicatif (Sentry, ELK), alerting, données sensibles dans les logs, injection dans les logs, audit trail, honeytokens. Déclencher ce skill dès que l'utilisateur mentionne 'audit logging', 'monitoring sécurité', 'alertes', 'Sentry', 'logs', 'audit trail', 'incident detection', 'forensics', ou toute question liée au logging de sécurité. Produit un rapport structuré avec niveau de risque et corrections."
---

# OWASP A09:2025 — Security Logging & Alerting Failures Audit

Ce skill audite le logging et les alertes de sécurité d'une application. Au #9 en 2025, cette catégorie met l'accent sur l'**alerting** en plus du logging — des logs que personne ne regarde ne sont qu'un outil forensique, pas un contrôle de sécurité.

CWEs clés :
- **CWE-778** : Logging insuffisant
- **CWE-532** : Données sensibles dans les logs
- **CWE-117** : Encodage incorrect des sorties dans les logs (log injection)
- **CWE-223** : Omission d'information de sécurité
- **CWE-779** : Logging de données excessives

## Méthodologie d'audit

### Étape 1 — Collecter le contexte

Demander à l'utilisateur :
1. **Monitoring** : Sentry, Datadog, LogRocket, Vercel Analytics, rien ?
2. **Logging** : console.log, winston, pino, structured logging ?
3. **Alerting** : alertes email, Slack, PagerDuty configurés ?
4. **Fichiers clés** : config Sentry, middleware de logging, error handlers

### Étape 2 — Checklist d'audit

#### 2.1 — Événements de sécurité loggés
- [ ] Les **logins réussis** sont loggés (avec userId, IP, timestamp)
- [ ] Les **logins échoués** sont loggés (avec email tenté, IP, timestamp)
- [ ] Les **échecs de contrôle d'accès** (403) sont loggés
- [ ] Les **actions sensibles** sont loggées (changement de mot de passe, changement d'email, suppression de compte)
- [ ] Les **transactions financières** sont loggées avec un audit trail
- [ ] Les **changements de rôle/permissions** sont loggés
- [ ] Les **erreurs de validation d'entrée** côté serveur sont loggées

#### 2.2 — Données sensibles HORS des logs
- [ ] Les **mots de passe** ne sont JAMAIS loggés (même en échec de login)
- [ ] Les **tokens/JWT/API keys** ne sont pas loggés en entier
- [ ] Les **données personnelles** (RGPD) ne sont pas loggées sans justification
- [ ] Les **numéros de carte bancaire** ne sont JAMAIS loggés
- [ ] Les **corps de requête** ne sont pas loggés intégralement (risque de données sensibles)

#### 2.3 — Protection contre l'injection de logs
- [ ] Les données utilisateur dans les logs sont encodées (pas de newlines, pas de ANSI escape)
- [ ] Un format structuré (JSON) est utilisé pour les logs
- [ ] Les logs ne sont pas interprétés comme du code par le système de monitoring

#### 2.4 — Stockage et intégrité des logs
- [ ] Les logs sont stockés dans un système externe (pas uniquement en local)
- [ ] Les logs ont une rétention suffisante (>= 90 jours pour la forensique)
- [ ] Les logs ne peuvent pas être modifiés/supprimés par un attaquant qui compromet l'app
- [ ] Les logs sont horodatés avec un timestamp UTC cohérent

#### 2.5 — Monitoring et alerting
- [ ] Un outil de monitoring d'erreurs est en place (Sentry ou équivalent)
- [ ] Les **erreurs 500 répétées** déclenchent une alerte
- [ ] Les **tentatives de login échouées répétées** déclenchent une alerte
- [ ] Les **pics de trafic anormaux** sont détectés
- [ ] Les alertes arrivent à une personne qui les regarde (pas un email ignoré)
- [ ] Les scans de sécurité (ZAP, Burp) déclenchent des alertes
- [ ] Un processus de réponse aux incidents existe (même basique)

#### 2.6 — Format et qualité des logs
- [ ] Chaque log contient : timestamp, niveau (info/warn/error), message, contexte
- [ ] Les logs de sécurité incluent : userId, IP source, action, résultat (succès/échec)
- [ ] Les logs sont dans un format parseable par les outils d'analyse (JSON structuré)
- [ ] Le niveau de log est approprié (pas de debug en production, pas d'info pour les erreurs)

### Étape 3 — Scan automatique

```bash
# Données sensibles potentiellement loggées
grep -rn 'console\.log.*password\|console\.log.*token\|console\.log.*secret\|console\.log.*key' --include="*.ts" --include="*.js" src/
grep -rn 'logger.*password\|logger.*token\|logger.*secret' --include="*.ts" --include="*.js" src/

# console.log en production (devrait utiliser un logger structuré)
grep -rn 'console\.log\|console\.error\|console\.warn' --include="*.ts" --include="*.js" src/ | wc -l

# Vérifier la config Sentry
find . -name "sentry*" -o -name "instrumentation*" | head -5

# Login/logout sans logging
grep -rn 'signIn\|signOut\|login\|logout\|authenticate' --include="*.ts" --include="*.js" src/ | grep -v 'log\|track\|audit'
```

### Étape 4 — Rapport et remédiation

Format standard. Consulter `references/remediation.md`.

## Références OWASP

- Page officielle : https://owasp.org/Top10/2025/A09_2025-Security_Logging_and_Alerting_Failures/
- Logging Cheat Sheet : https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
- Logging Vocabulary : https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html
- ASVS V16 Logging and Error Handling : https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
