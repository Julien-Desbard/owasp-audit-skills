# Remédiation A09:2025 — Security Logging & Alerting Failures

Guide de remédiation pour Next.js, Node.js, Sentry, Pino.

---

## 1. Logger structuré avec Pino

### Installation et configuration

```bash
pnpm add pino
pnpm add -D pino-pretty  # pour le dev uniquement
```

```typescript
// lib/logger.ts
import pino from 'pino';

const logger = pino({
  level: process.env.NODE_ENV === 'production' ? 'info' : 'debug',
  // Format JSON en prod, pretty en dev
  ...(process.env.NODE_ENV !== 'production' && {
    transport: { target: 'pino-pretty' },
  }),
  // Masquer les données sensibles automatiquement
  redact: {
    paths: [
      'password',
      'passwordHash',
      'token',
      'authorization',
      'cookie',
      'creditCard',
      'ssn',
      'req.headers.authorization',
      'req.headers.cookie',
    ],
    censor: '[REDACTED]',
  },
});

export default logger;
```

---

## 2. Logging des événements de sécurité

### Événements d'authentification

```typescript
// lib/audit.ts
import logger from '@/lib/logger';

export const audit = {
  loginSuccess(userId: string, ip: string, userAgent: string) {
    logger.info({
      event: 'auth.login.success',
      userId,
      ip,
      userAgent,
      timestamp: new Date().toISOString(),
    });
  },

  loginFailed(email: string, ip: string, reason: string) {
    logger.warn({
      event: 'auth.login.failed',
      email,  // PAS le mot de passe
      ip,
      reason,
      timestamp: new Date().toISOString(),
    });
  },

  logout(userId: string) {
    logger.info({
      event: 'auth.logout',
      userId,
      timestamp: new Date().toISOString(),
    });
  },

  passwordChanged(userId: string, ip: string) {
    logger.info({
      event: 'auth.password.changed',
      userId,
      ip,
      timestamp: new Date().toISOString(),
    });
  },

  accessDenied(userId: string | null, resource: string, ip: string) {
    logger.warn({
      event: 'authz.denied',
      userId,
      resource,
      ip,
      timestamp: new Date().toISOString(),
    });
  },

  sensitiveAction(userId: string, action: string, details: Record<string, unknown>) {
    logger.info({
      event: `action.${action}`,
      userId,
      ...details,
      timestamp: new Date().toISOString(),
    });
  },
};
```

### Usage dans NextAuth

```typescript
// auth.ts — callbacks
callbacks: {
  async signIn({ user, account }) {
    audit.loginSuccess(
      user.id!,
      'unknown', // l'IP n'est pas dispo dans le callback NextAuth
      account?.provider ?? 'credentials'
    );
    return true;
  },
},

events: {
  async signOut({ token }) {
    audit.logout(token.sub!);
  },
},
```

---

## 3. Protection contre l'injection de logs

### ❌ VULNÉRABLE — Données brutes dans les logs

```typescript
// Un attaquant envoie : "admin\n[ERROR] System compromised"
const username = req.body.username;
console.log(`Login attempt for: ${username}`);
// Résultat dans les logs :
// Login attempt for: admin
// [ERROR] System compromised    ← fausse entrée injectée
```

### ✅ SÉCURISÉ — Logging structuré JSON

```typescript
// Avec Pino, les données sont dans un champ JSON — pas d'injection possible
logger.info({ event: 'auth.login.attempt', username: req.body.username });
// Résultat : {"level":30,"event":"auth.login.attempt","username":"admin\n[ERROR] System compromised"}
// Les newlines sont échappées dans le JSON
```

---

## 4. Sentry — Configuration sécurisée

### Installation Next.js

```bash
pnpm add @sentry/nextjs
npx @sentry/wizard@latest -i nextjs
```

### Filtrer les données sensibles

```typescript
// sentry.client.config.ts / sentry.server.config.ts
import * as Sentry from '@sentry/nextjs';

Sentry.init({
  dsn: process.env.NEXT_PUBLIC_SENTRY_DSN,
  environment: process.env.NODE_ENV,
  tracesSampleRate: process.env.NODE_ENV === 'production' ? 0.1 : 1.0,

  // Filtrer les données sensibles AVANT envoi à Sentry
  beforeSend(event) {
    // Supprimer les cookies
    if (event.request?.cookies) {
      event.request.cookies = {};
    }
    // Supprimer les headers d'auth
    if (event.request?.headers) {
      delete event.request.headers['authorization'];
      delete event.request.headers['cookie'];
    }
    return event;
  },

  // Filtrer les breadcrumbs (trail d'événements)
  beforeBreadcrumb(breadcrumb) {
    // Ne pas logger les requêtes vers des APIs sensibles
    if (breadcrumb.category === 'fetch' &&
        breadcrumb.data?.url?.includes('/api/auth')) {
      return null;
    }
    return breadcrumb;
  },
});
```

### Alertes Sentry

Dans les paramètres Sentry du projet, configurer des alertes pour :
- Plus de 10 erreurs 500 en 5 minutes → alerte Slack/email
- Nouvelle erreur jamais vue → notification
- Spike de trafic anormal → alerte

---

## 5. Audit trail — Transactions en base de données

```typescript
// Prisma schema
model AuditLog {
  id        String   @id @default(cuid())
  userId    String?
  action    String   // "order.created", "user.role.changed"
  resource  String   // "order:abc123"
  details   Json?    // détails supplémentaires
  ip        String?
  userAgent String?
  createdAt DateTime @default(now())

  // Pas de updatedAt ni de soft-delete — append-only
  user User? @relation(fields: [userId], references: [id])

  @@index([userId])
  @@index([action])
  @@index([createdAt])
}
```

```typescript
// lib/audit-log.ts
export async function logAuditEvent(params: {
  userId?: string;
  action: string;
  resource: string;
  details?: Record<string, unknown>;
  ip?: string;
}) {
  await prisma.auditLog.create({
    data: {
      userId: params.userId,
      action: params.action,
      resource: params.resource,
      details: params.details ?? {},
      ip: params.ip,
    },
  });
}

// Usage
await logAuditEvent({
  userId: session.user.id,
  action: 'order.created',
  resource: `order:${order.id}`,
  details: { total: order.totalPrice, items: order.items.length },
  ip: request.headers.get('x-forwarded-for'),
});
```

---

## 6. Middleware de logging pour API Routes

```typescript
// lib/with-logging.ts
import logger from '@/lib/logger';

export function withLogging(handler: (req: Request) => Promise<Response>) {
  return async (req: Request): Promise<Response> => {
    const start = Date.now();
    const url = new URL(req.url);

    try {
      const response = await handler(req);
      const duration = Date.now() - start;

      logger.info({
        event: 'http.request',
        method: req.method,
        path: url.pathname,
        status: response.status,
        duration,
        ip: req.headers.get('x-forwarded-for'),
      });

      return response;
    } catch (error) {
      const duration = Date.now() - start;

      logger.error({
        event: 'http.error',
        method: req.method,
        path: url.pathname,
        error: error instanceof Error ? error.message : 'Unknown error',
        duration,
        ip: req.headers.get('x-forwarded-for'),
      });

      throw error;
    }
  };
}

// Usage dans une API Route
export const POST = withLogging(async (req: Request) => {
  // ... logique
  return Response.json({ success: true });
});
```

---

## Liens de référence OWASP

| Sujet | Cheat Sheet |
|-------|-------------|
| Logging | https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html |
| Logging Vocabulary | https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html |
