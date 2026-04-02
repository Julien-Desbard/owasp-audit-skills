# Remédiation A10:2025 — Mishandling of Exceptional Conditions

Guide de remédiation pour Next.js, React, Node.js, Prisma.

---

## 1. Error Boundaries — Next.js App Router

### error.tsx — Erreurs par segment

```tsx
// app/error.tsx (ou app/dashboard/error.tsx pour un segment spécifique)
'use client';

import { useEffect } from 'react';
import * as Sentry from '@sentry/nextjs';

export default function Error({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    // Logger vers Sentry côté client
    Sentry.captureException(error);
  }, [error]);

  return (
    <div>
      <h2>Une erreur est survenue</h2>
      {/* NE PAS afficher error.message ni error.stack */}
      <p>Veuillez réessayer ou contacter le support si le problème persiste.</p>
      {error.digest && (
        <p>Référence : {error.digest}</p>
        {/* Le digest est un ID anonyme utile pour le support */}
      )}
      <button onClick={reset}>Réessayer</button>
    </div>
  );
}
```

### global-error.tsx — Erreurs de layout root

```tsx
// app/global-error.tsx
'use client';

export default function GlobalError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <html>
      <body>
        <h1>Une erreur critique est survenue</h1>
        <button onClick={reset}>Réessayer</button>
      </body>
    </html>
  );
}
```

---

## 2. Failing Closed — Pattern universel

### ❌ Failing OPEN — L'erreur accorde l'accès

```typescript
async function checkPermission(userId: string): Promise<boolean> {
  try {
    const user = await prisma.user.findUnique({ where: { id: userId } });
    return user?.role === 'ADMIN';
  } catch (error) {
    // ❌ L'erreur DB accorde l'accès admin !
    return true;
  }
}
```

### ✅ Failing CLOSED — L'erreur refuse l'accès

```typescript
async function checkPermission(userId: string): Promise<boolean> {
  try {
    const user = await prisma.user.findUnique({ where: { id: userId } });
    return user?.role === 'ADMIN';
  } catch (error) {
    logger.error({ event: 'authz.check.failed', userId, error });
    // ✅ En cas de doute, refuser
    return false;
  }
}
```

### Paiement — Failing closed

```typescript
async function processOrder(orderId: string, paymentIntent: string) {
  try {
    const payment = await stripe.paymentIntents.retrieve(paymentIntent);

    if (payment.status !== 'succeeded') {
      await prisma.order.update({
        where: { id: orderId },
        data: { status: 'PAYMENT_FAILED' },
      });
      return { success: false, reason: 'Paiement non confirmé' };
    }

    await prisma.order.update({
      where: { id: orderId },
      data: { status: 'PAID', paidAt: new Date() },
    });
    return { success: true };

  } catch (error) {
    logger.error({ event: 'payment.error', orderId, error });

    // ✅ Failing closed — marquer comme erreur, pas comme payé
    await prisma.order.update({
      where: { id: orderId },
      data: { status: 'PAYMENT_ERROR' },
    }).catch(() => {});

    return { success: false, reason: 'Erreur de traitement' };
  }
}
```

---

## 3. API Error Handler — Wrapper centralisé

```typescript
// lib/api-handler.ts
import logger from '@/lib/logger';
import * as Sentry from '@sentry/nextjs';

export class AppError extends Error {
  constructor(
    public statusCode: number,
    public userMessage: string,
    public internalMessage?: string,
  ) {
    super(userMessage);
    this.name = 'AppError';
  }
}

export function apiHandler(
  handler: (req: Request) => Promise<Response>
) {
  return async (req: Request): Promise<Response> => {
    try {
      return await handler(req);
    } catch (error) {
      // Logger l'erreur complète en interne
      logger.error({
        event: 'api.error',
        path: new URL(req.url).pathname,
        method: req.method,
        error: error instanceof Error ? error.message : 'Unknown',
        stack: error instanceof Error ? error.stack : undefined,
      });

      // Envoyer à Sentry
      Sentry.captureException(error);

      // Erreur métier connue → message user-friendly
      if (error instanceof AppError) {
        return Response.json(
          { error: error.userMessage },
          { status: error.statusCode }
        );
      }

      // Erreur Prisma → message générique
      if (error instanceof Error && error.name === 'PrismaClientKnownRequestError') {
        return Response.json(
          { error: 'Erreur de traitement des données' },
          { status: 500 }
        );
      }

      // Erreur inconnue → JAMAIS de détails au client
      return Response.json(
        { error: 'Une erreur interne est survenue' },
        { status: 500 }
      );
    }
  };
}

// Usage
export const POST = apiHandler(async (req: Request) => {
  const body = await req.json();
  // ... logique

  if (!body.name) {
    throw new AppError(400, 'Le nom est requis');
  }

  return Response.json({ success: true });
});
```

---

## 4. Appels externes — Timeout et retry

```typescript
// lib/fetch-with-timeout.ts
export async function fetchWithTimeout(
  url: string,
  options: RequestInit & { timeoutMs?: number } = {}
): Promise<Response> {
  const { timeoutMs = 5000, ...fetchOptions } = options;

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(url, {
      ...fetchOptions,
      signal: controller.signal,
    });
    return response;
  } catch (error) {
    if (error instanceof Error && error.name === 'AbortError') {
      throw new AppError(504, 'Le service externe ne répond pas');
    }
    throw error;
  } finally {
    clearTimeout(timeout);
  }
}

// Avec retry et backoff exponentiel
export async function fetchWithRetry(
  url: string,
  options: RequestInit & { maxRetries?: number; timeoutMs?: number } = {}
): Promise<Response> {
  const { maxRetries = 3, ...fetchOptions } = options;

  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    try {
      return await fetchWithTimeout(url, fetchOptions);
    } catch (error) {
      if (attempt === maxRetries) throw error;

      // Backoff exponentiel : 1s, 2s, 4s
      const delay = Math.pow(2, attempt) * 1000;
      await new Promise(resolve => setTimeout(resolve, delay));

      logger.warn({
        event: 'fetch.retry',
        url,
        attempt: attempt + 1,
        maxRetries,
      });
    }
  }

  throw new AppError(502, 'Service temporairement indisponible');
}
```

---

## 5. Transactions — Rollback propre

```typescript
// ✅ Transaction atomique avec rollback automatique
async function transferFunds(fromId: string, toId: string, amount: number) {
  // Si une étape échoue, TOUT est annulé automatiquement
  return prisma.$transaction(async (tx) => {
    // Débiter
    const sender = await tx.account.update({
      where: { id: fromId, balance: { gte: amount } },
      data: { balance: { decrement: amount } },
    });

    // Si le sender n'est pas trouvé (solde insuffisant), Prisma lance une erreur
    // → la transaction est rollback

    // Créditer
    await tx.account.update({
      where: { id: toId },
      data: { balance: { increment: amount } },
    });

    // Logger
    await tx.transactionLog.create({
      data: {
        fromAccountId: fromId,
        toAccountId: toId,
        amount,
        status: 'COMPLETED',
      },
    });

    return sender;
  });
  // Si n'importe quelle étape échoue → tout est rollback
}
```

---

## 6. Unhandled Rejections — Filet de sécurité

### Node.js / Next.js

```typescript
// instrumentation.ts (Next.js) ou au démarrage du serveur
process.on('unhandledRejection', (reason, promise) => {
  logger.error({
    event: 'unhandled.rejection',
    reason: reason instanceof Error ? reason.message : String(reason),
    stack: reason instanceof Error ? reason.stack : undefined,
  });
  // NE PAS faire process.exit(1) en production Next.js
  // Sentry capte automatiquement si configuré
});

process.on('uncaughtException', (error) => {
  logger.error({
    event: 'uncaught.exception',
    error: error.message,
    stack: error.stack,
  });
  // En cas d'exception non attrapée, le process est dans un état inconnu
  // Loguer et laisser le process manager redémarrer
  process.exit(1);
});
```

---

## 7. Limites de ressources

```typescript
// Limiter la taille du body
export async function POST(request: Request) {
  const contentLength = parseInt(request.headers.get('content-length') || '0');

  if (contentLength > 1_000_000) { // 1 MB max
    return Response.json({ error: 'Requête trop volumineuse' }, { status: 413 });
  }

  // Limiter les résultats DB
  const items = await prisma.item.findMany({
    take: Math.min(limit, 100), // jamais plus de 100
    skip: offset,
  });
}

// Limiter les boucles
function processItems(items: unknown[]) {
  const MAX_ITEMS = 10_000;
  if (items.length > MAX_ITEMS) {
    throw new AppError(400, `Trop d'éléments (max: ${MAX_ITEMS})`);
  }
  // ...
}
```

---

## Liens de référence OWASP

| Sujet | Cheat Sheet |
|-------|-------------|
| Error Handling | https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html |
| Logging | https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html |
