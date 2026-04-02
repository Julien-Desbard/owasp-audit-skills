# Remédiation A06:2025 — Insecure Design

Patterns de design sécurisé pour Next.js, Node.js, Prisma, PostgreSQL.

---

## 1. Trust Boundaries — Sécurité côté serveur

### ❌ Sécurité côté client uniquement

```tsx
// ❌ Le prix vient du formulaire client — manipulable
export async function POST(req: Request) {
  const { productId, quantity, price } = await req.json();
  await prisma.order.create({
    data: { productId, quantity, totalPrice: price * quantity },
  });
}
```

### ✅ Recalcul côté serveur

```typescript
// ✅ Le prix est récupéré depuis la DB, jamais du client
export async function POST(req: Request) {
  const { productId, quantity } = await req.json();

  // Valider la quantité
  if (!Number.isInteger(quantity) || quantity < 1 || quantity > 99) {
    return Response.json({ error: 'Quantité invalide' }, { status: 400 });
  }

  // Récupérer le prix depuis la source de vérité
  const product = await prisma.product.findUniqueOrThrow({
    where: { id: productId },
    select: { price: true, stock: true },
  });

  // Vérifier le stock
  if (product.stock < quantity) {
    return Response.json({ error: 'Stock insuffisant' }, { status: 409 });
  }

  const totalPrice = product.price * quantity;

  await prisma.order.create({
    data: { productId, quantity, totalPrice },
  });
}
```

---

## 2. Workflow métier — Machine à états

### Pattern : transitions d'état validées

```typescript
// Définir les transitions autorisées
const ORDER_TRANSITIONS: Record<string, string[]> = {
  DRAFT:      ['PENDING'],
  PENDING:    ['CONFIRMED', 'CANCELLED'],
  CONFIRMED:  ['SHIPPED', 'CANCELLED'],
  SHIPPED:    ['DELIVERED'],
  DELIVERED:  [],           // état final
  CANCELLED:  [],           // état final
};

async function transitionOrder(orderId: string, newStatus: string) {
  const order = await prisma.order.findUniqueOrThrow({
    where: { id: orderId },
  });

  const allowedNextStates = ORDER_TRANSITIONS[order.status];

  if (!allowedNextStates?.includes(newStatus)) {
    throw new Error(
      `Transition invalide : ${order.status} → ${newStatus}`
    );
  }

  return prisma.order.update({
    where: { id: orderId },
    data: {
      status: newStatus,
      updatedAt: new Date(),
    },
  });
}
```

---

## 3. Rate Limiting

### Avec Upstash (Vercel-friendly)

```typescript
import { Ratelimit } from '@upstash/ratelimit';
import { Redis } from '@upstash/redis';

// Différents limiteurs selon la sensibilité
const rateLimiters = {
  // Login : 5 tentatives / 15 min
  auth: new Ratelimit({
    redis: Redis.fromEnv(),
    limiter: Ratelimit.slidingWindow(5, '15 m'),
    prefix: 'rl:auth',
  }),

  // API générale : 60 requêtes / min
  api: new Ratelimit({
    redis: Redis.fromEnv(),
    limiter: Ratelimit.slidingWindow(60, '1 m'),
    prefix: 'rl:api',
  }),

  // Actions sensibles : 3 / heure
  sensitive: new Ratelimit({
    redis: Redis.fromEnv(),
    limiter: Ratelimit.slidingWindow(3, '1 h'),
    prefix: 'rl:sensitive',
  }),
};

// Usage dans une API Route
export async function POST(request: Request) {
  const ip = request.headers.get('x-forwarded-for') ?? '127.0.0.1';
  const { success, remaining } = await rateLimiters.auth.limit(ip);

  if (!success) {
    return Response.json(
      { error: 'Trop de tentatives, réessayez plus tard' },
      {
        status: 429,
        headers: { 'Retry-After': '900' },
      }
    );
  }

  // ... logique de login
}
```

### Sans dépendance externe (in-memory, simple)

```typescript
// Pour les petits projets / prototypes
const attempts = new Map<string, { count: number; resetAt: number }>();

function checkRateLimit(key: string, max: number, windowMs: number): boolean {
  const now = Date.now();
  const record = attempts.get(key);

  if (!record || now > record.resetAt) {
    attempts.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }

  if (record.count >= max) return false;

  record.count++;
  return true;
}

// Usage
if (!checkRateLimit(ip, 5, 15 * 60 * 1000)) {
  return Response.json({ error: 'Rate limited' }, { status: 429 });
}
```

---

## 4. Upload de fichiers sécurisé

```typescript
import { writeFile } from 'fs/promises';
import path from 'path';
import crypto from 'crypto';

const ALLOWED_MIME_TYPES = [
  'image/jpeg',
  'image/png',
  'image/webp',
  'application/pdf',
];

const MAX_FILE_SIZE = 5 * 1024 * 1024; // 5 MB

// Magic bytes pour vérifier le type réel
const MAGIC_BYTES: Record<string, number[]> = {
  'image/jpeg': [0xFF, 0xD8, 0xFF],
  'image/png': [0x89, 0x50, 0x4E, 0x47],
  'image/webp': [0x52, 0x49, 0x46, 0x46],
  'application/pdf': [0x25, 0x50, 0x44, 0x46],
};

function verifyMagicBytes(buffer: Buffer, mimeType: string): boolean {
  const expected = MAGIC_BYTES[mimeType];
  if (!expected) return false;
  return expected.every((byte, i) => buffer[i] === byte);
}

export async function POST(request: Request) {
  const formData = await request.formData();
  const file = formData.get('file') as File | null;

  if (!file) {
    return Response.json({ error: 'Fichier requis' }, { status: 400 });
  }

  // 1. Vérifier la taille
  if (file.size > MAX_FILE_SIZE) {
    return Response.json({ error: 'Fichier trop volumineux (max 5 MB)' }, { status: 400 });
  }

  // 2. Vérifier le type MIME déclaré
  if (!ALLOWED_MIME_TYPES.includes(file.type)) {
    return Response.json({ error: 'Type de fichier non autorisé' }, { status: 400 });
  }

  // 3. Vérifier les magic bytes (type réel)
  const buffer = Buffer.from(await file.arrayBuffer());
  if (!verifyMagicBytes(buffer, file.type)) {
    return Response.json({ error: 'Contenu du fichier ne correspond pas au type' }, { status: 400 });
  }

  // 4. Générer un nom aléatoire (pas le nom original)
  const ext = path.extname(file.name).toLowerCase();
  const safeExtensions = ['.jpg', '.jpeg', '.png', '.webp', '.pdf'];
  if (!safeExtensions.includes(ext)) {
    return Response.json({ error: 'Extension non autorisée' }, { status: 400 });
  }

  const filename = `${crypto.randomUUID()}${ext}`;

  // 5. Stocker hors de la racine web (ou dans un bucket cloud)
  const uploadPath = path.join(process.cwd(), 'uploads', filename);
  await writeFile(uploadPath, buffer);

  return Response.json({ filename });
}
```

---

## 5. Race Conditions — Transactions et verrouillage

### Opération financière avec transaction Prisma

```typescript
// ❌ VULNÉRABLE — race condition sur le stock
async function purchaseItem(userId: string, productId: string) {
  const product = await prisma.product.findUnique({ where: { id: productId } });
  if (product!.stock <= 0) throw new Error('Rupture de stock');

  // Entre ces deux lignes, un autre utilisateur peut acheter le dernier item
  await prisma.product.update({
    where: { id: productId },
    data: { stock: { decrement: 1 } },
  });
}

// ✅ SÉCURISÉ — transaction atomique avec vérification
async function purchaseItem(userId: string, productId: string) {
  return prisma.$transaction(async (tx) => {
    // Lecture + écriture atomique
    const product = await tx.product.update({
      where: {
        id: productId,
        stock: { gt: 0 },  // vérification dans la clause WHERE
      },
      data: { stock: { decrement: 1 } },
    });

    // Si le produit n'est pas trouvé (stock = 0), Prisma lance une erreur
    await tx.order.create({
      data: {
        userId,
        productId,
        totalPrice: product.price,
      },
    });

    return product;
  });
}
```

### Code promo à usage unique

```typescript
async function applyPromoCode(orderId: string, code: string) {
  return prisma.$transaction(async (tx) => {
    // Trouver ET marquer comme utilisé en une seule opération
    const promo = await tx.promoCode.updateMany({
      where: {
        code,
        usedAt: null,            // pas encore utilisé
        expiresAt: { gt: new Date() },
      },
      data: {
        usedAt: new Date(),
        usedByOrderId: orderId,
      },
    });

    if (promo.count === 0) {
      throw new Error('Code promo invalide, expiré ou déjà utilisé');
    }

    // Appliquer la réduction
    // ...
  });
}
```

---

## 6. Fail-safe — Échouer de manière sécurisée

```typescript
// ❌ DANGEREUX — timeout de paiement = commande gratuite
async function processPayment(orderId: string) {
  try {
    const result = await paymentProvider.charge(/* ... */);
    await prisma.order.update({
      where: { id: orderId },
      data: { status: 'PAID' },
    });
  } catch (error) {
    // Erreur ignorée → la commande reste en état "CONFIRMED"
    // et pourrait être expédiée sans paiement
    console.error(error);
  }
}

// ✅ SÉCURISÉ — fail-safe : refuser par défaut
async function processPayment(orderId: string) {
  try {
    const result = await paymentProvider.charge(/* ... */);

    if (result.status !== 'succeeded') {
      await prisma.order.update({
        where: { id: orderId },
        data: { status: 'PAYMENT_FAILED' },
      });
      return { success: false };
    }

    await prisma.order.update({
      where: { id: orderId },
      data: { status: 'PAID', paidAt: new Date() },
    });
    return { success: true };

  } catch (error) {
    // En cas d'erreur → bloquer la commande
    await prisma.order.update({
      where: { id: orderId },
      data: { status: 'PAYMENT_ERROR' },
    }).catch(() => {}); // éviter l'erreur en cascade

    throw error; // remonter pour logging/alerting
  }
}
```

---

## 7. Mini threat model — Template

Pour chaque flux critique, remplir ce tableau :

```markdown
## Threat Model — [Nom de l'application]

### Flux : Inscription utilisateur
| Menace | Vecteur | Impact | Probabilité | Contrôle |
|--------|---------|--------|-------------|----------|
| Spam accounts | Bot automatisé | Pollution DB, abus | Haute | CAPTCHA + rate limit |
| Email bombing | Inscription avec email d'autrui | Harcèlement | Moyenne | Confirmation email |
| Privilege escalation | Manipulation du rôle dans le body | Accès admin | Haute | Rôle forcé côté serveur |

### Flux : Paiement
| Menace | Vecteur | Impact | Probabilité | Contrôle |
|--------|---------|--------|-------------|----------|
| Prix manipulé | Modification du body client | Perte financière | Haute | Recalcul serveur |
| Double charge | Race condition | Plainte client | Moyenne | Idempotency key |
| Commande sans paiement | Timeout/erreur | Perte financière | Moyenne | Fail-safe, état PAYMENT_ERROR |
```

---

## Liens de référence OWASP

| Sujet | Cheat Sheet |
|-------|-------------|
| Secure Product Design | https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html |
| Abuse Case | https://cheatsheetseries.owasp.org/cheatsheets/Abuse_Case_Cheat_Sheet.html |
| File Upload | https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html |
| Denial of Service | https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html |
| Transaction Authorization | https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html |
