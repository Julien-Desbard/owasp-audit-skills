# Remédiation A08:2025 — Software or Data Integrity Failures

Guide de remédiation pour Next.js, React, Node.js, Prisma.

---

## 1. Subresource Integrity (SRI) — Scripts CDN

### ❌ VULNÉRABLE — Script CDN sans vérification

```html
<!-- Si le CDN est compromis, le script malveillant s'exécute -->
<script src="https://cdn.example.com/lib.js"></script>
```

### ✅ SÉCURISÉ — Avec SRI

```html
<!-- Le navigateur vérifie le hash avant exécution -->
<script
  src="https://cdn.example.com/lib.js"
  integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8w"
  crossorigin="anonymous"
></script>
```

### Générer un hash SRI

```bash
# Depuis une URL
curl -s https://cdn.example.com/lib.js | openssl dgst -sha384 -binary | openssl base64 -A
# Résultat : oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8w

# Ou avec srihash.org
# https://www.srihash.org/
```

### Next.js — Script component avec SRI

```tsx
import Script from 'next/script';

export default function Layout({ children }: { children: React.ReactNode }) {
  return (
    <>
      {/* Préférer les packages npm aux CDN quand possible */}
      {/* Si CDN nécessaire, utiliser SRI */}
      <Script
        src="https://cdn.example.com/analytics.js"
        integrity="sha384-abc123..."
        crossOrigin="anonymous"
        strategy="afterInteractive"
      />
      {children}
    </>
  );
}
```

---

## 2. Mass Assignment — Protection

### ❌ VULNÉRABLE — Spread direct du body

```typescript
// ❌ L'utilisateur peut envoyer { role: "ADMIN", isVerified: true }
export async function POST(req: Request) {
  const body = await req.json();
  const user = await prisma.user.create({
    data: body,  // tout le body passe directement
  });
}

// ❌ Même problème avec un spread
export async function PUT(req: Request) {
  const body = await req.json();
  const user = await prisma.user.update({
    where: { id: body.id },
    data: { ...body },  // le client contrôle tous les champs
  });
}
```

### ✅ SÉCURISÉ — Allowlist explicite avec Zod

```typescript
import { z } from 'zod';

// Seuls les champs listés ici sont acceptés
const updateProfileSchema = z.object({
  name: z.string().min(2).max(100).trim(),
  bio: z.string().max(500).optional(),
  avatar: z.string().url().optional(),
  // PAS de role, isAdmin, isVerified, email, etc.
});

export async function PUT(req: Request) {
  const session = await auth();
  if (!session?.user?.id) {
    return Response.json({ error: 'Non authentifié' }, { status: 401 });
  }

  const body = await req.json();
  const result = updateProfileSchema.safeParse(body);

  if (!result.success) {
    return Response.json({ error: 'Données invalides' }, { status: 400 });
  }

  // result.data ne contient QUE name, bio, avatar
  const user = await prisma.user.update({
    where: { id: session.user.id },
    data: result.data,
  });

  return Response.json(user);
}
```

### ✅ Alternative — Pick explicite sans Zod

```typescript
// Extraire uniquement les champs autorisés
function pickAllowedFields<T extends Record<string, unknown>>(
  obj: T,
  allowedKeys: string[]
): Partial<T> {
  const result: Partial<T> = {};
  for (const key of allowedKeys) {
    if (key in obj) {
      (result as any)[key] = obj[key];
    }
  }
  return result;
}

export async function PUT(req: Request) {
  const body = await req.json();
  const safeData = pickAllowedFields(body, ['name', 'bio', 'avatar']);

  await prisma.user.update({
    where: { id: session.user.id },
    data: safeData,
  });
}
```

---

## 3. Prototype Pollution — Prévention

### Le problème

```typescript
// ❌ Un attaquant envoie : { "__proto__": { "isAdmin": true } }
const userInput = JSON.parse(requestBody);
const config = {};
Object.assign(config, userInput);
// Maintenant TOUT objet a config.isAdmin === true
```

### ✅ Protections

```typescript
// 1. Valider avec Zod (rejette les clés inattendues avec .strict())
const schema = z.object({
  name: z.string(),
}).strict(); // rejette toute clé non définie

// 2. Utiliser Object.create(null) pour les objets de config
const safeObj = Object.create(null);
// safeObj n'a pas de prototype, __proto__ est juste une clé normale

// 3. Vérifier les clés dangereuses
function sanitizeKeys(obj: Record<string, unknown>): Record<string, unknown> {
  const dangerous = ['__proto__', 'constructor', 'prototype'];
  const clean: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(obj)) {
    if (!dangerous.includes(key)) {
      clean[key] = value;
    }
  }
  return clean;
}

// 4. Avec Object.freeze sur les prototypes sensibles
Object.freeze(Object.prototype);
// Empêche la modification — mais peut casser des librairies
```

---

## 4. Webhooks — Vérification de signature

### Stripe

```typescript
import Stripe from 'stripe';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(request: Request) {
  const body = await request.text(); // raw body, pas JSON.parse
  const signature = request.headers.get('stripe-signature')!;

  let event: Stripe.Event;
  try {
    event = stripe.webhooks.constructEvent(
      body,
      signature,
      process.env.STRIPE_WEBHOOK_SECRET!
    );
  } catch (err) {
    return new Response('Invalid signature', { status: 400 });
  }

  // event est vérifié — on peut l'utiliser en confiance
  switch (event.type) {
    case 'payment_intent.succeeded':
      // ...
      break;
  }

  return new Response('OK', { status: 200 });
}
```

### GitHub Webhooks

```typescript
import crypto from 'crypto';

function verifyGitHubSignature(
  payload: string,
  signature: string,
  secret: string
): boolean {
  const expected = 'sha256=' + crypto
    .createHmac('sha256', secret)
    .update(payload)
    .digest('hex');

  return crypto.timingSafeEqual(
    Buffer.from(signature),
    Buffer.from(expected)
  );
}

export async function POST(request: Request) {
  const body = await request.text();
  const signature = request.headers.get('x-hub-signature-256');

  if (!signature || !verifyGitHubSignature(body, signature, process.env.GITHUB_WEBHOOK_SECRET!)) {
    return new Response('Invalid signature', { status: 401 });
  }

  const event = JSON.parse(body);
  // Traiter l'événement...
}
```

---

## 5. JSON.parse sécurisé

```typescript
// ❌ Crash si le JSON est malformé
const data = JSON.parse(requestBody);

// ✅ Avec gestion d'erreur + validation
function safeJsonParse<T>(raw: string, schema: z.ZodSchema<T>): T | null {
  try {
    const parsed = JSON.parse(raw);
    const result = schema.safeParse(parsed);
    if (!result.success) return null;
    return result.data;
  } catch {
    return null;
  }
}

// Usage
const data = safeJsonParse(body, mySchema);
if (!data) {
  return Response.json({ error: 'Données invalides' }, { status: 400 });
}
```

---

## 6. Iframes sécurisées

```tsx
// ❌ VULNÉRABLE — iframe sans restrictions
<iframe src="https://external-site.com/widget" />

// ✅ SÉCURISÉ — avec sandbox
<iframe
  src="https://external-site.com/widget"
  sandbox="allow-scripts allow-same-origin"
  referrerPolicy="no-referrer"
  loading="lazy"
  style={{ border: 'none' }}
/>

// sandbox restreint par défaut :
// - pas de formulaires
// - pas de popups
// - pas de navigation
// - pas de plugins
// allow-scripts + allow-same-origin : minimum pour un widget fonctionnel
```

---

## Liens de référence OWASP

| Sujet | Cheat Sheet |
|-------|-------------|
| Deserialization | https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html |
| Mass Assignment | https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html |
| Prototype Pollution | https://cheatsheetseries.owasp.org/cheatsheets/Prototype_Pollution_Prevention_Cheat_Sheet.html |
| Third Party JS | https://cheatsheetseries.owasp.org/cheatsheets/Third_Party_Javascript_Management_Cheat_Sheet.html |
