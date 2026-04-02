# Remédiation A05:2025 — Injection

Guide de remédiation pour Next.js, React, Prisma, PostgreSQL, Node.js.

---

## 1. SQL Injection — Prisma

### ✅ Prisma ORM — sécurisé par défaut

```typescript
// ✅ Prisma paramétrise automatiquement les requêtes
const user = await prisma.user.findUnique({
  where: { email: userInput },  // sécurisé — paramétrisé
});

const users = await prisma.user.findMany({
  where: {
    name: { contains: searchTerm },  // sécurisé — paramétrisé
  },
});
```

### ❌ Prisma $queryRaw — DANGEREUX si mal utilisé

```typescript
// ❌ VULNÉRABLE — concaténation directe
const users = await prisma.$queryRaw(
  `SELECT * FROM users WHERE name = '${userInput}'`
);

// ❌ VULNÉRABLE — même avec template literal sans tag
const query = `SELECT * FROM users WHERE name = '${userInput}'`;
const users = await prisma.$queryRawUnsafe(query);

// ✅ SÉCURISÉ — template literal tagué (Prisma paramétrise automatiquement)
const users = await prisma.$queryRaw`
  SELECT * FROM users WHERE name = ${userInput}
`;

// ✅ SÉCURISÉ — avec Prisma.sql pour les requêtes dynamiques
import { Prisma } from '@prisma/client';
const users = await prisma.$queryRaw(
  Prisma.sql`SELECT * FROM users WHERE name = ${userInput}`
);
```

### ⚠️ Colonnes et tri dynamiques — allowlist obligatoire

```typescript
// ❌ VULNÉRABLE — nom de colonne depuis l'utilisateur
const orderBy = req.query.sort; // ex: "name; DROP TABLE users--"
const users = await prisma.$queryRaw`
  SELECT * FROM users ORDER BY ${orderBy}
`;

// ✅ SÉCURISÉ — allowlist
const ALLOWED_SORT_COLUMNS = ['name', 'email', 'createdAt'] as const;
type SortColumn = typeof ALLOWED_SORT_COLUMNS[number];

function validateSortColumn(input: string): SortColumn {
  if (!ALLOWED_SORT_COLUMNS.includes(input as SortColumn)) {
    return 'createdAt'; // valeur par défaut sûre
  }
  return input as SortColumn;
}

const users = await prisma.user.findMany({
  orderBy: { [validateSortColumn(req.query.sort)]: 'asc' },
});
```

---

## 2. XSS — React / Next.js

### ✅ React échappe par défaut dans JSX

```tsx
// ✅ SÉCURISÉ — React échappe automatiquement
function UserProfile({ name }: { name: string }) {
  return <h1>Bonjour {name}</h1>;
  // Si name = "<script>alert('xss')</script>"
  // React affiche le texte brut, pas le script
}
```

### ❌ dangerouslySetInnerHTML

```tsx
// ❌ VULNÉRABLE — injection HTML directe
function Comment({ html }: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}

// ✅ SÉCURISÉ — sanitizer avec DOMPurify
import DOMPurify from 'isomorphic-dompurify';

function Comment({ html }: { html: string }) {
  const clean = DOMPurify.sanitize(html, {
    ALLOWED_TAGS: ['b', 'i', 'em', 'strong', 'a', 'p', 'br'],
    ALLOWED_ATTR: ['href', 'target'],
  });
  return <div dangerouslySetInnerHTML={{ __html: clean }} />;
}
```

### ⚠️ URLs dynamiques — injection javascript:

```tsx
// ❌ VULNÉRABLE — un utilisateur peut injecter javascript:alert(1)
function Link({ url, label }: { url: string; label: string }) {
  return <a href={url}>{label}</a>;
}

// ✅ SÉCURISÉ — validation de l'URL
function SafeLink({ url, label }: { url: string; label: string }) {
  const isValid = /^https?:\/\//i.test(url);
  if (!isValid) return <span>{label}</span>;
  return <a href={url} rel="noopener noreferrer">{label}</a>;
}
```

### ⚠️ JSON dans les balises script (Server Components)

```tsx
// ❌ VULNÉRABLE — le JSON peut contenir </script>
function Page({ data }: { data: object }) {
  return (
    <script
      dangerouslySetInnerHTML={{
        __html: `window.__DATA__ = ${JSON.stringify(data)}`,
      }}
    />
  );
}

// ✅ SÉCURISÉ — échapper les caractères dangereux
function escapeJsonForHtml(json: string): string {
  return json
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/'/g, '\\u0027');
}

function Page({ data }: { data: object }) {
  return (
    <script
      dangerouslySetInnerHTML={{
        __html: `window.__DATA__ = ${escapeJsonForHtml(JSON.stringify(data))}`,
      }}
    />
  );
}
```

---

## 3. OS Command Injection

### ❌ VULNÉRABLE

```typescript
import { exec } from 'child_process';

// ❌ Concaténation de l'entrée utilisateur dans une commande
export async function POST(req: Request) {
  const { domain } = await req.json();
  exec(`nslookup ${domain}`, (err, stdout) => {
    // domain = "example.com; rm -rf /" → catastrophe
  });
}
```

### ✅ SÉCURISÉ

```typescript
import { execFile } from 'child_process';

// ✅ execFile avec arguments séparés — pas de shell interprété
export async function POST(req: Request) {
  const { domain } = await req.json();

  // Valider l'entrée
  if (!/^[a-zA-Z0-9.-]+$/.test(domain)) {
    return Response.json({ error: 'Domaine invalide' }, { status: 400 });
  }

  execFile('nslookup', [domain], (err, stdout) => {
    return Response.json({ result: stdout });
  });
}
```

### ❌ eval et équivalents

```typescript
// ❌ JAMAIS avec des données utilisateur
eval(userInput);
new Function(userInput)();
setTimeout(userInput, 1000); // quand c'est un string, c'est un eval
setInterval(userInput, 1000);

// ✅ Utiliser JSON.parse pour du JSON
const data = JSON.parse(userInput); // pas eval()
```

---

## 4. Validation des entrées avec Zod

### Schema de validation pour une API Route

```typescript
import { z } from 'zod';

// Définir le schema
const createUserSchema = z.object({
  name: z.string()
    .min(2, 'Nom trop court')
    .max(100, 'Nom trop long')
    .trim(),
  email: z.string()
    .email('Email invalide')
    .max(255)
    .toLowerCase(),
  age: z.number()
    .int()
    .min(0)
    .max(150)
    .optional(),
  role: z.enum(['user', 'admin']).default('user'),
});

// Utiliser dans une API Route
export async function POST(request: Request) {
  const body = await request.json();

  // Valider — lance une erreur si invalide
  const result = createUserSchema.safeParse(body);

  if (!result.success) {
    return Response.json(
      { error: 'Données invalides', details: result.error.flatten() },
      { status: 400 }
    );
  }

  // result.data est typé et validé
  const user = await prisma.user.create({
    data: result.data,
  });

  return Response.json(user, { status: 201 });
}
```

### Schema pour Server Actions

```typescript
'use server';
import { z } from 'zod';

const contactSchema = z.object({
  name: z.string().min(1).max(100).trim(),
  email: z.string().email(),
  message: z.string().min(10).max(5000).trim(),
});

export async function submitContact(formData: FormData) {
  const result = contactSchema.safeParse({
    name: formData.get('name'),
    email: formData.get('email'),
    message: formData.get('message'),
  });

  if (!result.success) {
    return { error: 'Données invalides' };
  }

  // Utiliser result.data (validé et typé)
  await prisma.contact.create({ data: result.data });
  return { success: true };
}
```

### Validation de paramètres de recherche/pagination

```typescript
const searchParamsSchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20),
  sort: z.enum(['name', 'email', 'createdAt']).default('createdAt'),
  order: z.enum(['asc', 'desc']).default('desc'),
  search: z.string().max(200).optional(),
});

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);

  const params = searchParamsSchema.safeParse(
    Object.fromEntries(searchParams.entries())
  );

  if (!params.success) {
    return Response.json({ error: 'Paramètres invalides' }, { status: 400 });
  }

  const { page, limit, sort, order, search } = params.data;

  const users = await prisma.user.findMany({
    where: search ? { name: { contains: search } } : undefined,
    orderBy: { [sort]: order },
    skip: (page - 1) * limit,
    take: limit,
  });

  return Response.json(users);
}
```

---

## 5. Protection XSS via CSP

### Content Security Policy stricte

```javascript
// next.config.js
async headers() {
  return [{
    source: '/(.*)',
    headers: [{
      key: 'Content-Security-Policy',
      value: [
        "default-src 'self'",
        "script-src 'self' 'unsafe-inline'",  // Next.js nécessite unsafe-inline
        // Pour être plus strict, utiliser nonces :
        // "script-src 'self' 'nonce-{NONCE}'",
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data: https:",
        "font-src 'self' https://fonts.gstatic.com",
        "connect-src 'self'",
        "frame-ancestors 'none'",          // équivalent X-Frame-Options DENY
        "base-uri 'self'",                 // empêche le détournement de base URL
        "form-action 'self'",              // formulaires uniquement vers notre domaine
        "object-src 'none'",               // pas de Flash/Java
      ].join('; '),
    }],
  }];
},
```

---

## 6. Header Injection / Open Redirect

### Validation des redirections

```typescript
// ❌ VULNÉRABLE — Open redirect
export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const redirectUrl = searchParams.get('redirect');
  return Response.redirect(redirectUrl!); // peut rediriger vers un site malveillant
}

// ✅ SÉCURISÉ — Allowlist de domaines
const ALLOWED_REDIRECT_HOSTS = ['monsite.fr', 'admin.monsite.fr'];

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const redirectUrl = searchParams.get('redirect') || '/';

  try {
    const url = new URL(redirectUrl, 'https://monsite.fr');
    if (!ALLOWED_REDIRECT_HOSTS.includes(url.hostname)) {
      return Response.redirect(new URL('/', request.url));
    }
    return Response.redirect(url);
  } catch {
    return Response.redirect(new URL('/', request.url));
  }
}
```

---

## 7. Script de détection d'injection

```bash
#!/bin/bash
# audit-injection.sh — Scanner le code pour les patterns d'injection

SRC="${1:-src}"
echo "=== Audit Injection — OWASP A05:2025 ==="
echo "Dossier scanné : $SRC"
echo ""

check() {
  local label="$1"
  local pattern="$2"
  local exts="$3"
  local results=$(grep -rn "$pattern" $exts "$SRC" 2>/dev/null)
  if [ -n "$results" ]; then
    echo "❌ $label :"
    echo "$results" | head -5
    [ $(echo "$results" | wc -l) -gt 5 ] && echo "   ... et $(( $(echo "$results" | wc -l) - 5 )) autres occurrences"
    echo ""
  else
    echo "✅ $label : aucun trouvé"
  fi
}

echo "--- SQL Injection ---"
check "queryRaw / executeRaw" '\$queryRaw\|\$executeRaw\|queryRawUnsafe\|executeRawUnsafe' '--include=*.ts --include=*.js'
check "SQL avec concaténation" 'SELECT.*+\|INSERT.*+\|UPDATE.*+\|DELETE.*+' '--include=*.ts --include=*.js'

echo ""
echo "--- XSS ---"
check "dangerouslySetInnerHTML" 'dangerouslySetInnerHTML' '--include=*.tsx --include=*.jsx'
check "innerHTML" '\.innerHTML' '--include=*.ts --include=*.tsx --include=*.js'

echo ""
echo "--- Command Injection ---"
check "exec() avec shell" '\.exec(\|execSync(' '--include=*.ts --include=*.js'
check "eval() et équivalents" 'eval(\|new Function(' '--include=*.ts --include=*.js --include=*.tsx'

echo ""
echo "--- Validation manquante ---"
check "req.body sans validation" 'req\.body\.' '--include=*.ts --include=*.js'
check "formData sans validation" 'formData\.get(' '--include=*.ts --include=*.tsx'

echo ""
echo "--- Redirections ---"
check "Response.redirect avec input" 'redirect.*param\|redirect.*query\|redirect.*searchParam' '--include=*.ts --include=*.tsx'

echo ""
echo "=== Fin de l'audit ==="
```

---

## Liens de référence OWASP

| Sujet | Cheat Sheet |
|-------|-------------|
| Injection Prevention | https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html |
| SQL Injection Prevention | https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html |
| XSS Prevention | https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html |
| DOM XSS Prevention | https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html |
| OS Command Injection | https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html |
| Input Validation | https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html |
| Query Parameterization | https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html |
| CSP | https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html |
