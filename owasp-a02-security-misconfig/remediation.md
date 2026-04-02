# Remédiation A02:2025 — Security Misconfiguration

Guide de remédiation avec exemples de code pour Next.js, Vercel, Express, Node.js, Docker.

---

## 1. Headers HTTP de sécurité

### Next.js — next.config.js

```javascript
/** @type {import('next').NextConfig} */
const nextConfig = {
  // Supprimer le header X-Powered-By
  poweredByHeader: false,

  async headers() {
    return [
      {
        source: '/(.*)',
        headers: [
          {
            key: 'Strict-Transport-Security',
            value: 'max-age=63072000; includeSubDomains; preload',
          },
          {
            key: 'X-Content-Type-Options',
            value: 'nosniff',
          },
          {
            key: 'X-Frame-Options',
            value: 'DENY',
          },
          {
            key: 'Referrer-Policy',
            value: 'strict-origin-when-cross-origin',
          },
          {
            key: 'Permissions-Policy',
            value: 'camera=(), microphone=(), geolocation=(), browsing-topics=()',
          },
          {
            key: 'Content-Security-Policy',
            value: [
              "default-src 'self'",
              "script-src 'self' 'unsafe-inline' 'unsafe-eval'", // Ajuster selon besoins
              "style-src 'self' 'unsafe-inline'",
              "img-src 'self' data: https:",
              "font-src 'self' https://fonts.gstatic.com",
              "connect-src 'self'",
              "frame-ancestors 'none'",
              "base-uri 'self'",
              "form-action 'self'",
            ].join('; '),
          },
        ],
      },
    ];
  },
};

module.exports = nextConfig;
```

### Vercel — vercel.json

```json
{
  "headers": [
    {
      "source": "/(.*)",
      "headers": [
        { "key": "Strict-Transport-Security", "value": "max-age=63072000; includeSubDomains; preload" },
        { "key": "X-Content-Type-Options", "value": "nosniff" },
        { "key": "X-Frame-Options", "value": "DENY" },
        { "key": "Referrer-Policy", "value": "strict-origin-when-cross-origin" },
        { "key": "Permissions-Policy", "value": "camera=(), microphone=(), geolocation=()" }
      ]
    }
  ]
}
```

### Express

```typescript
import helmet from 'helmet';

// helmet configure automatiquement la plupart des headers de sécurité
app.use(helmet());

// Pour personnaliser la CSP
app.use(helmet.contentSecurityPolicy({
  directives: {
    defaultSrc: ["'self'"],
    scriptSrc: ["'self'"],
    styleSrc: ["'self'", "'unsafe-inline'"],
    imgSrc: ["'self'", "data:", "https:"],
    connectSrc: ["'self'"],
    fontSrc: ["'self'", "https://fonts.gstatic.com"],
    frameAncestors: ["'none'"],
  },
}));

// Supprimer X-Powered-By
app.disable('x-powered-by');
```

---

## 2. Gestion des erreurs

### Next.js — Pages d'erreur custom

```typescript
// app/not-found.tsx
export default function NotFound() {
  return (
    <div>
      <h1>404 — Page non trouvée</h1>
      <p>La page que vous cherchez n'existe pas.</p>
    </div>
  );
}

// app/error.tsx
'use client';
export default function Error({ error, reset }: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  // NE PAS afficher error.message ou error.stack en production
  return (
    <div>
      <h1>Une erreur est survenue</h1>
      <p>Veuillez réessayer ou contacter le support.</p>
      <button onClick={reset}>Réessayer</button>
    </div>
  );
}

// app/global-error.tsx (erreurs au niveau layout)
'use client';
export default function GlobalError({ error, reset }: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <html>
      <body>
        <h1>Une erreur est survenue</h1>
        <button onClick={reset}>Réessayer</button>
      </body>
    </html>
  );
}
```

### API Routes — Réponses d'erreur standardisées

```typescript
// lib/api-error.ts
export class ApiError extends Error {
  constructor(
    public statusCode: number,
    public userMessage: string,
    public internalMessage?: string
  ) {
    super(userMessage);
  }
}

// Wrapper pour API Routes
export function withErrorHandler(
  handler: (req: Request) => Promise<Response>
) {
  return async (req: Request) => {
    try {
      return await handler(req);
    } catch (error) {
      // Logger l'erreur complète côté serveur (Sentry, etc.)
      console.error('API Error:', error);

      if (error instanceof ApiError) {
        return Response.json(
          { error: error.userMessage },
          { status: error.statusCode }
        );
      }

      // Erreur générique — JAMAIS de stack trace
      return Response.json(
        { error: 'Une erreur interne est survenue' },
        { status: 500 }
      );
    }
  };
}
```

---

## 3. Source maps en production

### Next.js — Désactiver les source maps client

```javascript
// next.config.js
const nextConfig = {
  productionBrowserSourceMaps: false, // défaut: false, mais vérifier explicitement
};
```

### Vérifier si les source maps sont exposées

```bash
# Tester si les source maps sont accessibles
curl -s -o /dev/null -w "%{http_code}" https://monsite.fr/_next/static/chunks/main.js.map
# Doit retourner 404, pas 200
```

---

## 4. Variables d'environnement et secrets

### .gitignore — Template sécurisé

```gitignore
# Environnement
.env
.env.local
.env.development.local
.env.test.local
.env.production.local
.env*.local

# Ne JAMAIS commit ces fichiers
*.pem
*.key
*.cert
```

### Vérifier que .env n'est pas dans l'historique git

```bash
# Chercher si .env a déjà été commité
git log --all --full-history -- .env
git log --all --full-history -- .env.local
git log --all --full-history -- .env.production

# Si trouvé, il faut purger l'historique
# ATTENTION : opération destructive, bien comprendre avant d'exécuter
git filter-branch --force --index-filter \
  'git rm --cached --ignore-unmatch .env' \
  --prune-empty --tag-name-filter cat -- --all
```

### Next.js — Variables publiques vs privées

```typescript
// ❌ DANGEREUX — NEXT_PUBLIC_ est exposé côté client
// .env
NEXT_PUBLIC_API_KEY=sk-secret-key-123  // JAMAIS !

// ✅ SÉCURISÉ — Variable serveur uniquement
// .env
DATABASE_URL=postgresql://user:pass@host/db
API_SECRET_KEY=sk-secret-key-123

// Accessible uniquement dans les Server Components, API Routes, Server Actions
// PAS dans les Client Components
```

---

## 5. Fichiers et répertoires exposés

### next.config.js — Bloquer les fichiers sensibles

```javascript
async rewrites() {
  return {
    beforeFiles: [
      // Bloquer l'accès aux fichiers sensibles
      {
        source: '/.env:path*',
        destination: '/api/blocked',
      },
      {
        source: '/.git/:path*',
        destination: '/api/blocked',
      },
    ],
  };
},
```

### Script de vérification

```bash
#!/bin/bash
# check-exposed-files.sh
# Vérifier si des fichiers sensibles sont accessibles

DOMAIN="https://monsite.fr"
FILES=(".env" ".git/config" ".git/HEAD" "docker-compose.yml" 
       ".env.local" "package.json" ".next/build-manifest.json"
       "node_modules/.package-lock.json")

echo "=== Vérification des fichiers exposés ==="
for file in "${FILES[@]}"; do
  STATUS=$(curl -s -o /dev/null -w "%{http_code}" "$DOMAIN/$file")
  if [ "$STATUS" = "200" ]; then
    echo "❌ EXPOSÉ: $file (HTTP $STATUS)"
  else
    echo "✅ OK: $file (HTTP $STATUS)"
  fi
done
```

---

## 6. Configuration des cookies

### NextAuth.js / Auth.js

```typescript
// auth.ts ou [...nextauth].ts
export const authOptions = {
  // ...
  cookies: {
    sessionToken: {
      name: '__Secure-next-auth.session-token',
      options: {
        httpOnly: true,
        sameSite: 'lax' as const,
        path: '/',
        secure: process.env.NODE_ENV === 'production',
        maxAge: 60 * 60 * 24, // 24h
      },
    },
  },
};
```

### Cookie custom

```typescript
// Réponse avec cookie sécurisé
import { cookies } from 'next/headers';

export async function POST(request: Request) {
  const cookieStore = await cookies();

  cookieStore.set('session', tokenValue, {
    httpOnly: true,         // inaccessible au JavaScript client
    secure: true,           // envoyé uniquement en HTTPS
    sameSite: 'lax',        // protection CSRF de base
    path: '/',
    maxAge: 60 * 60 * 24,   // 24h
    // domain: '.monsite.fr' // si besoin cross-subdomain
  });
}
```

---

## 7. Hardening Docker

### Dockerfile optimisé pour Next.js

```dockerfile
# Étape 1 : Build
FROM node:20-alpine AS builder
WORKDIR /app
COPY package.json pnpm-lock.yaml ./
RUN corepack enable && pnpm install --frozen-lockfile
COPY . .
RUN pnpm build

# Étape 2 : Production
FROM node:20-alpine AS runner
WORKDIR /app

# Créer un utilisateur non-root
RUN addgroup --system --gid 1001 nodejs
RUN adduser --system --uid 1001 nextjs

# Copier uniquement le nécessaire
COPY --from=builder /app/public ./public
COPY --from=builder /app/.next/standalone ./
COPY --from=builder /app/.next/static ./.next/static

# Pas de devDependencies, pas de source
USER nextjs
EXPOSE 3000
ENV PORT=3000
ENV NODE_ENV=production

CMD ["node", "server.js"]
```

### docker-compose.yml — Bonnes pratiques

```yaml
services:
  app:
    build: .
    ports:
      - "3000:3000"      # N'exposer que le port nécessaire
    environment:
      - NODE_ENV=production
    env_file:
      - .env.production   # Ne JAMAIS commit ce fichier
    read_only: true        # Filesystem en lecture seule
    security_opt:
      - no-new-privileges:true
    deploy:
      resources:
        limits:
          memory: 512M
          cpus: '0.5'
```

---

## 8. Script d'audit automatisé des headers

```bash
#!/bin/bash
# audit-headers.sh — Vérifier les headers de sécurité d'un site
DOMAIN="${1:-https://monsite.fr}"

echo "=== Audit des headers de sécurité : $DOMAIN ==="
HEADERS=$(curl -sI "$DOMAIN")

check_header() {
  local header="$1"
  if echo "$HEADERS" | grep -qi "$header"; then
    local value=$(echo "$HEADERS" | grep -i "$header" | head -1 | cut -d: -f2- | xargs)
    echo "✅ $header: $value"
  else
    echo "❌ MANQUANT: $header"
  fi
}

check_absent() {
  local header="$1"
  if echo "$HEADERS" | grep -qi "$header"; then
    local value=$(echo "$HEADERS" | grep -i "$header" | head -1 | cut -d: -f2- | xargs)
    echo "⚠️  $header présent (devrait être supprimé): $value"
  else
    echo "✅ $header correctement absent"
  fi
}

check_header "Strict-Transport-Security"
check_header "X-Content-Type-Options"
check_header "X-Frame-Options"
check_header "Content-Security-Policy"
check_header "Referrer-Policy"
check_header "Permissions-Policy"
check_absent "X-Powered-By"
check_absent "Server"
```

---

## Liens de référence OWASP

| Sujet | Cheat Sheet |
|-------|-------------|
| HTTP Headers | https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html |
| Error Handling | https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html |
| Docker Security | https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html |
| XXE Prevention | https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html |
| Node.js Security | https://cheatsheetseries.owasp.org/cheatsheets/Nodejs_Security_Cheat_Sheet.html |
| NodeJS Docker | https://cheatsheetseries.owasp.org/cheatsheets/NodeJS_Docker_Cheat_Sheet.html |
| Content Security Policy | https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html |
