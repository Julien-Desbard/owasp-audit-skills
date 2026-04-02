# Remédiation A01:2025 — Broken Access Control

Guide de remédiation avec exemples de code pour les stacks courants (Next.js, Express, Node.js, Prisma/PostgreSQL).

---

## 1. Deny by Default — Middleware centralisé

### Next.js (App Router) — middleware.ts

```typescript
// middleware.ts — à la racine du projet
import { NextRequest, NextResponse } from 'next/server';
import { getToken } from 'next-auth/jwt';

// Routes explicitement publiques
const PUBLIC_ROUTES = [
  '/',
  '/login',
  '/register',
  '/api/auth',
  '/api/public',
];

const isPublicRoute = (pathname: string) =>
  PUBLIC_ROUTES.some((route) => pathname === route || pathname.startsWith(`${route}/`));

export async function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl;

  // Routes publiques : laisser passer
  if (isPublicRoute(pathname)) {
    return NextResponse.next();
  }

  // Toute autre route : authentification requise
  const token = await getToken({ req: request });
  if (!token) {
    return NextResponse.redirect(new URL('/login', request.url));
  }

  // Routes admin : vérification du rôle
  if (pathname.startsWith('/admin') || pathname.startsWith('/api/admin')) {
    if (token.role !== 'ADMIN') {
      return new NextResponse(null, { status: 403 });
    }
  }

  return NextResponse.next();
}

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico|public/).*)'],
};
```

### Express — Middleware d'auth

```typescript
// middleware/requireAuth.ts
import { Request, Response, NextFunction } from 'express';

export const requireAuth = (req: Request, res: Response, next: NextFunction) => {
  if (!req.session?.userId) {
    return res.status(401).json({ error: 'Authentication required' });
  }
  next();
};

export const requireRole = (...roles: string[]) => {
  return (req: Request, res: Response, next: NextFunction) => {
    if (!roles.includes(req.session?.role)) {
      return res.status(403).json({ error: 'Insufficient permissions' });
    }
    next();
  };
};

// Usage — deny by default : protéger TOUTES les routes d'abord
app.use('/api', requireAuth);
// Puis exempter les routes publiques EN AMONT
app.use('/api/public', publicRouter); // déclaré AVANT le middleware
```

---

## 2. IDOR — Vérification de propriété

### Prisma — Pattern ownership

```typescript
// ❌ VULNÉRABLE — l'ID vient du paramètre utilisateur
async function getOrder(req: Request) {
  const order = await prisma.order.findUnique({
    where: { id: req.params.orderId },
  });
  return order; // N'importe qui peut voir n'importe quelle commande
}

// ✅ SÉCURISÉ — filtrage par userId de la session
async function getOrder(req: Request) {
  const order = await prisma.order.findFirst({
    where: {
      id: req.params.orderId,
      userId: req.session.userId,  // ownership check
    },
  });
  if (!order) {
    throw new Error('Not found'); // même message si non autorisé
  }
  return order;
}
```

### Next.js Server Action

```typescript
// ✅ SÉCURISÉ — Server Action avec vérification de propriété
'use server';
import { auth } from '@/lib/auth';
import { prisma } from '@/lib/prisma';

export async function updateProfile(formData: FormData) {
  const session = await auth();
  if (!session?.user?.id) {
    throw new Error('Non authentifié');
  }

  // On ne prend PAS l'userId du formulaire
  // On utilise TOUJOURS l'ID de la session
  await prisma.user.update({
    where: { id: session.user.id },
    data: {
      name: formData.get('name') as string,
    },
  });
}
```

---

## 3. CORS — Configuration restrictive

### Next.js — next.config.js

```javascript
// next.config.js
/** @type {import('next').NextConfig} */
const nextConfig = {
  async headers() {
    return [
      {
        source: '/api/:path*',
        headers: [
          {
            key: 'Access-Control-Allow-Origin',
            value: process.env.ALLOWED_ORIGIN || 'https://monsite.fr',
          },
          {
            key: 'Access-Control-Allow-Methods',
            value: 'GET, POST, PUT, DELETE, OPTIONS',
          },
          {
            key: 'Access-Control-Allow-Headers',
            value: 'Content-Type, Authorization',
          },
          {
            key: 'Access-Control-Allow-Credentials',
            value: 'true',
          },
        ],
      },
    ];
  },
};
```

### Express — cors middleware

```typescript
import cors from 'cors';

// ❌ VULNÉRABLE
app.use(cors()); // autorise toutes les origines

// ✅ SÉCURISÉ
app.use(cors({
  origin: ['https://monsite.fr', 'https://admin.monsite.fr'],
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization'],
}));
```

---

## 4. CSRF — Protection

### Next.js (App Router)

Next.js protège nativement les Server Actions avec un token CSRF. Pour les API Routes :

```typescript
// Pour les cookies de session, utiliser SameSite
// next-auth ou cookie de session custom :
const sessionOptions = {
  httpOnly: true,
  secure: process.env.NODE_ENV === 'production',
  sameSite: 'lax' as const,  // protection CSRF de base
  maxAge: 60 * 60 * 24, // 24h
  path: '/',
};
```

### Express

```typescript
import csrf from 'csurf';
import cookieParser from 'cookie-parser';

app.use(cookieParser());
app.use(csrf({ cookie: { httpOnly: true, sameSite: 'strict', secure: true } }));

// Le token CSRF est disponible via req.csrfToken()
app.get('/form', (req, res) => {
  res.json({ csrfToken: req.csrfToken() });
});
```

---

## 5. SSRF — Validation d'URLs

```typescript
import { URL } from 'url';

const ALLOWED_HOSTS = ['api.example.com', 'cdn.example.com'];
const BLOCKED_RANGES = ['127.0.0.1', '0.0.0.0', '169.254.169.254', '::1'];

function validateExternalUrl(input: string): URL {
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    throw new Error('URL invalide');
  }

  // Bloquer les protocoles dangereux
  if (!['http:', 'https:'].includes(url.protocol)) {
    throw new Error('Protocole non autorisé');
  }

  // Bloquer les IPs internes et métadonnées cloud
  if (BLOCKED_RANGES.some((ip) => url.hostname === ip)) {
    throw new Error('Adresse bloquée');
  }

  // Bloquer les plages privées (10.x, 172.16-31.x, 192.168.x)
  const parts = url.hostname.split('.').map(Number);
  if (
    parts[0] === 10 ||
    (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
    (parts[0] === 192 && parts[1] === 168)
  ) {
    throw new Error('Adresse privée bloquée');
  }

  // Optionnel : allowlist stricte
  if (!ALLOWED_HOSTS.includes(url.hostname)) {
    throw new Error('Hôte non autorisé');
  }

  return url;
}
```

---

## 6. JWT — Bonnes pratiques

```typescript
import jwt from 'jsonwebtoken';

// ✅ Configuration sécurisée
const ACCESS_TOKEN_EXPIRY = '15m';    // courte durée
const REFRESH_TOKEN_EXPIRY = '7d';

function generateTokens(user: { id: string; role: string }) {
  const accessToken = jwt.sign(
    { sub: user.id, role: user.role },
    process.env.JWT_SECRET!,
    {
      expiresIn: ACCESS_TOKEN_EXPIRY,
      algorithm: 'HS256', // ou RS256 avec clé asymétrique
      issuer: 'mon-app',
      audience: 'mon-app-api',
    }
  );

  const refreshToken = jwt.sign(
    { sub: user.id, type: 'refresh' },
    process.env.JWT_REFRESH_SECRET!,
    { expiresIn: REFRESH_TOKEN_EXPIRY }
  );

  return { accessToken, refreshToken };
}

// Vérification avec toutes les options
function verifyAccessToken(token: string) {
  return jwt.verify(token, process.env.JWT_SECRET!, {
    algorithms: ['HS256'],  // bloquer alg:none
    issuer: 'mon-app',
    audience: 'mon-app-api',
  });
}
```

---

## 7. Force Browsing — Fichiers sensibles

### Checklist de fichiers à ne JAMAIS exposer

```
.env
.git/
.gitignore
docker-compose.yml
*.sql
*.bak
*.log
node_modules/
.next/
prisma/migrations/
```

### next.config.js — Bloquer l'accès

```javascript
async headers() {
  return [
    {
      source: '/:path(.env|.git|docker-compose.yml|*.sql|*.bak)',
      headers: [{ key: 'X-Robots-Tag', value: 'noindex' }],
    },
  ];
},
async redirects() {
  return [
    {
      source: '/.env',
      destination: '/404',
      permanent: false,
    },
    {
      source: '/.git/:path*',
      destination: '/404',
      permanent: false,
    },
  ];
},
```

### Vercel — vercel.json

```json
{
  "headers": [
    {
      "source": "/(.*)",
      "headers": [
        { "key": "X-Frame-Options", "value": "DENY" },
        { "key": "X-Content-Type-Options", "value": "nosniff" },
        { "key": "Referrer-Policy", "value": "strict-origin-when-cross-origin" },
        { "key": "Permissions-Policy", "value": "camera=(), microphone=(), geolocation=()" }
      ]
    }
  ]
}
```

---

## 8. Rate Limiting

### Next.js — avec upstash/ratelimit

```typescript
import { Ratelimit } from '@upstash/ratelimit';
import { Redis } from '@upstash/redis';

const ratelimit = new Ratelimit({
  redis: Redis.fromEnv(),
  limiter: Ratelimit.slidingWindow(10, '10 s'), // 10 requêtes / 10s
  analytics: true,
});

// Dans un API Route ou middleware
export async function POST(request: Request) {
  const ip = request.headers.get('x-forwarded-for') ?? '127.0.0.1';
  const { success, limit, remaining } = await ratelimit.limit(ip);

  if (!success) {
    return new Response('Too many requests', {
      status: 429,
      headers: {
        'X-RateLimit-Limit': limit.toString(),
        'X-RateLimit-Remaining': remaining.toString(),
      },
    });
  }

  // ... logique normale
}
```

---

## Liens de référence OWASP

| Sujet | Cheat Sheet |
|-------|-------------|
| Authorization | https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html |
| Access Control | https://cheatsheetseries.owasp.org/cheatsheets/Access_Control_Cheat_Sheet.html |
| CSRF Prevention | https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html |
| SSRF Prevention | https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html |
| IDOR Prevention | https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html |
| Session Management | https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html |
| JWT Security | https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html |
