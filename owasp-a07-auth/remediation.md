# Remédiation A07:2025 — Authentication Failures

Guide de remédiation pour NextAuth/Auth.js, Next.js, Prisma, Node.js.

---

## 1. NextAuth / Auth.js — Configuration sécurisée

### Configuration de base

```typescript
// auth.ts
import NextAuth from 'next-auth';
import Credentials from 'next-auth/providers/credentials';
import Google from 'next-auth/providers/google';
import bcrypt from 'bcrypt';
import { z } from 'zod';

const loginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(8).max(128),
});

export const { handlers, auth, signIn, signOut } = NextAuth({
  secret: process.env.NEXTAUTH_SECRET, // >= 32 chars aléatoires

  session: {
    strategy: 'jwt',
    maxAge: 24 * 60 * 60,      // 24h — timeout absolu
    updateAge: 30 * 60,         // refresh toutes les 30 min
  },

  pages: {
    signIn: '/login',
    error: '/login',            // pas de page d'erreur distincte
  },

  providers: [
    Google({
      clientId: process.env.GOOGLE_CLIENT_ID!,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET!,
      authorization: {
        params: {
          prompt: 'consent',
          access_type: 'offline',
        },
      },
    }),

    Credentials({
      async authorize(credentials) {
        // 1. Valider l'input
        const result = loginSchema.safeParse(credentials);
        if (!result.success) return null;

        const { email, password } = result.data;

        // 2. Chercher l'utilisateur
        const user = await prisma.user.findUnique({
          where: { email: email.toLowerCase() },
          select: { id: true, email: true, name: true, passwordHash: true },
        });

        // 3. Message identique que le user existe ou non (anti-enumération)
        if (!user?.passwordHash) return null;

        // 4. Vérifier le mot de passe
        const isValid = await bcrypt.compare(password, user.passwordHash);
        if (!isValid) return null;

        // 5. Ne JAMAIS retourner le hash
        return { id: user.id, email: user.email, name: user.name };
      },
    }),
  ],

  callbacks: {
    async jwt({ token, user }) {
      if (user) {
        token.id = user.id;
      }
      return token;
    },
    async session({ session, token }) {
      if (token.id) {
        session.user.id = token.id as string;
      }
      return session;
    },
  },
});
```

---

## 2. Anti brute force — Rate limiting sur le login

### Middleware dédié au login

```typescript
// app/api/auth/[...nextauth]/rate-limit.ts
import { Ratelimit } from '@upstash/ratelimit';
import { Redis } from '@upstash/redis';

const loginLimiter = new Ratelimit({
  redis: Redis.fromEnv(),
  limiter: Ratelimit.slidingWindow(5, '15 m'), // 5 tentatives / 15 min
  prefix: 'rl:login',
});

export async function checkLoginRateLimit(
  identifier: string
): Promise<{ allowed: boolean; remaining: number; retryAfter: number }> {
  const result = await loginLimiter.limit(identifier);
  return {
    allowed: result.success,
    remaining: result.remaining,
    retryAfter: result.success ? 0 : 900, // 15 min en secondes
  };
}

// Double rate limit : par IP ET par email
export async function checkLoginLimits(ip: string, email: string) {
  const [ipResult, emailResult] = await Promise.all([
    checkLoginRateLimit(`ip:${ip}`),
    checkLoginRateLimit(`email:${email.toLowerCase()}`),
  ]);

  return {
    allowed: ipResult.allowed && emailResult.allowed,
    retryAfter: Math.max(ipResult.retryAfter, emailResult.retryAfter),
  };
}
```

---

## 3. Anti-enumération — Messages uniformes

### ❌ VULNÉRABLE — Messages différents

```typescript
// ❌ Révèle si l'email existe
if (!user) {
  return { error: 'Aucun compte avec cet email' };
}
if (!bcrypt.compare(password, user.passwordHash)) {
  return { error: 'Mot de passe incorrect' };
}

// ❌ L'inscription révèle les emails existants
if (existingUser) {
  return { error: 'Cet email est déjà utilisé' };
}
```

### ✅ SÉCURISÉ — Message identique + timing constant

```typescript
// ✅ Login — même message dans tous les cas
async function login(email: string, password: string) {
  const user = await prisma.user.findUnique({
    where: { email: email.toLowerCase() },
  });

  // Hash factice pour que le temps de réponse soit constant
  // même si l'utilisateur n'existe pas
  const hashToCompare = user?.passwordHash ?? '$2b$12$fakehashfortimingggggggggggggggggggggggg';
  const isValid = await bcrypt.compare(password, hashToCompare);

  if (!user || !isValid) {
    return { error: 'Email ou mot de passe invalide' };
  }

  return { success: true, user };
}

// ✅ Forgot password — même message
async function forgotPassword(email: string) {
  const user = await prisma.user.findUnique({
    where: { email: email.toLowerCase() },
  });

  // Envoyer l'email seulement si le user existe, mais TOUJOURS retourner le même message
  if (user) {
    await sendPasswordResetEmail(user.email);
  }

  return {
    message: 'Si un compte existe avec cet email, un lien de réinitialisation a été envoyé.',
  };
}
```

---

## 4. Politique de mots de passe (NIST 800-63b)

### Validation avec Zod

```typescript
import { z } from 'zod';

// Politique conforme NIST 800-63b
const passwordSchema = z.string()
  .min(8, 'Le mot de passe doit contenir au moins 8 caractères')
  .max(128, 'Le mot de passe ne peut pas dépasser 128 caractères')
  // PAS de règle de complexité (majuscule/chiffre/symbole)
  // NIST recommande de ne PAS les imposer
  .refine(
    (password) => !isCommonPassword(password),
    'Ce mot de passe est trop courant'
  );

// Vérifier contre les mots de passe courants
const COMMON_PASSWORDS = new Set([
  'password', '123456', '12345678', 'qwerty', 'abc123',
  'monkey', 'master', 'dragon', 'login', 'princess',
  // ... charger depuis un fichier les top 10k
]);

function isCommonPassword(password: string): boolean {
  return COMMON_PASSWORDS.has(password.toLowerCase());
}
```

### Vérification Have I Been Pwned (optionnel mais recommandé)

```typescript
import crypto from 'crypto';

async function isBreachedPassword(password: string): Promise<boolean> {
  // k-Anonymity : on n'envoie que les 5 premiers chars du hash SHA1
  const sha1 = crypto.createHash('sha1').update(password).digest('hex').toUpperCase();
  const prefix = sha1.substring(0, 5);
  const suffix = sha1.substring(5);

  const response = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`);
  const text = await response.text();

  // Vérifier si le suffixe apparaît dans les résultats
  return text.split('\n').some((line) => line.startsWith(suffix));
}

// Usage lors de l'inscription ou du changement de mot de passe
const breached = await isBreachedPassword(newPassword);
if (breached) {
  return { error: 'Ce mot de passe a été compromis dans une fuite de données. Choisissez-en un autre.' };
}
```

---

## 5. Session fixation — Régénération après login

### NextAuth gère ça automatiquement, mais en auth custom :

```typescript
// ❌ VULNÉRABLE — même session avant et après login
app.post('/login', async (req, res) => {
  const user = await verifyCredentials(req.body);
  req.session.userId = user.id; // la session existante est réutilisée
});

// ✅ SÉCURISÉ — régénérer la session après login
app.post('/login', async (req, res) => {
  const user = await verifyCredentials(req.body);

  // Détruire l'ancienne session et en créer une nouvelle
  req.session.regenerate((err) => {
    if (err) return res.status(500).json({ error: 'Session error' });
    req.session.userId = user.id;
    req.session.save(() => {
      res.json({ success: true });
    });
  });
});
```

---

## 6. Logout — Invalidation complète

### NextAuth

```typescript
// ✅ Côté client
import { signOut } from 'next-auth/react';

async function handleLogout() {
  await signOut({ callbackUrl: '/login' });
}
```

### Auth custom — Invalider toutes les sessions

```typescript
// Logout de la session courante
async function logout(sessionId: string) {
  await prisma.session.delete({
    where: { id: sessionId },
  });
}

// Logout de TOUTES les sessions (après changement de mot de passe)
async function logoutAllSessions(userId: string, exceptSessionId?: string) {
  await prisma.session.deleteMany({
    where: {
      userId,
      ...(exceptSessionId ? { id: { not: exceptSessionId } } : {}),
    },
  });
}
```

---

## 7. Changement de mot de passe

```typescript
'use server';

const changePasswordSchema = z.object({
  currentPassword: z.string().min(1),
  newPassword: z.string().min(8).max(128),
});

export async function changePassword(formData: FormData) {
  const session = await auth();
  if (!session?.user?.id) {
    throw new Error('Non authentifié');
  }

  const input = changePasswordSchema.parse({
    currentPassword: formData.get('currentPassword'),
    newPassword: formData.get('newPassword'),
  });

  // 1. Vérifier le mot de passe actuel
  const user = await prisma.user.findUniqueOrThrow({
    where: { id: session.user.id },
    select: { passwordHash: true },
  });

  const isValid = await bcrypt.compare(input.currentPassword, user.passwordHash!);
  if (!isValid) {
    return { error: 'Mot de passe actuel incorrect' };
  }

  // 2. Vérifier que le nouveau n'est pas identique à l'ancien
  const isSame = await bcrypt.compare(input.newPassword, user.passwordHash!);
  if (isSame) {
    return { error: 'Le nouveau mot de passe doit être différent' };
  }

  // 3. Vérifier contre les mots de passe compromis
  if (await isBreachedPassword(input.newPassword)) {
    return { error: 'Ce mot de passe a été compromis, choisissez-en un autre' };
  }

  // 4. Hasher et mettre à jour
  const newHash = await bcrypt.hash(input.newPassword, 12);
  await prisma.user.update({
    where: { id: session.user.id },
    data: { passwordHash: newHash },
  });

  // 5. Invalider les autres sessions
  // (dépend de l'implémentation — avec NextAuth JWT, c'est plus complexe)

  return { success: true };
}
```

---

## 8. Step-up Authentication pour actions sensibles

```typescript
// Middleware qui vérifie que l'authentification est récente (< 5 min)
async function requireRecentAuth(request: Request) {
  const session = await auth();
  if (!session) {
    return Response.json({ error: 'Non authentifié' }, { status: 401 });
  }

  // Vérifier que le JWT a été émis il y a moins de 5 minutes
  const token = await getToken({ req: request });
  const issuedAt = (token?.iat as number) * 1000;
  const fiveMinutesAgo = Date.now() - 5 * 60 * 1000;

  if (issuedAt < fiveMinutesAgo) {
    return Response.json(
      { error: 'Veuillez vous ré-authentifier pour cette action', code: 'REAUTH_REQUIRED' },
      { status: 403 }
    );
  }

  return null; // OK, continuer
}

// Usage dans une API Route sensible
export async function POST(request: Request) {
  const reAuthCheck = await requireRecentAuth(request);
  if (reAuthCheck) return reAuthCheck;

  // ... action sensible (changement email, suppression compte, etc.)
}
```

---

## 9. OAuth — Checklist de sécurité

```typescript
// ✅ Google provider bien configuré
Google({
  clientId: process.env.GOOGLE_CLIENT_ID!,
  clientSecret: process.env.GOOGLE_CLIENT_SECRET!,
  authorization: {
    params: {
      prompt: 'consent',
      access_type: 'offline',
      response_type: 'code',   // Authorization Code flow (pas Implicit)
    },
  },
  // NextAuth gère automatiquement :
  // - state parameter (anti-CSRF)
  // - PKCE
  // - nonce validation
  // - redirect URI validation
})
```

---

## Liens de référence OWASP

| Sujet | Cheat Sheet |
|-------|-------------|
| Authentication | https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html |
| Session Management | https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html |
| Forgot Password | https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html |
| Credential Stuffing | https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html |
| MFA | https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html |
| Password Storage | https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html |
| NIST 800-63b | https://pages.nist.gov/800-63-3/sp800-63b.html |
