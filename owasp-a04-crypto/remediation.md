# Remédiation A04:2025 — Cryptographic Failures

Guide de remédiation pour Node.js, Next.js, Prisma, PostgreSQL.

---

## 1. Hashing des mots de passe

### ✅ Avec bcrypt (le plus courant en Node.js)

```typescript
import bcrypt from 'bcrypt';

const SALT_ROUNDS = 12; // minimum recommandé

// Hasher un mot de passe
async function hashPassword(password: string): Promise<string> {
  return bcrypt.hash(password, SALT_ROUNDS);
}

// Vérifier un mot de passe
async function verifyPassword(password: string, hash: string): Promise<boolean> {
  return bcrypt.compare(password, hash);
}
```

### ✅ Avec Argon2 (recommandé par l'OWASP)

```typescript
import argon2 from 'argon2';

// Hasher — Argon2id est le mode recommandé
async function hashPassword(password: string): Promise<string> {
  return argon2.hash(password, {
    type: argon2.argon2id,
    memoryCost: 65536,  // 64 MB
    timeCost: 3,
    parallelism: 4,
  });
}

// Vérifier
async function verifyPassword(hash: string, password: string): Promise<boolean> {
  return argon2.verify(hash, password);
}
```

### ❌ Ce qu'il ne faut JAMAIS faire

```typescript
// ❌ MD5 — cassé, pas conçu pour les mots de passe
import crypto from 'crypto';
const hash = crypto.createHash('md5').update(password).digest('hex');

// ❌ SHA256 sans sel — vulnérable aux rainbow tables
const hash = crypto.createHash('sha256').update(password).digest('hex');

// ❌ Encodage base64 — ce n'est PAS du chiffrement
const stored = Buffer.from(password).toString('base64');

// ❌ Mot de passe en clair
await prisma.user.create({ data: { password: password } });
```

### Prisma — Schéma avec hash

```prisma
model User {
  id           String   @id @default(cuid())
  email        String   @unique
  passwordHash String   @map("password_hash")  // jamais "password"
  // ...
}
```

---

## 2. Génération de valeurs aléatoires sécurisées

### ❌ VULNÉRABLE — Math.random()

```typescript
// ❌ Math.random() est prévisible — JAMAIS pour la sécurité
const token = Math.random().toString(36).substring(2);
const id = Math.floor(Math.random() * 1000000);
```

### ✅ SÉCURISÉ — crypto

```typescript
import crypto from 'crypto';

// Token aléatoire sécurisé (ex: reset password, vérification email)
function generateSecureToken(length: number = 32): string {
  return crypto.randomBytes(length).toString('hex');
}

// UUID v4 cryptographiquement sécurisé
function generateSecureId(): string {
  return crypto.randomUUID();
}

// Nombre aléatoire sécurisé dans une plage
function secureRandomInt(min: number, max: number): number {
  const range = max - min;
  const bytesNeeded = Math.ceil(Math.log2(range) / 8);
  let randomValue: number;
  do {
    randomValue = crypto.randomBytes(bytesNeeded).readUIntBE(0, bytesNeeded);
  } while (randomValue >= range);
  return min + randomValue;
}
```

### Cas spécifique — NEXTAUTH_SECRET

```bash
# Générer un secret suffisamment fort
openssl rand -base64 32

# Ou en Node.js
node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"

# Résultat dans .env :
NEXTAUTH_SECRET="k8Jd9f2mXp+qR5tY7vWzA3bC6eF0gH4iJ8kL1mN2oP="
```

---

## 3. Chiffrement des données sensibles

### Chiffrement symétrique avec AES-256-GCM (authenticated encryption)

```typescript
import crypto from 'crypto';

const ALGORITHM = 'aes-256-gcm';
const KEY = Buffer.from(process.env.ENCRYPTION_KEY!, 'hex'); // 32 bytes

interface EncryptedData {
  iv: string;
  encrypted: string;
  authTag: string;
}

function encrypt(plaintext: string): EncryptedData {
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv(ALGORITHM, KEY, iv);

  let encrypted = cipher.update(plaintext, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const authTag = cipher.getAuthTag().toString('hex');

  return {
    iv: iv.toString('hex'),
    encrypted,
    authTag,
  };
}

function decrypt(data: EncryptedData): string {
  const decipher = crypto.createDecipheriv(
    ALGORITHM,
    KEY,
    Buffer.from(data.iv, 'hex')
  );
  decipher.setAuthTag(Buffer.from(data.authTag, 'hex'));

  let decrypted = decipher.update(data.encrypted, 'hex', 'utf8');
  decrypted += decipher.final('utf8');
  return decrypted;
}

// Générer une clé de chiffrement
// openssl rand -hex 32
```

### ❌ Ce qu'il ne faut PAS faire

```typescript
// ❌ ECB mode — pas de vecteur d'initialisation, patterns visibles
crypto.createCipheriv('aes-256-ecb', key, null);

// ❌ DES — cassé
crypto.createCipheriv('des', key, iv);

// ❌ Chiffrement sans authentification (CBC sans HMAC)
crypto.createCipheriv('aes-256-cbc', key, iv);
// Vulnérable aux padding oracle attacks sans HMAC additionnel
```

---

## 4. JWT — Configuration sécurisée

### NextAuth / Auth.js

```typescript
// auth.ts
import NextAuth from 'next-auth';

export const { handlers, auth, signIn, signOut } = NextAuth({
  // Le secret doit être fort (>= 32 chars aléatoires)
  secret: process.env.NEXTAUTH_SECRET,

  session: {
    strategy: 'jwt',
    maxAge: 24 * 60 * 60, // 24 heures max
  },

  jwt: {
    maxAge: 60 * 60, // Token JWT expire en 1h
  },

  // ...
});
```

### JWT custom — Bonnes pratiques

```typescript
import jwt from 'jsonwebtoken';

// ✅ Configuration sécurisée
const ACCESS_TOKEN_CONFIG = {
  algorithm: 'HS256' as const,  // ou RS256 avec clé asymétrique
  expiresIn: '15m',             // courte durée
  issuer: 'mon-app',
  audience: 'mon-app-api',
};

function signToken(payload: object): string {
  return jwt.sign(payload, process.env.JWT_SECRET!, ACCESS_TOKEN_CONFIG);
}

function verifyToken(token: string) {
  return jwt.verify(token, process.env.JWT_SECRET!, {
    algorithms: ['HS256'],  // ← CRUCIAL : bloquer alg:none et confusion d'algorithme
    issuer: 'mon-app',
    audience: 'mon-app-api',
  });
}
```

---

## 5. Données sensibles dans les réponses API

### Prisma — Select explicite (ne pas exposer le hash)

```typescript
// ❌ VULNÉRABLE — retourne tout, y compris le hash du mot de passe
const user = await prisma.user.findUnique({
  where: { id: userId },
});
return Response.json(user);

// ✅ SÉCURISÉ — select explicite
const user = await prisma.user.findUnique({
  where: { id: userId },
  select: {
    id: true,
    email: true,
    name: true,
    // passwordHash n'est PAS inclus
  },
});
return Response.json(user);
```

### Header Cache-Control pour données sensibles

```typescript
// Pour les API qui retournent des données personnelles
export async function GET(request: Request) {
  // ...
  return new Response(JSON.stringify(userData), {
    headers: {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      'Pragma': 'no-cache',
    },
  });
}
```

---

## 6. Tokens de réinitialisation de mot de passe

```typescript
import crypto from 'crypto';

async function createPasswordResetToken(userId: string) {
  // Token cryptographiquement sécurisé
  const token = crypto.randomBytes(32).toString('hex');

  // Hasher le token avant de le stocker en DB
  // (si la DB est compromise, les tokens sont inutilisables)
  const hashedToken = crypto
    .createHash('sha256')
    .update(token)
    .digest('hex');

  await prisma.passwordResetToken.create({
    data: {
      userId,
      token: hashedToken,
      expiresAt: new Date(Date.now() + 60 * 60 * 1000), // 1 heure
    },
  });

  // Envoyer le token NON hashé par email
  return token;
}

async function verifyPasswordResetToken(token: string) {
  const hashedToken = crypto
    .createHash('sha256')
    .update(token)
    .digest('hex');

  const resetRecord = await prisma.passwordResetToken.findFirst({
    where: {
      token: hashedToken,
      expiresAt: { gt: new Date() },
      usedAt: null,
    },
  });

  if (!resetRecord) {
    throw new Error('Token invalide ou expiré');
  }

  // Marquer comme utilisé (single-use)
  await prisma.passwordResetToken.update({
    where: { id: resetRecord.id },
    data: { usedAt: new Date() },
  });

  return resetRecord.userId;
}
```

---

## 7. Script de détection de patterns dangereux

```bash
#!/bin/bash
# audit-crypto.sh — Chercher les failles crypto dans le code

SRC="${1:-src}"
echo "=== Audit Crypto — OWASP A04:2025 ==="
echo "Dossier scanné : $SRC"
echo ""

check_pattern() {
  local label="$1"
  local pattern="$2"
  local results=$(grep -rn "$pattern" --include="*.ts" --include="*.tsx" --include="*.js" --include="*.jsx" "$SRC" 2>/dev/null)
  if [ -n "$results" ]; then
    echo "❌ $label :"
    echo "$results" | head -5
    echo ""
  else
    echo "✅ $label : aucun trouvé"
  fi
}

check_pattern "Math.random() pour sécurité" "Math.random"
check_pattern "MD5 utilisé" "createHash.*md5\|md5("
check_pattern "SHA1 utilisé" "createHash.*sha1\|sha1("
check_pattern "Mot de passe en clair potentiel" "password.*=.*['\"][^{]"
check_pattern "Secret hardcodé" "secret.*=.*['\"][A-Za-z0-9]"
check_pattern "localStorage avec token" "localStorage.*token\|localStorage.*session"
check_pattern "Algorithme 'none' JWT" "algorithm.*none\|alg.*none"
check_pattern "ECB mode" "ecb\|ECB"
check_pattern "DES ou RC4" "DES\|RC4\|Blowfish"
check_pattern "base64 pour mot de passe" "btoa.*password\|atob.*password\|base64.*password"

echo ""
echo "=== Fin de l'audit ==="
```

---

## Liens de référence OWASP

| Sujet | Cheat Sheet |
|-------|-------------|
| Password Storage | https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html |
| Cryptographic Storage | https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html |
| Transport Layer Protection | https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html |
| Key Management | https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html |
| HSTS | https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html |
