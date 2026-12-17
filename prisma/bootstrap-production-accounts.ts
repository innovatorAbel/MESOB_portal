import { PrismaClient, UserStatus } from '@prisma/client';
import * as bcrypt from 'bcryptjs';

const prisma = new PrismaClient();

const MIN_PASSWORD_LENGTH = 24;
const BCRYPT_ROUNDS = 12;

function redactSecrets(raw: unknown): string {
  let text = raw instanceof Error ? raw.message : String(raw || 'Unexpected bootstrap error');
  text = text.replace(/postgres(?:ql)?:\/\/[^\s'"]+/gi, '[REDACTED_URL]');
  for (const key of ['DATABASE_URL', 'DIRECT_URL', 'ADMIN_PASSWORD', 'CITIZEN_PASSWORD'] as const) {
    const secret = process.env[key];
    if (secret && secret.length >= 6) {
      text = text.split(secret).join(`[REDACTED_${key}]`);
    }
  }
  return text;
}

function requireStrongPassword(name: 'ADMIN_PASSWORD' | 'CITIZEN_PASSWORD'): string {
  const value = process.env[name];
  if (!value || value.trim().length < MIN_PASSWORD_LENGTH) {
    throw new Error(
      `Configuration error: ${name} must be provided via environment variables and be at least ${MIN_PASSWORD_LENGTH} characters.`,
    );
  }
  return value;
}

async function ensureRole(name: string, displayName: string) {
  return prisma.role.upsert({
    where: { name },
    update: {},
    create: {
      name,
      displayName,
      isSystem: true,
    },
  });
}

async function ensureAccount(params: {
  email: string;
  defaultPhone: string;
  firstName: string;
  lastName: string;
  password: string;
  roleId: string;
  ensureCitizenProfile?: boolean;
}) {
  const existingByEmail = await prisma.user.findUnique({
    where: { email: params.email },
  });

  if (existingByEmail) {
    if (existingByEmail.deletedAt) {
      throw new Error(
        `Safety abort: account ${params.email} exists in soft-deleted state; resolve manually before bootstrapping.`,
      );
    }

    await prisma.$transaction(async (tx) => {
      await tx.userRole.upsert({
        where: {
          userId_roleId: {
            userId: existingByEmail.id,
            roleId: params.roleId,
          },
        },
        update: {},
        create: {
          userId: existingByEmail.id,
          roleId: params.roleId,
        },
      });

      if (params.ensureCitizenProfile) {
        await tx.citizenProfile.upsert({
          where: { userId: existingByEmail.id },
          update: {},
          create: {
            userId: existingByEmail.id,
            city: 'Wolkite',
            zone: 'Gurage',
            region: 'Central Ethiopia',
          },
        });
      }
    });

    return { email: params.email, action: 'existing_preserved' as const };
  }

  const phoneConflict = await prisma.user.findUnique({
    where: { phone: params.defaultPhone },
    select: { id: true },
  });

  const passwordHash = await bcrypt.hash(params.password, BCRYPT_ROUNDS);

  await prisma.$transaction(async (tx) => {
    const created = await tx.user.create({
      data: {
        email: params.email,
        phone: phoneConflict ? null : params.defaultPhone,
        passwordHash,
        firstName: params.firstName,
        lastName: params.lastName,
        status: UserStatus.ACTIVE,
        emailVerified: true,
        phoneVerified: !phoneConflict,
        userRoles: {
          create: { roleId: params.roleId },
        },
      },
    });

    if (params.ensureCitizenProfile) {
      await tx.citizenProfile.create({
        data: {
          userId: created.id,
          city: 'Wolkite',
          zone: 'Gurage',
          region: 'Central Ethiopia',
        },
      });
    }
  });

  return { email: params.email, action: 'created' as const };
}

async function main() {
  const adminPassword = requireStrongPassword('ADMIN_PASSWORD');
  const citizenPassword = requireStrongPassword('CITIZEN_PASSWORD');

  if (adminPassword === citizenPassword) {
    throw new Error('Configuration error: ADMIN_PASSWORD and CITIZEN_PASSWORD must be distinct.');
  }

  const superAdminRole = await ensureRole('super_admin', 'Super Administrator');
  const citizenRole = await ensureRole('citizen', 'Citizen');

  const adminResult = await ensureAccount({
    email: 'admin@mesob.et',
    defaultPhone: '+251910000000',
    firstName: 'Super',
    lastName: 'Admin',
    password: adminPassword,
    roleId: superAdminRole.id,
  });

  const citizenResult = await ensureAccount({
    email: 'citizen@test.et',
    defaultPhone: '+251911111111',
    firstName: 'Test',
    lastName: 'Citizen',
    password: citizenPassword,
    roleId: citizenRole.id,
    ensureCitizenProfile: true,
  });

  console.log('Bootstrap summary:', JSON.stringify([adminResult, citizenResult]));
}

main()
  .catch((error: unknown) => {
    const code =
      error && typeof error === 'object' && 'code' in error && typeof error.code === 'string'
        ? ` (${error.code})`
        : '';
    console.error(`Production account bootstrap failed${code}:`, redactSecrets(error));
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
