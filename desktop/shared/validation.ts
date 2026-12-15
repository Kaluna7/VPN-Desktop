import { z } from 'zod';

const uuid = z.string().uuid();

export const credentialsSchema = z.object({
  email: z.string().trim().email().max(254),
  password: z.string().min(12).max(256),
});

export const registerSchema = credentialsSchema.extend({
  displayName: z.string().trim().min(1).max(80),
});

export const settingsPatchSchema = z
  .object({
    killSwitch: z.boolean(),
    autoReconnect: z.boolean(),
    dnsLeakProtection: z.boolean(),
    ipv6Block: z.boolean(),
    preferredServerId: uuid.nullable(),
  })
  .partial()
  .strict();

export const serverIdSchema = uuid;
