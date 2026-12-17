import { z } from 'zod';

export const registerSchema = z.object({
  email: z.string().trim().email().max(254),
  password: z.string().min(12, 'Password must be at least 12 characters').max(256),
  displayName: z.string().trim().min(1, 'Display name is required').max(80),
});

export const loginSchema = z.object({
  email: z.string().trim().email().max(254),
  password: z.string().min(1).max(256),
});

export const serverIdSchema = z.object({ serverId: z.string().uuid() });

export const settingsPatchSchema = z
  .object({
    killSwitch: z.boolean(),
    autoReconnect: z.boolean(),
    dnsLeakProtection: z.boolean(),
    ipv6Block: z.boolean(),
    directFallback: z.boolean(),
    preferredServerId: z.string().uuid().nullable(),
  })
  .partial()
  .strict();
