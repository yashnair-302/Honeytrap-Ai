import { z } from 'zod';

const column = z
  .object({ name: z.string().regex(/^\w+$/), type: z.enum(['TEXT', 'INTEGER', 'REAL', 'BLOB']), primaryKey: z.boolean(), sensitive: z.boolean() })
  .loose();

/** Structural checks applied before a blueprint is stored or used for generation. */
export const blueprintSchema = z
  .object({
    version: z.literal(1),
    application: z.string().min(1).max(80),
    pages: z.array(z.object({ path: z.string().regex(/^(\/[\w\-/:]*|\*)$/), component: z.string().regex(/^\w+$/) }).loose()),
    endpoints: z
      .array(
        z
          .object({
            id: z.string(),
            method: z.enum(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']),
            path: z.string().regex(/^\/[\w\-/:]*$/),
            kind: z.enum(['read', 'write', 'login', 'logout', 'session', 'register']),
          })
          .loose(),
      ),
    models: z.array(z.object({ entity: z.string(), table: z.string().regex(/^\w+$/), columns: z.array(column).min(1) }).loose()),
    components: z.record(z.string(), z.object({ id: z.string(), steps: z.array(z.any()) }).loose()),
  })
  .loose();

export function validateBlueprint(value) {
  const result = blueprintSchema.safeParse(value);
  if (!result.success) throw new Error(`Blueprint is not valid: ${z.prettifyError(result.error)}`);
  return value;
}
