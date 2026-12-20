/** Fills the approved detection templates in from the blueprint. No other rule types exist. */
export function generateRules(blueprint, { enumerationThreshold = 4, denialThreshold = 3 } = {}) {
  const rules = [];
  for (const endpoint of blueprint.endpoints) {
    const model = blueprint.models.find((m) => m.entity === endpoint.resource);
    const parameter = endpoint.params[0];
    if (!model?.primaryKey || !parameter || !endpoint.authorizationRequirement) continue;
    const slug = `${endpoint.method.toLowerCase()}-${model.table.replaceAll('_', '-')}`;
    rules.push(
      {
        id: `cross-account-${slug}`,
        template: 'CROSS_ACCOUNT_ACCESS',
        severity: 'HIGH',
        description: `An account requests a ${model.entity} that belongs to another account`,
        endpoints: [endpoint.id],
        parameter,
        table: model.table,
        keyColumn: model.primaryKey,
        ownerColumn: model.owner?.column ?? model.primaryKey,
      },
      {
        id: `enumerate-${slug}`,
        template: 'IDENTIFIER_ENUMERATION',
        severity: 'MEDIUM',
        description: `One account tries many ${model.entity} identifiers in a short time`,
        endpoints: [endpoint.id],
        parameter,
        threshold: enumerationThreshold,
        windowSeconds: 60,
      },
    );
  }
  const restricted = blueprint.endpoints.filter((e) => e.requiredRole || e.administrative);
  rules.push(
    {
      id: 'repeated-denial',
      template: 'REPEATED_DENIAL',
      severity: 'MEDIUM',
      description: 'The same visitor is refused several times in a short time',
      ignoredEndpoints: blueprint.endpoints.filter((e) => e.kind === 'session').map((e) => e.id),
      threshold: denialThreshold,
      windowSeconds: 60,
    },
    {
      id: 'admin-probe',
      template: 'ADMIN_PROBE',
      severity: 'MEDIUM',
      description: 'A visitor without the right role reaches for administrative functions',
      endpoints: restricted.map((e) => e.id),
      role: restricted.find((e) => e.requiredRole)?.requiredRole ?? 'admin',
      prefixes: ['/admin', '/administrator', '/api/admin'],
    },
    {
      id: 'suspicious-input',
      template: 'SUSPICIOUS_INPUT',
      severity: 'MEDIUM',
      description: 'A request contains text shaped like an injection, script or path traversal attempt',
    },
    {
      id: 'unknown-endpoint',
      template: 'UNKNOWN_ENDPOINT',
      severity: 'LOW',
      description: 'A request for an endpoint the application does not have',
      paths: ['/.env', '/.git', '/wp-admin', '/wp-login', '/phpmyadmin', '/debug', '/actuator'],
    },
  );
  return rules;
}
