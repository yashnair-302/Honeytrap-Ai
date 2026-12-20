// Test reporter that writes one JSON line per finished test.
export default async function* reporter(source) {
  for await (const { type, data } of source) {
    if (type !== 'test:pass' && type !== 'test:fail') continue;
    if (data.details?.type === 'suite' || data.skip) continue;
    const cause = data.details?.error?.cause;
    yield `${JSON.stringify({ name: data.name, passed: type === 'test:pass', durationMs: Math.round(data.details?.duration_ms ?? 0), error: type === 'test:fail' ? String(cause?.message ?? cause ?? 'Test failed').split('\n')[0].slice(0, 300) : null })}\n`;
  }
}
