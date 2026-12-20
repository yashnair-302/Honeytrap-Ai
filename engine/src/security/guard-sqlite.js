// Stands in for node:sqlite inside the sandbox. See guard.js.
const sqlite = process.getBuiltinModule('node:sqlite');
export const { DatabaseSync, StatementSync, constants, backup } = sqlite;
export default sqlite;
