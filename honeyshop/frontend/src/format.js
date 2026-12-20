export function money(amount) {
  return `₹${Number(amount).toLocaleString('en-IN')}`;
}

export function shortDate(value) {
  return new Date(value).toLocaleDateString('en-IN', { day: 'numeric', month: 'short', year: 'numeric' });
}

export function titleCase(text) {
  return text.charAt(0).toUpperCase() + text.slice(1);
}
