import { titleCase } from '../format.js';

export default function Status({ value }) {
  return <span className={`status status-${value}`}>{titleCase(value)}</span>;
}
