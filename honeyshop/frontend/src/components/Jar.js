export default function Jar({ tone, size = 160 }) {
  return (
    <svg viewBox="0 0 120 140" width={size} height={size} role="img" aria-label="Jar of honey">
      <rect x="30" y="8" width="60" height="18" rx="4" fill="#16261d" />
      <rect x="36" y="26" width="48" height="8" fill={tone} opacity="0.55" />
      <path d="M24 46c0-7 5-12 12-12h48c7 0 12 5 12 12v72c0 8-6 14-14 14H38c-8 0-14-6-14-14z" fill={tone} />
      <path d="M32 50c0-4 2-7 6-7h6v80h-4c-5 0-8-3-8-8z" fill="#fff" opacity="0.28" />
      <path d="M60 62l17 10v20L60 102 43 92V72z" fill="#fffdf5" />
      <path d="M60 71l9 5.500v11L60 93l-9-5.500v-11z" fill={tone} />
    </svg>
  );
}
