import '../styles/index.css';

const ICON =
  "data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'><path fill='%23f5b301' d='M12 1l9.5 5.5v11L12 23l-9.5-5.500v-11z'/><path fill='%230c121d' d='M12 7l4.300 2.500v5L12 17l-4.300-2.500v-5z'/></svg>";

export const metadata = { title: 'HONEYTRAP AI', description: 'Let attackers reveal the weakness. Let AI fix it.', icons: { icon: ICON } };
export const viewport = { colorScheme: 'dark', width: 'device-width', initialScale: 1 };

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
