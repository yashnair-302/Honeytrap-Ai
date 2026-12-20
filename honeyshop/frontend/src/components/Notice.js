export default function Notice({ title, children }) {
  return (
    <section className="notice">
      <h1>{title}</h1>
      <p>{children}</p>
    </section>
  );
}
